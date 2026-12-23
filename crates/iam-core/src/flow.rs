//! In-memory transition model only. The caller owns authenticated context,
//! policy evaluation, proof verification and a single authoritative instance.
use std::{fmt, time::Instant};
use uuid::Uuid;

pub mod authentication;
pub mod login;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub realm: Uuid,
    pub client: Uuid,
    pub interaction: Uuid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Identify,
    Password,
    Broker,
    Mfa,
    Passkey,
    Consent,
}

/// Trusted server snapshot. Never populate these fields from browser claims.
#[derive(Clone, Copy)]
pub struct Signals {
    pub binding: Binding,
    pub new_device: bool,
    pub elevated_risk: bool,
}

/// The last node is the result. Operands index earlier nodes only.
#[derive(Clone, Copy)]
pub enum Predicate {
    NewDevice,
    ElevatedRisk,
    And(usize, usize),
    Or(usize, usize),
}

const MAX_NODES: usize = 16;

fn evaluate(nodes: &[Predicate], signals: Signals) -> bool {
    // Publication validates every operand, including unreachable nodes.
    let mut values = [false; MAX_NODES];
    for (i, node) in nodes.iter().enumerate() {
        values[i] = match *node {
            Predicate::NewDevice => signals.new_device,
            Predicate::ElevatedRisk => signals.elevated_risk,
            Predicate::And(a, b) => values[a] && values[b],
            Predicate::Or(a, b) => values[a] || values[b],
        };
    }
    values[nodes.len() - 1]
}

pub enum Rule {
    Required(Step),
    Conditional {
        step: Step,
        when: Vec<Predicate>,
    },
    /// Try the next method only when the previous method was unavailable.
    Alternatives(Vec<Step>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Challenge,
    Attempted,
    Failure,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    step: Step,
    nonce: Uuid,
}

impl Ticket {
    pub fn step(&self) -> Step {
        self.step
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ready(Ticket),
    Challenged(Ticket),
    Completed,
    Cancelled,
    Failed,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPlan,
    Rejected,
}

/// A trusted administrative context, resolved afresh for every write.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Publisher {
    pub realm: Uuid,
    pub client: Uuid,
    pub principal: Uuid,
}

pub struct Draft {
    catalog: Uuid,
    revision: u64,
    pub rules: Vec<Rule>,
}

struct Plan {
    version: u64,
    rules: Vec<Rule>,
}

impl Plan {
    fn primary(step: &Step) -> bool {
        matches!(step, Step::Password | Step::Broker | Step::Passkey)
    }

    fn validate(version: u64, rules: Vec<Rule>) -> Result<Self, Error> {
        if rules.len() > 64 {
            return Err(Error::InvalidPlan);
        }
        let mut guaranteed = false;
        for rule in &rules {
            match rule {
                Rule::Required(step) => guaranteed |= Self::primary(step),
                Rule::Conditional { when, .. } => {
                    if !(1..=MAX_NODES).contains(&when.len()) || when.iter().enumerate().any(|(i,node)|
                        matches!(*node, Predicate::And(a,b) | Predicate::Or(a,b) if a >= i || b >= i)
                    ) {
                        return Err(Error::InvalidPlan);
                    }
                }
                Rule::Alternatives(steps) => {
                    if !(2..=6).contains(&steps.len())
                        || steps.iter().enumerate().any(|(i, s)| steps[..i].contains(s))
                    {
                        return Err(Error::InvalidPlan);
                    }
                    guaranteed |= steps.iter().all(Self::primary);
                }
            }
        }
        if !guaranteed {
            return Err(Error::InvalidPlan);
        }
        Ok(Self { version, rules })
    }

    fn resolve(&self, signals: Option<Signals>) -> Result<Vec<Vec<Step>>, Error> {
        let mut groups = Vec::new();
        for rule in &self.rules {
            match rule {
                Rule::Required(step) => groups.push(vec![*step]),
                Rule::Alternatives(steps) => groups.push(steps.clone()),
                Rule::Conditional { step, when } => {
                    if evaluate(when, signals.ok_or(Error::Rejected)?) {
                        groups.push(vec![*step]);
                    }
                }
            }
        }
        Ok(groups)
    }
}

/// One authoritative policy stream per realm and client. Retiring advances
/// the revision too, so no outstanding draft can resurrect retired rules.
pub struct Catalog {
    id: Uuid,
    owner: Publisher,
    revision: u64,
    active: Option<Plan>,
}

impl Catalog {
    pub fn new(owner: Publisher) -> Result<Self, Error> {
        if owner.realm.is_nil() || owner.client.is_nil() || owner.principal.is_nil() {
            return Err(Error::Rejected);
        }
        Ok(Self {
            id: Uuid::new_v4(),
            owner,
            revision: 0,
            active: None,
        })
    }

    pub fn draft(&self, actor: Publisher, rules: Vec<Rule>) -> Result<Draft, Error> {
        if actor != self.owner {
            return Err(Error::Rejected);
        }
        Ok(Draft {
            catalog: self.id,
            revision: self.revision,
            rules,
        })
    }

    pub fn publish(&mut self, actor: Publisher, draft: Draft) -> Result<u64, Error> {
        if actor != self.owner || draft.catalog != self.id || draft.revision != self.revision {
            return Err(Error::Rejected);
        }
        let version = self.revision.checked_add(1).ok_or(Error::Rejected)?;
        let plan = Plan::validate(version, draft.rules)?;
        self.active = Some(plan);
        self.revision = version;
        Ok(version)
    }

    pub fn retire(&mut self, actor: Publisher, expected_version: u64) -> Result<(), Error> {
        if actor != self.owner || self.active.is_none() || self.revision != expected_version {
            return Err(Error::Rejected);
        }
        self.revision = self.revision.checked_add(1).ok_or(Error::Rejected)?;
        self.active = None;
        Ok(())
    }

    pub fn start(&self, binding: Binding, deadline: Instant) -> Result<Flow, Error> {
        self.begin(binding, deadline, None)
    }

    pub fn start_with_signals(
        &self,
        binding: Binding,
        deadline: Instant,
        signals: Signals,
    ) -> Result<Flow, Error> {
        self.begin(binding, deadline, Some(signals))
    }

    fn begin(
        &self,
        binding: Binding,
        deadline: Instant,
        signals: Option<Signals>,
    ) -> Result<Flow, Error> {
        if signals.is_some_and(|s| s.binding != binding)
            || binding.realm != self.owner.realm
            || binding.client != self.owner.client
            || binding.interaction.is_nil()
            || deadline <= Instant::now()
        {
            return Err(Error::Rejected);
        }
        let plan = self.active.as_ref().ok_or(Error::Rejected)?;
        let groups = plan.resolve(signals)?;
        Ok(Flow {
            binding,
            provider: None,
            deadline,
            version: plan.version,
            group: 0,
            method: 0,
            state: State::Ready(Flow::ticket(groups[0][0])),
            groups,
        })
    }
}

/// Never clone an in-flight interaction. Every mutation requires exclusive
/// access and the ticket returned by the immediately preceding transition.
pub struct Flow {
    binding: Binding,
    provider: Option<Uuid>,
    version: u64,
    groups: Vec<Vec<Step>>,
    deadline: Instant,
    group: usize,
    method: usize,
    state: State,
}

impl Flow {
    /// Broker chosen by the trusted realm policy at start.
    pub fn provider(&self, binding: Binding) -> Result<Option<Uuid>, Error> {
        if binding != self.binding {
            return Err(Error::Rejected);
        }
        Ok(self.provider)
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    fn ticket(step: Step) -> Ticket {
        Ticket {
            step,
            nonce: Uuid::new_v4(),
        }
    }

    pub fn state(&mut self, binding: Binding) -> Result<State, Error> {
        if binding != self.binding {
            return Err(Error::Rejected);
        }
        if matches!(self.state, State::Ready(_) | State::Challenged(_))
            && Instant::now() >= self.deadline
        {
            self.state = State::Expired;
        }
        Ok(self.state)
    }

    fn check(&mut self, binding: Binding, ticket: Ticket) -> Result<(), Error> {
        match self.state(binding)? {
            State::Ready(current) | State::Challenged(current) if current == ticket => Ok(()),
            _ => Err(Error::Rejected),
        }
    }

    pub fn cancel(&mut self, binding: Binding, ticket: Ticket) -> Result<State, Error> {
        self.check(binding, ticket)?;
        self.state = State::Cancelled;
        Ok(self.state)
    }

    /// Outcomes come from a trusted authenticator, never the browser.
    pub fn apply(
        &mut self,
        binding: Binding,
        ticket: Ticket,
        outcome: Outcome,
    ) -> Result<State, Error> {
        self.check(binding, ticket)?;
        self.state = match outcome {
            Outcome::Failure => State::Failed,
            Outcome::Challenge => State::Challenged(Self::ticket(ticket.step)),
            Outcome::Attempted => {
                // A started proof cannot be abandoned for a weaker fallback.
                if matches!(self.state, State::Challenged(_))
                    || self.method + 1 == self.groups[self.group].len()
                {
                    State::Failed
                } else {
                    self.method += 1;
                    State::Ready(Self::ticket(self.groups[self.group][self.method]))
                }
            }
            Outcome::Success => {
                self.group += 1;
                self.method = 0;
                match self.groups.get(self.group) {
                    Some(group) => State::Ready(Self::ticket(group[0])),
                    None => State::Completed,
                }
            }
        };
        Ok(self.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Arc, Barrier, Mutex},
        thread,
        time::Duration,
    };

    const BINDING: Binding = Binding {
        realm: Uuid::from_u128(1),
        client: Uuid::from_u128(2),
        interaction: Uuid::from_u128(3),
    };

    const OWNER: Publisher = Publisher {
        realm: BINDING.realm,
        client: BINDING.client,
        principal: Uuid::from_u128(4),
    };

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn start(rules: Vec<Rule>) -> Result<Flow, Error> {
        let mut catalog = Catalog::new(OWNER)?;
        let draft = catalog.draft(OWNER, rules)?;
        catalog.publish(OWNER, draft)?;
        catalog.start_with_signals(
            BINDING,
            deadline(),
            Signals {
                binding: BINDING,
                new_device: false,
                elevated_risk: true,
            },
        )
    }

    fn current(flow: &mut Flow) -> Ticket {
        match flow.state(BINDING).unwrap() {
            State::Ready(t) | State::Challenged(t) => t,
            other => panic!("unexpected state {other:?}"),
        }
    }

    fn simple() -> Flow {
        start(vec![Rule::Required(Step::Password)]).unwrap()
    }

    #[test]
    fn bounded_predicates_reject_cycles_and_invalid_operands() {
        use Predicate::*;
        for when in [
            vec![],
            vec![NewDevice; MAX_NODES + 1],
            vec![And(0, 0)],
            vec![Or(1, 1), And(0, 0)],
            vec![NewDevice, Or(0, usize::MAX), ElevatedRisk],
        ] {
            assert!(matches!(
                start(vec![
                    Rule::Required(Step::Password),
                    Rule::Conditional {
                        step: Step::Mfa,
                        when
                    }
                ]),
                Err(Error::InvalidPlan)
            ));
        }
        assert!(start(vec![
            Rule::Required(Step::Password),
            Rule::Conditional {
                step: Step::Mfa,
                when: vec![NewDevice; MAX_NODES]
            },
        ])
        .is_ok());
    }

    #[test]
    fn signals_must_be_present_and_match_the_entire_binding() {
        let mut catalog = Catalog::new(OWNER).unwrap();
        let draft = catalog
            .draft(
                OWNER,
                vec![
                    Rule::Required(Step::Password),
                    Rule::Conditional {
                        step: Step::Mfa,
                        when: vec![Predicate::NewDevice],
                    },
                ],
            )
            .unwrap();
        catalog.publish(OWNER, draft).unwrap();
        assert!(matches!(
            catalog.start(BINDING, deadline()),
            Err(Error::Rejected)
        ));
        for binding in [
            Binding {
                realm: Uuid::new_v4(),
                ..BINDING
            },
            Binding {
                client: Uuid::new_v4(),
                ..BINDING
            },
            Binding {
                interaction: Uuid::new_v4(),
                ..BINDING
            },
        ] {
            let signals = Signals {
                binding,
                new_device: false,
                elevated_risk: false,
            };
            let Err(error) = catalog.start_with_signals(BINDING, deadline(), signals) else {
                panic!()
            };
            assert_eq!(format!("{error:?}"), "Rejected");
        }
    }

    #[test]
    fn concurrent_signal_snapshots_never_skip_required_factors() {
        use Predicate::*;
        let mut catalog = Catalog::new(OWNER).unwrap();
        let draft = catalog
            .draft(
                OWNER,
                vec![
                    Rule::Required(Step::Password),
                    Rule::Conditional {
                        step: Step::Consent,
                        when: vec![NewDevice, ElevatedRisk, Or(0, 1)],
                    },
                    Rule::Conditional {
                        step: Step::Passkey,
                        when: vec![NewDevice, ElevatedRisk, And(0, 1)],
                    },
                    Rule::Required(Step::Mfa),
                ],
            )
            .unwrap();
        catalog.publish(OWNER, draft).unwrap();
        let catalog = &catalog;
        thread::scope(|scope| {
            for new_device in [false, true] {
                for elevated_risk in [false, true] {
                    scope.spawn(move || {
                        let binding = Binding {
                            interaction: Uuid::new_v4(),
                            ..BINDING
                        };
                        let signals = Signals {
                            binding,
                            new_device,
                            elevated_risk,
                        };
                        let mut flow = catalog
                            .start_with_signals(binding, deadline(), signals)
                            .unwrap();
                        let mut expected = vec![Step::Password];
                        if new_device || elevated_risk {
                            expected.push(Step::Consent);
                        }
                        if new_device && elevated_risk {
                            expected.push(Step::Passkey);
                        }
                        expected.push(Step::Mfa);
                        for step in expected {
                            let State::Ready(ticket) = flow.state(binding).unwrap() else {
                                panic!()
                            };
                            assert_eq!(ticket.step(), step);
                            flow.apply(binding, ticket, Outcome::Success).unwrap();
                        }
                        assert_eq!(flow.state(binding), Ok(State::Completed));
                    });
                }
            }
        });
    }

    #[test]
    fn server_selects_steps_and_rotates_tickets() {
        let mut flow = start(vec![
            Rule::Conditional {
                step: Step::Identify,
                when: vec![Predicate::NewDevice],
            },
            Rule::Alternatives(vec![Step::Broker, Step::Passkey]),
            Rule::Conditional {
                step: Step::Mfa,
                when: vec![Predicate::ElevatedRisk],
            },
        ])
        .unwrap();
        assert_eq!(flow.version(), 1);
        let broker = current(&mut flow);
        assert_eq!(broker.step(), Step::Broker);
        flow.apply(BINDING, broker, Outcome::Attempted).unwrap();
        let passkey = current(&mut flow);
        assert_eq!(passkey.step(), Step::Passkey);
        let State::Challenged(proof) = flow.apply(BINDING, passkey, Outcome::Challenge).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            flow.apply(BINDING, passkey, Outcome::Success),
            Err(Error::Rejected)
        );
        flow.apply(BINDING, proof, Outcome::Success).unwrap();
        let mfa = current(&mut flow);
        assert_eq!(mfa.step(), Step::Mfa);
        assert_eq!(
            flow.apply(BINDING, mfa, Outcome::Success),
            Ok(State::Completed)
        );
        assert_eq!(flow.cancel(BINDING, mfa), Err(Error::Rejected));
    }

    #[test]
    fn malformed_plans_cannot_complete_without_authentication() {
        for rules in [
            vec![],
            vec![Rule::Required(Step::Identify)],
            vec![Rule::Conditional {
                step: Step::Password,
                when: vec![Predicate::NewDevice],
            }],
            vec![Rule::Alternatives(vec![])],
            vec![Rule::Alternatives(vec![Step::Passkey, Step::Passkey])],
            vec![Rule::Alternatives(vec![Step::Consent, Step::Broker])],
        ] {
            assert!(matches!(start(rules), Err(Error::InvalidPlan)));
        }
    }

    #[test]
    fn wrong_binding_or_step_does_not_consume_ticket_or_expose_ids() {
        let mut flow = simple();
        let t = current(&mut flow);
        assert_eq!(format!("{t:?}"), "Ticket { step: Password, .. }");
        for binding in [
            Binding {
                realm: Uuid::new_v4(),
                ..BINDING
            },
            Binding {
                client: Uuid::new_v4(),
                ..BINDING
            },
            Binding {
                interaction: Uuid::new_v4(),
                ..BINDING
            },
        ] {
            assert_eq!(flow.state(binding), Err(Error::Rejected));
            assert_eq!(flow.cancel(binding, t), Err(Error::Rejected));
            assert_eq!(
                flow.apply(binding, t, Outcome::Success),
                Err(Error::Rejected)
            );
        }
        assert_eq!(
            flow.apply(
                BINDING,
                Ticket {
                    step: Step::Consent,
                    ..t
                },
                Outcome::Success
            ),
            Err(Error::Rejected)
        );
        assert_eq!(flow.cancel(BINDING, t), Ok(State::Cancelled));
        assert_eq!(
            flow.apply(BINDING, t, Outcome::Success),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn expired_challenge_cannot_resume() {
        let mut flow = simple();
        let t = current(&mut flow);
        flow.apply(BINDING, t, Outcome::Challenge).unwrap();
        let proof = current(&mut flow);
        flow.deadline = Instant::now();
        assert_eq!(
            flow.apply(BINDING, proof, Outcome::Success),
            Err(Error::Rejected)
        );
        assert_eq!(flow.state(BINDING), Ok(State::Expired));
    }

    #[test]
    fn failures_and_abandoned_challenges_never_fall_back() {
        for outcome in [Outcome::Failure, Outcome::Attempted] {
            let mut flow =
                start(vec![Rule::Alternatives(vec![Step::Password, Step::Broker])]).unwrap();
            let t = current(&mut flow);
            flow.apply(BINDING, t, Outcome::Challenge).unwrap();
            let proof = current(&mut flow);
            assert_eq!(flow.apply(BINDING, proof, outcome), Ok(State::Failed));
            assert_eq!(
                flow.apply(BINDING, proof, Outcome::Success),
                Err(Error::Rejected)
            );
        }
    }

    #[test]
    fn exactly_one_concurrent_submission_completes() {
        let mut flow = simple();
        let ticket = current(&mut flow);
        let shared = Arc::new(Mutex::new(flow));
        let barrier = Arc::new(Barrier::new(2));
        let workers = [0, 1].map(|_| {
            let flow = Arc::clone(&shared);
            let gate = Arc::clone(&barrier);
            thread::spawn(move || {
                gate.wait();
                flow.lock()
                    .unwrap()
                    .apply(BINDING, ticket, Outcome::Success)
            })
        });
        let outcomes = workers.map(|w| w.join().unwrap());
        assert!(outcomes.contains(&Ok(State::Completed)));
        assert!(outcomes.contains(&Err(Error::Rejected)));
    }

    fn proposed(catalog: &Catalog, step: Step) -> Draft {
        catalog.draft(OWNER, vec![Rule::Required(step)]).unwrap()
    }

    #[test]
    fn in_flight_plan_survives_replacement_and_retirement() {
        let mut catalog = Catalog::new(OWNER).unwrap();
        let draft = catalog
            .draft(
                OWNER,
                vec![Rule::Required(Step::Password), Rule::Required(Step::Mfa)],
            )
            .unwrap();
        assert!(catalog.start(BINDING, deadline()).is_err());
        assert_eq!(catalog.publish(OWNER, draft), Ok(1));
        let mut old = catalog.start(BINDING, deadline()).unwrap();
        let password = current(&mut old);
        assert_eq!(
            catalog.publish(OWNER, proposed(&catalog, Step::Passkey)),
            Ok(2)
        );
        let mut new = catalog
            .start(
                Binding {
                    interaction: Uuid::new_v4(),
                    ..BINDING
                },
                deadline(),
            )
            .unwrap();
        assert_eq!(new.version(), 2);
        let binding = new.binding;
        assert!(matches!(new.state(binding), Ok(State::Ready(t)) if t.step() == Step::Passkey));
        let stale = proposed(&catalog, Step::Password);
        assert_eq!(catalog.retire(OWNER, 1), Err(Error::Rejected));
        catalog.retire(OWNER, 2).unwrap();
        assert!(catalog.start(BINDING, deadline()).is_err());
        assert_eq!(catalog.publish(OWNER, stale), Err(Error::Rejected));
        assert_eq!(old.version(), 1);
        old.apply(BINDING, password, Outcome::Success).unwrap();
        assert_eq!(current(&mut old).step(), Step::Mfa);
        assert_eq!(
            catalog.publish(OWNER, proposed(&catalog, Step::Broker)),
            Ok(4)
        );
    }

    #[test]
    fn invalid_or_foreign_drafts_leave_current_plan_unchanged() {
        let mut catalog = Catalog::new(OWNER).unwrap();
        let other = Catalog::new(OWNER).unwrap();
        catalog
            .publish(OWNER, proposed(&catalog, Step::Password))
            .unwrap();
        let valid = proposed(&catalog, Step::Broker);
        let mut invalid = proposed(&catalog, Step::Password);
        invalid.rules.clear();
        assert_eq!(catalog.publish(OWNER, invalid), Err(Error::InvalidPlan));
        assert_eq!(
            catalog.publish(OWNER, proposed(&other, Step::Passkey)),
            Err(Error::Rejected)
        );
        for actor in [
            Publisher {
                principal: Uuid::new_v4(),
                ..OWNER
            },
            Publisher {
                realm: Uuid::new_v4(),
                ..OWNER
            },
            Publisher {
                client: Uuid::new_v4(),
                ..OWNER
            },
        ] {
            assert!(catalog.draft(actor, vec![]).is_err());
            assert_eq!(
                catalog.publish(actor, proposed(&catalog, Step::Passkey)),
                Err(Error::Rejected)
            );
            assert_eq!(catalog.retire(actor, 1), Err(Error::Rejected));
        }
        for binding in [
            Binding {
                realm: Uuid::new_v4(),
                ..BINDING
            },
            Binding {
                client: Uuid::new_v4(),
                ..BINDING
            },
        ] {
            assert!(catalog.start(binding, deadline()).is_err());
        }
        assert_eq!(catalog.start(BINDING, deadline()).unwrap().version(), 1);
        assert_eq!(catalog.publish(OWNER, valid), Ok(2));
    }

    #[test]
    fn concurrent_publishers_cannot_overwrite_the_winner() {
        let catalog = Catalog::new(OWNER).unwrap();
        let drafts = [
            proposed(&catalog, Step::Password),
            proposed(&catalog, Step::Broker),
        ];
        let shared = Arc::new(Mutex::new(catalog));
        let barrier = Arc::new(Barrier::new(2));
        let workers = drafts.map(|draft| {
            let catalog = Arc::clone(&shared);
            let gate = Arc::clone(&barrier);
            thread::spawn(move || {
                gate.wait();
                catalog.lock().unwrap().publish(OWNER, draft)
            })
        });
        let outcomes = workers.map(|w| w.join().unwrap());
        assert!(outcomes.contains(&Ok(1)));
        assert!(outcomes.contains(&Err(Error::Rejected)));
    }
}
