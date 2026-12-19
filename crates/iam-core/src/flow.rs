//! In-memory transition model only. The caller owns authenticated context,
//! policy evaluation, proof verification and a single authoritative instance.
use std::{fmt, sync::Arc, time::Instant};
use uuid::Uuid;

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

/// The server resolves conditions once, before starting this interaction.
pub enum Rule {
    Required(Step),
    Conditional {
        step: Step,
        applies: bool,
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
    groups: Vec<Vec<Step>>,
}

impl Plan {
    fn validate(version: u64, rules: Vec<Rule>) -> Result<Self, Error> {
        if rules.len() > 64 {
            return Err(Error::InvalidPlan);
        }
        let mut groups = Vec::new();
        for rule in rules {
            let group = match rule {
                Rule::Required(step)
                | Rule::Conditional {
                    step,
                    applies: true,
                } => vec![step],
                Rule::Conditional { applies: false, .. } => continue,
                Rule::Alternatives(steps) => {
                    if !(2..=6).contains(&steps.len())
                        || steps
                            .iter()
                            .enumerate()
                            .any(|(i, s)| steps[..i].contains(s))
                    {
                        return Err(Error::InvalidPlan);
                    }
                    steps
                }
            };
            groups.push(group);
        }
        // Every possible path must include a primary authentication method.
        if !groups.iter().any(|g| {
            g.iter()
                .all(|step| matches!(step, Step::Password | Step::Broker | Step::Passkey))
        }) {
            return Err(Error::InvalidPlan);
        }
        Ok(Self { version, groups })
    }
}

/// One authoritative policy stream per realm and client. Retiring advances
/// the revision too, so no outstanding draft can resurrect retired rules.
pub struct Catalog {
    id: Uuid,
    owner: Publisher,
    revision: u64,
    active: Option<Arc<Plan>>,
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
        self.active = Some(Arc::new(plan));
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
        if binding.realm != self.owner.realm
            || binding.client != self.owner.client
            || binding.interaction.is_nil()
            || deadline <= Instant::now()
        {
            return Err(Error::Rejected);
        }
        let plan = self.active.as_ref().ok_or(Error::Rejected)?;
        Ok(Flow {
            binding,
            deadline,
            plan: Arc::clone(plan),
            group: 0,
            method: 0,
            state: State::Ready(Flow::ticket(plan.groups[0][0])),
        })
    }
}

/// Never clone an in-flight interaction. Every mutation requires exclusive
/// access and the ticket returned by the immediately preceding transition.
pub struct Flow {
    binding: Binding,
    plan: Arc<Plan>,
    deadline: Instant,
    group: usize,
    method: usize,
    state: State,
}

impl Flow {
    pub fn version(&self) -> u64 {
        self.plan.version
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
                    || self.method + 1 == self.plan.groups[self.group].len()
                {
                    State::Failed
                } else {
                    self.method += 1;
                    State::Ready(Self::ticket(self.plan.groups[self.group][self.method]))
                }
            }
            Outcome::Success => {
                self.group += 1;
                self.method = 0;
                match self.plan.groups.get(self.group) {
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
        sync::{Barrier, Mutex},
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
        catalog.start(BINDING, deadline())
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
    fn server_selects_steps_and_rotates_tickets() {
        let mut flow = start(vec![
            Rule::Conditional {
                step: Step::Identify,
                applies: false,
            },
            Rule::Alternatives(vec![Step::Broker, Step::Passkey]),
            Rule::Conditional {
                step: Step::Mfa,
                applies: true,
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
                applies: false,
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
