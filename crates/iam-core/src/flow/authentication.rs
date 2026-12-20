//! Realm-wide constraints over independently versioned client catalogs.
//! All identities, lifecycle states and provider records are trusted inputs.
use super::{Binding, Catalog, Error, Flow, Plan, Rule, Signals, Step};
use crate::realm::RealmState;
use std::{collections::HashMap, time::Instant};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Minimum {
    Primary,
    MultiFactor,
}

#[derive(Clone, Copy)]
pub struct Provider {
    pub realm: Uuid,
    pub id: Uuid,
    pub enabled: bool,
}

impl Provider {
    fn valid(self, realm: Uuid) -> bool {
        self.realm == realm && !self.id.is_nil() && self.enabled
    }
}

pub struct Policy {
    pub minimum: Minimum,
    pub providers: Vec<Provider>,
}

impl Policy {
    fn accepts(&self, plan: &Plan) -> bool {
        let mut primary = false;

        for rule in &plan.rules {
            let broker = match rule {
                Rule::Required(step) => {
                    primary |= Plan::primary(step);
                    *step == Step::Broker
                }
                Rule::Alternatives(steps) => {
                    primary |= steps.iter().all(Plan::primary);
                    steps.contains(&Step::Broker)
                }
                Rule::Conditional { step, .. } => *step == Step::Broker,
            };
            if broker && self.providers.is_empty() {
                return false;
            }
        }
        primary && (self.minimum == Minimum::Primary || Self::requires_mfa(plan))
    }

    fn requires_mfa(plan: &Plan) -> bool {
        let mut primary = false;
        for rule in &plan.rules {
            match rule {
                Rule::Required(Step::Mfa) if primary => return true,
                Rule::Required(step) => primary |= Plan::primary(step),
                Rule::Alternatives(steps) => primary |= steps.iter().all(Plan::primary),
                _ => {}
            }
        }
        false
    }
}

/// Only built-in layouts are configurable. Neither can hide required steps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Presentation {
    Standard,
    Compact,
}

#[derive(Clone, Copy)]
pub struct ClientOverride {
    pub minimum: Minimum,
    pub presentation: Presentation,
}

impl ClientOverride {
    fn accepts(self, floor: Minimum, plan: &Plan) -> bool {
        (floor == Minimum::Primary || self.minimum == Minimum::MultiFactor)
            && (self.minimum == Minimum::Primary || Policy::requires_mfa(plan))
    }
}

/// Compare only within trusted server code. Do not serialize catalog IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EffectivePolicy {
    generation: Uuid,
    catalog: Uuid,
    pub realm_revision: u64,
    pub flow_version: u64,
    pub minimum: Minimum,
    pub presentation: Presentation,
}

/// One authoritative instance per realm. No configuration means no starts.
pub struct RealmAuthentication {
    generation: Uuid,
    realm: Uuid,
    administrator: Uuid,
    revision: u64,
    providers: Vec<Uuid>,
    minimum: Minimum,
    overrides: HashMap<Uuid, ClientOverride>,
    // Client -> (catalog identity, approved active version).
    pins: HashMap<Uuid, (Uuid, u64)>,
}

impl RealmAuthentication {
    pub fn new(realm: Uuid, administrator: Uuid) -> Result<Self, Error> {
        if realm.is_nil() || administrator.is_nil() {
            return Err(Error::Rejected);
        }
        Ok(Self {
            generation: Uuid::new_v4(),
            realm,
            administrator,
            revision: 0,
            providers: Vec::new(),
            minimum: Minimum::Primary,
            overrides: HashMap::new(),
            pins: HashMap::new(),
        })
    }

    /// Validate every client against the same floor before replacing the snapshot.
    pub fn publish(
        &mut self,
        scope: Uuid,
        state: RealmState,
        actor: Uuid,
        expected: u64,
        policy: Policy,
        clients: &[(&Catalog, u64)],
    ) -> Result<u64, Error> {
        if scope != self.realm
            || state.require_active().is_err()
            || actor != self.administrator
            || expected != self.revision
        {
            return Err(Error::Rejected);
        }
        let next = expected.checked_add(1).ok_or(Error::Rejected)?;
        if policy.providers.len() > 64 || clients.is_empty() {
            return Err(Error::InvalidPlan);
        }
        let mut providers = Vec::new();
        for provider in &policy.providers {
            if !provider.valid(scope) || providers.contains(&provider.id) {
                return Err(Error::InvalidPlan);
            }
            providers.push(provider.id);
        }
        let mut pins = HashMap::new();
        for &(catalog, version) in clients {
            if catalog.owner.realm != scope {
                return Err(Error::Rejected);
            }
            let plan = catalog.active.as_ref().ok_or(Error::Rejected)?;
            if plan.version != version
                || !policy.accepts(plan)
                || self
                    .overrides
                    .get(&catalog.owner.client)
                    .is_some_and(|rule| !rule.accepts(policy.minimum, plan))
                || pins
                    .insert(catalog.owner.client, (catalog.id, version))
                    .is_some()
            {
                return Err(Error::InvalidPlan);
            }
        }
        if self
            .overrides
            .keys()
            .any(|client| !pins.contains_key(client))
        {
            return Err(Error::InvalidPlan);
        }
        self.minimum = policy.minimum;
        self.pins = pins;
        self.providers = providers;
        self.revision = next;
        Ok(next)
    }

    /// Revalidate the exact published client catalog under the realm revision.
    pub fn set_override(
        &mut self,
        state: RealmState,
        actor: Uuid,
        expected: u64,
        catalog: &Catalog,
        rule: Option<ClientOverride>,
    ) -> Result<u64, Error> {
        let client = catalog.owner.client;
        if state.require_active().is_err()
            || actor != self.administrator
            || expected != self.revision
            || catalog.owner.realm != self.realm
            || self.pins.get(&client) != Some(&(catalog.id, catalog.revision))
        {
            return Err(Error::Rejected);
        }
        let next = expected.checked_add(1).ok_or(Error::Rejected)?;
        let plan = catalog.active.as_ref().ok_or(Error::Rejected)?;
        match rule {
            Some(value) if !value.accepts(self.minimum, plan) => return Err(Error::InvalidPlan),
            Some(value) => {
                self.overrides.insert(client, value);
            }
            None => {
                self.overrides.remove(&client);
            }
        }
        self.revision = next;
        Ok(next)
    }

    /// Resolve once under the same read lock used to start the interaction.
    pub fn effective(
        &self,
        state: RealmState,
        catalog: &Catalog,
    ) -> Result<EffectivePolicy, Error> {
        let client = catalog.owner.client;
        if state.require_active().is_err()
            || catalog.owner.realm != self.realm
            || self.pins.get(&client) != Some(&(catalog.id, catalog.revision))
        {
            return Err(Error::Rejected);
        }
        let plan = catalog.active.as_ref().ok_or(Error::Rejected)?;
        let rule = self
            .overrides
            .get(&client)
            .copied()
            .unwrap_or(ClientOverride {
                minimum: self.minimum,
                presentation: Presentation::Standard,
            });
        if !rule.accepts(self.minimum, plan) {
            return Err(Error::InvalidPlan);
        }
        Ok(EffectivePolicy {
            generation: self.generation,
            catalog: catalog.id,
            realm_revision: self.revision,
            flow_version: plan.version,
            minimum: rule.minimum,
            presentation: rule.presentation,
        })
    }

    pub fn presentation(
        &self,
        state: RealmState,
        catalog: &Catalog,
    ) -> Result<Presentation, Error> {
        Ok(self.effective(state, catalog)?.presentation)
    }

    pub fn start(
        &self,
        state: RealmState,
        catalog: &Catalog,
        binding: Binding,
        deadline: Instant,
        signals: Option<Signals>,
        provider: Option<Provider>,
    ) -> Result<Flow, Error> {
        self.effective(state, catalog)?;
        let mut flow = catalog.begin(binding, deadline, signals)?;
        let broker = flow
            .groups
            .iter()
            .any(|group| group.contains(&Step::Broker));
        flow.provider = match (broker, provider) {
            (false, None) => None,
            (true, Some(p)) if p.valid(self.realm) && self.providers.contains(&p.id) => Some(p.id),
            _ => return Err(Error::Rejected),
        };
        Ok(flow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{Predicate, Publisher};
    use std::{sync::Mutex, thread, time::Duration};
    use RealmState::{Active, Disabled};
    use Rule::{Alternatives, Conditional, Required};
    use Step::{Broker, Mfa, Password};

    const EAST: Uuid = Uuid::from_u128(1);
    const WEST: Uuid = Uuid::from_u128(2);
    const OWNER: Publisher = Publisher {
        realm: EAST,
        client: Uuid::from_u128(3),
        principal: Uuid::from_u128(4),
    };
    const BINDING: Binding = Binding {
        realm: EAST,
        client: OWNER.client,
        interaction: Uuid::from_u128(5),
    };
    const IDP: Provider = Provider {
        realm: EAST,
        id: Uuid::from_u128(6),
        enabled: true,
    };

    fn realm() -> RealmAuthentication {
        RealmAuthentication::new(EAST, OWNER.principal).unwrap()
    }

    fn catalog(owner: Publisher, rules: Vec<Rule>) -> Catalog {
        let mut c = Catalog::new(owner).unwrap();
        let draft = c.draft(owner, rules).unwrap();
        c.publish(owner, draft).unwrap();
        c
    }

    fn strict() -> Policy {
        Policy {
            minimum: Minimum::MultiFactor,
            providers: vec![IDP],
        }
    }

    fn start(
        realm: &RealmAuthentication,
        c: &Catalog,
        provider: Option<Provider>,
    ) -> Result<Flow, Error> {
        realm.start(
            Active,
            c,
            BINDING,
            Instant::now() + Duration::from_secs(60),
            None,
            provider,
        )
    }

    #[test]
    fn rejects_downgrades_and_checks_every_client_before_commit() {
        let mut auth = realm();
        let strong = catalog(
            OWNER,
            vec![Alternatives(vec![Password, Broker]), Required(Mfa)],
        );
        auth.publish(EAST, Active, OWNER.principal, 0, strict(), &[(&strong, 1)])
            .unwrap();
        for rules in [
            vec![Required(Password)],
            vec![Required(Mfa), Required(Password)],
            vec![Required(Password), Alternatives(vec![Broker, Mfa])],
            vec![
                Required(Password),
                Conditional {
                    step: Mfa,
                    when: vec![Predicate::NewDevice],
                },
            ],
        ] {
            let weak = catalog(
                Publisher {
                    client: Uuid::from_u128(7),
                    ..OWNER
                },
                rules,
            );
            assert_eq!(
                auth.publish(
                    EAST,
                    Active,
                    OWNER.principal,
                    1,
                    strict(),
                    &[(&strong, 1), (&weak, 1)]
                ),
                Err(Error::InvalidPlan)
            );
        }
        assert_eq!(auth.revision, 1);
        assert!(start(&auth, &strong, Some(IDP)).is_ok());
    }

    #[test]
    fn checks_broker_membership_and_status_at_publication_and_start() {
        let mut auth = realm();
        let c = catalog(OWNER, vec![Required(Broker), Required(Mfa)]);
        let invalid = [
            Provider { realm: WEST, ..IDP },
            Provider {
                enabled: false,
                ..IDP
            },
            Provider {
                id: Uuid::nil(),
                ..IDP
            },
        ];
        for providers in
            invalid
                .map(|p| vec![p])
                .into_iter()
                .chain([vec![], vec![IDP, IDP], vec![IDP; 65]])
        {
            assert_eq!(
                auth.publish(
                    EAST,
                    Active,
                    OWNER.principal,
                    0,
                    Policy {
                        providers,
                        ..strict()
                    },
                    &[(&c, 1)]
                ),
                Err(Error::InvalidPlan)
            );
        }
        auth.publish(EAST, Active, OWNER.principal, 0, strict(), &[(&c, 1)])
            .unwrap();
        for p in invalid.into_iter().chain([Provider {
            id: Uuid::from_u128(9),
            ..IDP
        }]) {
            assert!(matches!(start(&auth, &c, Some(p)), Err(Error::Rejected)));
        }
        assert!(start(&auth, &c, None).is_err());
        let flow = start(&auth, &c, Some(IDP)).unwrap();
        assert_eq!(flow.provider(BINDING), Ok(Some(IDP.id)));
        assert_eq!(
            flow.provider(Binding {
                realm: WEST,
                ..BINDING
            }),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn rejects_untrusted_actor_disabled_realm_and_stale_or_replaced_catalogs() {
        let mut auth = realm();
        let mut c = catalog(OWNER, vec![Required(Password)]);
        let policy = || Policy {
            minimum: Minimum::Primary,
            providers: vec![],
        };
        for (scope, state, actor) in [
            (WEST, Active, OWNER.principal),
            (EAST, Disabled, OWNER.principal),
            (EAST, Active, WEST),
        ] {
            let error = auth
                .publish(scope, state, actor, 0, policy(), &[])
                .unwrap_err();
            assert_eq!(format!("{error:?}"), "Rejected");
        }
        let foreign = catalog(
            Publisher {
                realm: WEST,
                ..OWNER
            },
            vec![Required(Password)],
        );
        assert_eq!(
            auth.publish(EAST, Active, OWNER.principal, 0, policy(), &[(&foreign, 1)]),
            Err(Error::Rejected)
        );
        for clients in [vec![], vec![(&c, 0)], vec![(&c, 2)], vec![(&c, 1), (&c, 1)]] {
            assert_eq!(
                auth.publish(EAST, Active, OWNER.principal, 0, policy(), &clients),
                Err(Error::InvalidPlan)
            );
        }
        assert!(start(&auth, &c, None).is_err());
        auth.publish(EAST, Active, OWNER.principal, 0, policy(), &[(&c, 1)])
            .unwrap();
        let pinned = start(&auth, &c, None).unwrap();
        assert!(auth
            .start(
                Disabled,
                &c,
                BINDING,
                Instant::now() + Duration::from_secs(60),
                None,
                None
            )
            .is_err());
        assert!(start(&auth, &catalog(OWNER, vec![Required(Password)]), None).is_err());
        let draft = c.draft(OWNER, vec![Required(Password)]).unwrap();
        c.publish(OWNER, draft).unwrap();
        assert!(start(&auth, &c, None).is_err());
        auth.publish(EAST, Active, OWNER.principal, 1, policy(), &[(&c, 2)])
            .unwrap();
        c.retire(OWNER, 2).unwrap();
        assert!(start(&auth, &c, None).is_err());
        assert_eq!(pinned.version(), 1);
    }

    #[test]
    fn same_revision_publications_have_one_winner() {
        let auth = Mutex::new(realm());
        let c = catalog(OWNER, vec![Required(Password), Required(Mfa)]);
        thread::scope(|s| {
            let publish = || {
                auth.lock()
                    .unwrap()
                    .publish(EAST, Active, OWNER.principal, 0, strict(), &[(&c, 1)])
            };
            let a = s.spawn(publish);
            let b = s.spawn(publish);
            let results = [a.join().unwrap(), b.join().unwrap()];
            assert!(results.contains(&Ok(1)));
            assert!(results.contains(&Err(Error::Rejected)));
        });
    }

    #[test]
    fn client_override_cannot_be_bypassed_by_republication() {
        let mut auth = realm();
        let strong = catalog(OWNER, vec![Required(Password), Required(Mfa)]);
        let weak = catalog(OWNER, vec![Required(Password)]);

        let base = || Policy {
            minimum: Minimum::Primary,
            providers: vec![],
        };
        let rule = ClientOverride {
            minimum: Minimum::MultiFactor,
            presentation: Presentation::Compact,
        };
        auth.publish(EAST, Active, OWNER.principal, 0, base(), &[(&weak, 1)])
            .unwrap();
        assert_eq!(
            auth.set_override(Active, OWNER.principal, 1, &weak, Some(rule)),
            Err(Error::InvalidPlan)
        );
        auth.publish(EAST, Active, OWNER.principal, 1, base(), &[(&strong, 1)])
            .unwrap();
        assert_eq!(
            auth.set_override(Active, OWNER.principal, 2, &strong, Some(rule)),
            Ok(3)
        );
        assert_eq!(
            auth.publish(EAST, Active, OWNER.principal, 3, base(), &[(&weak, 1)]),
            Err(Error::InvalidPlan)
        );
        let other = catalog(
            Publisher {
                client: Uuid::from_u128(12),
                ..OWNER
            },
            vec![Required(Password)],
        );
        assert_eq!(
            auth.publish(EAST, Active, OWNER.principal, 3, base(), &[(&other, 1)]),
            Err(Error::InvalidPlan)
        );
        assert_eq!(
            auth.presentation(Active, &strong),
            Ok(Presentation::Compact)
        );
        assert_eq!(auth.presentation(Active, &weak), Err(Error::Rejected));
        assert!(start(&auth, &strong, None).is_ok());
    }

    #[test]
    fn override_checks_scope_actor_floor_and_competing_edits() {
        let mut auth = realm();
        let strong = catalog(OWNER, vec![Required(Password), Required(Mfa)]);
        let foreign = catalog(
            Publisher {
                realm: WEST,
                ..OWNER
            },
            vec![Required(Password)],
        );
        auth.publish(EAST, Active, OWNER.principal, 0, strict(), &[(&strong, 1)])
            .unwrap();
        let weak = ClientOverride {
            minimum: Minimum::Primary,
            presentation: Presentation::Compact,
        };
        assert_eq!(
            auth.set_override(Active, OWNER.principal, 1, &strong, Some(weak)),
            Err(Error::InvalidPlan)
        );
        for (state, actor, c) in [
            (Disabled, OWNER.principal, &strong),
            (Active, WEST, &strong),
            (Active, OWNER.principal, &foreign),
        ] {
            assert_eq!(
                auth.set_override(state, actor, 1, c, None),
                Err(Error::Rejected)
            );
        }
        let shared = Mutex::new(auth);
        thread::scope(|s| {
            let edit = || {
                shared.lock().unwrap().set_override(
                    Active,
                    OWNER.principal,
                    1,
                    &strong,
                    Some(ClientOverride {
                        minimum: Minimum::MultiFactor,
                        ..weak
                    }),
                )
            };
            let a = s.spawn(edit);
            let b = s.spawn(edit);
            let results = [a.join().unwrap(), b.join().unwrap()];
            assert!(results.contains(&Ok(2)) && results.contains(&Err(Error::Rejected)));
        });
        let mut auth = shared.into_inner().unwrap();
        assert_eq!(
            auth.set_override(Active, OWNER.principal, 2, &strong, None),
            Ok(3)
        );
        assert_eq!(
            auth.presentation(Active, &strong),
            Ok(Presentation::Standard)
        );
    }

    #[test]
    fn effective_snapshot_tracks_both_revisions_and_rejects_retirement() {
        let mut auth = realm();
        let mut c = catalog(OWNER, vec![Required(Password), Required(Mfa)]);
        let floor = || Policy {
            minimum: Minimum::Primary,
            providers: vec![],
        };
        assert!(auth.effective(Active, &c).is_err());
        auth.publish(EAST, Active, OWNER.principal, 0, floor(), &[(&c, 1)])
            .unwrap();
        let before = auth.effective(Active, &c).unwrap();
        assert!(before.minimum == Minimum::Primary);
        assert!(before.presentation == Presentation::Standard);
        assert!(auth.effective(Disabled, &c).is_err());
        let rule = ClientOverride {
            minimum: Minimum::MultiFactor,
            presentation: Presentation::Compact,
        };
        auth.set_override(Active, OWNER.principal, 1, &c, Some(rule))
            .unwrap();
        let after = auth.effective(Active, &c).unwrap();
        assert!(before != after && after.minimum == Minimum::MultiFactor);
        assert_eq!((after.realm_revision, after.flow_version), (2, 1));
        assert!(auth
            .set_override(Active, OWNER.principal, 1, &c, None)
            .is_err());
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| assert!(auth.effective(Active, &c).unwrap() == after));
            }
        });
        let draft = c
            .draft(OWNER, vec![Required(Password), Required(Mfa)])
            .unwrap();
        c.publish(OWNER, draft).unwrap();
        assert!(auth.effective(Active, &c).is_err());
        auth.publish(EAST, Active, OWNER.principal, 2, floor(), &[(&c, 2)])
            .unwrap();
        let updated = auth.effective(Active, &c).unwrap();
        assert_eq!((updated.realm_revision, updated.flow_version), (3, 2));
        assert!(updated.minimum == Minimum::MultiFactor);
        c.retire(OWNER, 2).unwrap();
        assert!(auth.effective(Active, &c).is_err());
        assert!(start(&auth, &c, None).is_err());
    }
}
