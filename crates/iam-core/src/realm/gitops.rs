//! Reviewed, declarative changes to one realm from Git commits (#236).
//!
//! A planner proposes a commit, a different person approves that exact plan, and
//! apply succeeds only while the realm is still at the planned version. Reading
//! the repository and verifying the commit belong to the caller.
use super::{
    configuration::{changes, Change, Configuration, Error},
    settings::Settings,
    RealmState,
};
use crate::organization::RealmUser;
use uuid::Uuid;

#[derive(Clone)]
pub struct Plan {
    pub id: Uuid,
    /// Full Git object ID, 40 or 64 lowercase hexadecimal characters.
    pub commit: String,
    /// Live version that this plan would replace.
    pub base: i64,
    pub changes: Vec<Change>,
    desired: Settings,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Drift {
    NeverApplied,
    InSync,
    /// Changes needed to return to the last applied commit.
    Drifted(Vec<Change>),
}

struct Applied {
    commit: String,
    version: i64,
    values: Settings,
}

pub struct Controller {
    configuration: Configuration,
    planner: RealmUser,
    reviewer: RealmUser,
    pending: Option<(Plan, bool)>,
    applied: Option<Applied>,
}

impl Controller {
    pub fn new(
        configuration: Configuration,
        planner: RealmUser,
        reviewer: RealmUser,
    ) -> Result<Self, Error> {
        let realm = configuration.manager.realm;
        if planner == reviewer
            || [planner, reviewer]
                .iter()
                .any(|user| user.realm != realm || user.user.is_nil())
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            configuration,
            planner,
            reviewer,
            pending: None,
            applied: None,
        })
    }

    fn live(
        &self,
        caller: Option<RealmUser>,
        allowed: &[RealmUser],
        state: RealmState,
    ) -> Result<(i64, Settings), Error> {
        if caller.is_none_or(|caller| !allowed.contains(&caller)) {
            return Err(Error::Denied);
        }
        self.configuration.current(state)
    }

    /// Replaces any earlier plan and its approval, but only if the input is valid.
    pub fn plan(
        &mut self,
        caller: Option<RealmUser>,
        state: RealmState,
        commit: &str,
        text: &str,
    ) -> Result<&Plan, Error> {
        self.live(caller, &[self.planner], state)?;
        if !matches!(commit.len(), 40 | 64)
            || !commit
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Invalid { line: 0 });
        }
        let (document, _, result) = self.configuration.check(state, text)?;
        let plan = Plan {
            id: Uuid::new_v4(),
            commit: commit.to_owned(),
            base: result.version,
            changes: result.changes,
            desired: document.values,
        };
        Ok(&self.pending.insert((plan, false)).0)
    }

    /// Show the reviewer this plan, not a description supplied by the planner.
    pub fn pending(
        &self,
        caller: Option<RealmUser>,
        state: RealmState,
    ) -> Result<Option<&Plan>, Error> {
        self.live(caller, &[self.planner, self.reviewer], state)?;
        Ok(self.pending.as_ref().map(|(plan, _)| plan))
    }

    pub fn approve(
        &mut self,
        caller: Option<RealmUser>,
        state: RealmState,
        id: Uuid,
    ) -> Result<(), Error> {
        self.live(caller, &[self.reviewer], state)?;
        match &mut self.pending {
            Some((plan, approved)) if plan.id == id => {
                *approved = true;
                Ok(())
            }
            _ => Err(Error::Conflict),
        }
    }

    /// Consumes the approval. A conflict means that a new plan is needed.
    pub fn apply(
        &mut self,
        caller: Option<RealmUser>,
        state: RealmState,
        id: Uuid,
    ) -> Result<i64, Error> {
        self.live(caller, &[self.planner], state)?;
        match &self.pending {
            Some((plan, true)) if plan.id == id => (),
            Some((plan, false)) if plan.id == id => return Err(Error::Denied),
            _ => return Err(Error::Conflict),
        }
        let (plan, _) = self.pending.take().ok_or(Error::Conflict)?;
        let version = self.configuration.replace(state, plan.base, plan.desired)?;
        self.applied = Some(Applied {
            commit: plan.commit,
            version,
            values: plan.desired,
        });
        Ok(version)
    }

    /// Commit and realm version of the last successful apply.
    pub fn applied(&self) -> Option<(&str, i64)> {
        self.applied
            .as_ref()
            .map(|applied| (applied.commit.as_str(), applied.version))
    }

    /// Compare live values with the last applied commit. Run on a schedule.
    pub fn drift(&self, caller: Option<RealmUser>, state: RealmState) -> Result<Drift, Error> {
        let (_, live) = self.live(caller, &[self.planner, self.reviewer], state)?;
        let Some(applied) = &self.applied else {
            return Ok(Drift::NeverApplied);
        };
        let changes = changes(live, applied.values);
        Ok(if changes.is_empty() {
            Drift::InSync
        } else {
            Drift::Drifted(changes)
        })
    }

    /// The realm administrator can still act directly. It appears as drift.
    pub fn emergency_change(
        &mut self,
        caller: Option<RealmUser>,
        state: RealmState,
        expected: i64,
        values: Settings,
    ) -> Result<i64, Error> {
        self.configuration.read(caller, state)?;
        self.configuration.replace(state, expected, values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::{
        configuration::tests::{configuration, EAST, INITIAL, MANAGER},
        RealmState::{Active, Disabled},
    };
    use std::{sync::Mutex, thread};

    const fn user(id: u128) -> RealmUser {
        RealmUser {
            realm: EAST,
            user: Uuid::from_u128(id),
        }
    }
    const PLANNER: RealmUser = user(11);
    const REVIEWER: RealmUser = user(12);
    const FIRST: &str = "1111111111111111111111111111111111111111";
    const SECOND: &str = "2222222222222222222222222222222222222222";

    fn controller() -> Controller {
        Controller::new(configuration(), PLANNER, REVIEWER).unwrap()
    }
    fn document(minimum: usize) -> String {
        format!(
            "authika-config=1\nrealm={EAST}\nversion=*\npassword_minimum={minimum}\n\
             idle_seconds=300\nabsolute_seconds=3600\n"
        )
    }
    fn ship(c: &mut Controller, commit: &str, minimum: usize) -> i64 {
        let id = c
            .plan(Some(PLANNER), Active, commit, &document(minimum))
            .unwrap()
            .id;
        c.approve(Some(REVIEWER), Active, id).unwrap();
        c.apply(Some(PLANNER), Active, id).unwrap()
    }

    #[test]
    fn applies_only_the_approved_plan_once() {
        let mut c = controller();
        let plan = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .clone();
        assert_eq!((plan.base, plan.commit.as_str()), (0, FIRST));
        assert_eq!(plan.changes.len(), 1);
        assert_eq!(c.apply(Some(PLANNER), Active, plan.id), Err(Error::Denied));
        assert_eq!(c.approve(Some(REVIEWER), Active, plan.id), Ok(()));
        assert_eq!(c.apply(Some(PLANNER), Active, plan.id), Ok(1));
        assert_eq!(
            c.apply(Some(PLANNER), Active, plan.id),
            Err(Error::Conflict)
        );
        assert_eq!(c.applied(), Some((FIRST, 1)));
    }

    #[test]
    fn a_new_plan_discards_the_earlier_approval() {
        let mut c = controller();
        let first = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .id;
        c.approve(Some(REVIEWER), Active, first).unwrap();
        // Same commit and content still need a fresh decision.
        let second = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .id;
        assert_eq!(c.apply(Some(PLANNER), Active, first), Err(Error::Conflict));
        assert_eq!(c.apply(Some(PLANNER), Active, second), Err(Error::Denied));
        assert_eq!(
            c.approve(Some(REVIEWER), Active, first),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn detects_drift_and_restores_through_a_new_plan() {
        let mut c = controller();
        assert_eq!(c.drift(Some(PLANNER), Active), Ok(Drift::NeverApplied));
        ship(&mut c, FIRST, 20);
        assert_eq!(c.drift(Some(REVIEWER), Active), Ok(Drift::InSync));
        // Someone edits the realm directly.
        c.emergency_change(Some(MANAGER), Active, 1, INITIAL)
            .unwrap();
        let Ok(Drift::Drifted(changes)) = c.drift(Some(PLANNER), Active) else {
            panic!()
        };
        assert_eq!((changes[0].from, changes[0].to), (15, 20));
        assert_eq!(ship(&mut c, FIRST, 20), 3);
        assert_eq!(c.drift(Some(PLANNER), Active), Ok(Drift::InSync));
        // Rollback is another reviewed commit.
        assert_eq!(ship(&mut c, SECOND, 15), 4);
        assert_eq!(c.applied(), Some((SECOND, 4)));
    }

    #[test]
    fn a_change_after_planning_invalidates_the_approval() {
        let mut c = controller();
        let id = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .id;
        c.approve(Some(REVIEWER), Active, id).unwrap();
        c.emergency_change(
            Some(MANAGER),
            Active,
            0,
            Settings {
                password_minimum: 30,
                ..INITIAL
            },
        )
        .unwrap();
        assert_eq!(c.apply(Some(PLANNER), Active, id), Err(Error::Conflict));
        assert_eq!(c.applied(), None);
        // A pinned document must match the live version when planned.
        let stale = document(20).replace("version=*", "version=0");
        assert_eq!(
            c.plan(Some(PLANNER), Active, FIRST, &stale).err(),
            Some(Error::Conflict)
        );
    }

    #[test]
    fn separates_duties_and_denies_other_callers() {
        for (planner, reviewer) in [
            (PLANNER, PLANNER),
            (
                PLANNER,
                RealmUser {
                    realm: Uuid::from_u128(9),
                    ..REVIEWER
                },
            ),
            (user(0), REVIEWER),
        ] {
            assert!(Controller::new(configuration(), planner, reviewer).is_err());
        }
        let mut c = controller();
        let id = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .id;
        for caller in [None, Some(PLANNER), Some(MANAGER)] {
            assert_eq!(c.approve(caller, Active, id), Err(Error::Denied));
        }
        c.approve(Some(REVIEWER), Active, id).unwrap();
        for (caller, state) in [
            (None, Active),
            (Some(REVIEWER), Active),
            (Some(PLANNER), Disabled),
        ] {
            assert_eq!(c.apply(caller, state, id), Err(Error::Denied));
            assert_eq!(
                c.plan(caller, state, FIRST, "bad").err(),
                Some(Error::Denied)
            );
        }
        assert_eq!(c.drift(Some(user(77)), Active), Err(Error::Denied));
        assert_eq!(
            c.emergency_change(Some(PLANNER), Active, 0, INITIAL),
            Err(Error::Denied)
        );
    }

    #[test]
    fn malformed_input_and_secrets_keep_the_pending_plan() {
        let mut c = controller();
        let id = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .id;
        for commit in ["", "main", &FIRST[1..], &FIRST.replace('1', "G")] {
            assert_eq!(
                c.plan(Some(PLANNER), Active, commit, &document(20)).err(),
                Some(Error::Invalid { line: 0 })
            );
        }
        let secret = format!("{}client_secret=synthetic\n", document(20));
        assert_eq!(
            c.plan(Some(PLANNER), Active, FIRST, &secret).err(),
            Some(Error::Secret { line: 7 })
        );
        assert_eq!(c.approve(Some(REVIEWER), Active, id), Ok(()));
    }

    #[test]
    fn concurrent_apply_changes_the_realm_once() {
        let mut c = controller();
        let id = c
            .plan(Some(PLANNER), Active, FIRST, &document(20))
            .unwrap()
            .id;
        c.approve(Some(REVIEWER), Active, id).unwrap();
        let c = Mutex::new(c);
        let results = thread::scope(|s| {
            [(); 4]
                .map(|_| s.spawn(|| c.lock().unwrap().apply(Some(PLANNER), Active, id)))
                .map(|w| w.join().unwrap())
        });
        assert_eq!(results.iter().filter(|r| **r == Ok(1)).count(), 1);
        assert_eq!(c.lock().unwrap().applied(), Some((FIRST, 1)));
    }
}
