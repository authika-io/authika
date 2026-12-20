//! Account-scoped credential references for change and recovery.
use crate::realm::RealmState;
use std::collections::{HashSet, VecDeque};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Account {
    pub realm: Uuid,
    pub user: Uuid,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

/// The trusted verifier compares the exact staged replacement to each entry.
pub enum Comparison {
    Different,
    Reused,
    Unavailable,
}

pub struct History {
    account: Account,
    pub(super) revision: u64,
    limit: usize,
    pub(super) entries: VecDeque<Uuid>,
}

impl History {
    /// Load current first, followed by the most recent prior credentials.
    pub fn load(
        account: Account,
        revision: u64,
        prior_limit: usize,
        entries: &[Uuid],
    ) -> Result<Self, Denied> {
        if account.realm.is_nil()
            || account.user.is_nil()
            || !(1..=12).contains(&prior_limit)
            || entries.is_empty()
            || entries.len() > prior_limit + 1
            || entries.iter().any(Uuid::is_nil)
            || entries.iter().collect::<HashSet<_>>().len() != entries.len()
        {
            return Err(Denied);
        }
        Ok(Self {
            account,
            revision,
            limit: prior_limit + 1,
            entries: entries.iter().copied().collect(),
        })
    }

    /// One transition for all authorized credential replacements, including recovery.
    /// The caller must commit the same staged credential with this revision.
    pub fn replace(
        &mut self,
        account: Account,
        state: RealmState,
        expected: u64,
        staged: Uuid,
        mut compare: impl FnMut(Account, Uuid, Uuid) -> Comparison,
    ) -> Result<u64, Denied> {
        if account != self.account
            || state.require_active().is_err()
            || expected != self.revision
            || staged.is_nil()
            || self.entries.contains(&staged)
        {
            return Err(Denied);
        }
        let next = expected.checked_add(1).ok_or(Denied)?;
        let mut allowed = true;
        for &stored in &self.entries {
            allowed &= matches!(compare(account, staged, stored), Comparison::Different);
        }
        if !allowed {
            return Err(Denied);
        }
        self.entries.push_front(staged);
        self.entries.truncate(self.limit);
        self.revision = next;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RealmState::{Active, Disabled};
    const ACCOUNT: Account = Account {
        realm: Uuid::from_u128(1),
        user: Uuid::from_u128(2),
    };
    const A: Uuid = Uuid::from_u128(3);
    const B: Uuid = Uuid::from_u128(4);
    const C: Uuid = Uuid::from_u128(5);

    #[test]
    fn change_and_recovery_check_the_same_bounded_window() {
        let mut h = History::load(ACCOUNT, 0, 1, &[A]).unwrap();
        h.replace(ACCOUNT, Active, 0, B, |_, _, _| Comparison::Different)
            .unwrap();
        for bad in [A, B] {
            let mut visits = 0;
            let result = h.replace(ACCOUNT, Active, 1, C, |_, candidate, stored| {
                assert_eq!(candidate, C);
                visits += 1;
                if stored == bad {
                    Comparison::Reused
                } else {
                    Comparison::Different
                }
            });
            assert_eq!(visits, 2);
            assert_eq!(result, Err(Denied));
        }
        assert_eq!(
            h.replace(ACCOUNT, Active, 1, C, |_, _, _| Comparison::Unavailable),
            Err(Denied)
        );
        assert_eq!(
            h.replace(ACCOUNT, Active, 1, C, |_, _, _| Comparison::Different),
            Ok(2)
        );
        assert_eq!(h.entries, VecDeque::from([C, B]));
    }

    #[test]
    fn malformed_or_foreign_state_never_reaches_verifier() {
        for (limit, entries) in [
            (0, &[A][..]),
            (13, &[A]),
            (1, &[]),
            (1, &[A, A]),
            (1, &[Uuid::nil()]),
            (1, &[A, B, C]),
        ] {
            assert!(History::load(ACCOUNT, 0, limit, entries).is_err());
        }
        let mut h = History::load(ACCOUNT, 0, 1, &[A]).unwrap();
        for (account, state, candidate) in [
            (
                Account {
                    realm: B,
                    ..ACCOUNT
                },
                Active,
                C,
            ),
            (Account { user: B, ..ACCOUNT }, Active, C),
            (ACCOUNT, Disabled, B),
            (ACCOUNT, Active, A),
            (ACCOUNT, Active, Uuid::nil()),
        ] {
            let result = h.replace(account, state, 0, candidate, |_, _, _| unreachable!());
            assert_eq!(format!("{result:?}"), "Err(Denied)");
        }
    }

    #[test]
    fn competing_writers_cannot_reuse_a_revision() {
        let h = std::sync::Mutex::new(History::load(ACCOUNT, 0, 1, &[A]).unwrap());
        std::thread::scope(|s| {
            let write = |id| {
                h.lock()
                    .unwrap()
                    .replace(ACCOUNT, Active, 0, id, |_, _, _| Comparison::Different)
            };
            let first = s.spawn(move || write(B));
            let second = s.spawn(move || write(C));
            let results = [first.join().unwrap(), second.join().unwrap()];
            assert!(results.contains(&Ok(1)) && results.contains(&Err(Denied)));
        });
    }
}
