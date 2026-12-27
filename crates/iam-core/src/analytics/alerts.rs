//! Deduplicated security alerts with escalation for one realm (#234).
//!
//! Resolving an alert is the only way to close it. A failed or unacknowledged
//! notice moves to the escalation contact and stays visible until then.
use crate::{audit_events::Error, organization::RealmUser};
use uuid::Uuid;

const LIMIT: usize = 256;
const ACKNOWLEDGE_WITHIN: u64 = 900;
const FIRST_RETRY: u64 = 30;
const MAX_RETRY: u64 = 300;
const ATTEMPTS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SuspiciousLogin,
    AuditIntegrity,
    AuditDelivery,
    PrivilegeChange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Warning,
    Critical,
}

/// Alerts with the same kind and subject are one problem.
#[derive(Clone, Copy)]
pub struct Alert {
    pub kind: Kind,
    pub severity: Severity,
    pub subject: Option<RealmUser>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Raised {
    New(Uuid),
    Duplicate(Uuid),
}

/// Leaves the realm. Says that a subject exists only through the alert ID.
#[derive(Debug)]
pub struct Notice {
    pub id: Uuid,
    pub recipient: RealmUser,
    pub kind: Kind,
    pub severity: Severity,
    pub occurrences: u64,
}

/// What an on-call contact sees after signing in.
#[derive(Clone, Copy)]
pub struct Open {
    pub id: Uuid,
    pub realm: Uuid,
    pub kind: Kind,
    pub severity: Severity,
    pub subject: Option<RealmUser>,
    pub occurrences: u64,
    pub delivered: bool,
    pub acknowledged: bool,
    pub escalated: bool,
}

struct Entry {
    open: Open,
    failures: u32,
    /// Next delivery or escalation. None when nothing more is scheduled.
    due: Option<u64>,
}

pub struct Router {
    realm: Uuid,
    source: RealmUser,
    worker: RealmUser,
    primary: RealmUser,
    escalation: RealmUser,
    entries: Vec<Entry>,
    observed: u64,
}

impl Router {
    pub fn new(
        realm: Uuid,
        source: RealmUser,
        worker: RealmUser,
        primary: RealmUser,
        escalation: RealmUser,
    ) -> Result<Self, Error> {
        let everyone = [source, worker, primary, escalation];
        if realm.is_nil()
            || everyone
                .iter()
                .any(|user| user.realm != realm || user.user.is_nil())
            || source == worker
            || primary == escalation
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            realm,
            source,
            worker,
            primary,
            escalation,
            entries: Vec::new(),
            observed: 0,
        })
    }

    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.observed {
            return Err(Error::Invalid);
        }
        self.observed = now;
        Ok(())
    }

    fn contact(&self, caller: Option<RealmUser>) -> Result<(), Error> {
        if caller != Some(self.primary) && caller != Some(self.escalation) {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Refuses new problems at capacity. The caller must keep and retry them.
    pub fn raise(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        alert: Alert,
    ) -> Result<Raised, Error> {
        if caller != Some(self.source) || alert.subject.is_some_and(|s| s.realm != self.realm) {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.open.kind == alert.kind && e.open.subject == alert.subject)
        {
            let open = &mut entry.open;
            open.occurrences = open.occurrences.saturating_add(1);
            if alert.severity > open.severity {
                open.severity = alert.severity;
                open.delivered = false;
                open.acknowledged = false;
                entry.failures = 0;
                entry.due = Some(now);
            }
            return Ok(Raised::Duplicate(open.id));
        }
        if self.entries.len() >= LIMIT {
            return Err(Error::Unavailable);
        }
        let id = Uuid::new_v4();
        self.entries.push(Entry {
            open: Open {
                id,
                realm: self.realm,
                kind: alert.kind,
                severity: alert.severity,
                subject: alert.subject,
                occurrences: 1,
                delivered: false,
                acknowledged: false,
                escalated: false,
            },
            failures: 0,
            due: Some(now),
        });
        Ok(Raised::New(id))
    }

    /// Attempt every due notice once. Send returns true only after the channel
    /// accepts it. A lost response causes a repeat with the same alert ID.
    pub fn dispatch(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        mut send: impl FnMut(&Notice) -> bool,
    ) -> Result<(), Error> {
        if caller != Some(self.worker) {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        for entry in &mut self.entries {
            if entry.due.is_none_or(|due| now < due) {
                continue;
            }
            let open = &mut entry.open;
            if open.delivered || entry.failures >= ATTEMPTS {
                open.escalated = true;
            }
            if open.delivered {
                open.delivered = false;
                entry.failures = 0;
            }
            let notice = Notice {
                id: open.id,
                recipient: if open.escalated {
                    self.escalation
                } else {
                    self.primary
                },
                kind: open.kind,
                severity: open.severity,
                occurrences: open.occurrences,
            };
            if send(&notice) {
                open.delivered = true;
                entry.failures = 0;
                entry.due = (!open.escalated).then_some(now + ACKNOWLEDGE_WITHIN);
            } else {
                let wait = FIRST_RETRY << entry.failures.min(4);
                entry.failures = entry.failures.saturating_add(1);
                entry.due = Some(now + wait.min(MAX_RETRY));
            }
        }
        Ok(())
    }

    /// Unresolved alerts in the order they were raised.
    pub fn open(&self, caller: Option<RealmUser>) -> Result<Vec<Open>, Error> {
        self.contact(caller)?;
        Ok(self.entries.iter().map(|entry| entry.open).collect())
    }

    /// Stop notices for this alert unless its severity rises.
    pub fn acknowledge(&mut self, caller: Option<RealmUser>, id: Uuid) -> Result<(), Error> {
        self.contact(caller)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.open.id == id)
            .ok_or(Error::Invalid)?;
        entry.open.acknowledged = true;
        entry.due = None;
        Ok(())
    }

    /// The next report of the same problem opens a new alert.
    pub fn resolve(&mut self, caller: Option<RealmUser>, id: Uuid) -> Result<(), Error> {
        self.contact(caller)?;
        let position = self
            .entries
            .iter()
            .position(|entry| entry.open.id == id)
            .ok_or(Error::Invalid)?;
        self.entries.remove(position);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_events::testing::*;
    use std::{sync::Mutex, thread};

    const SOURCE: RealmUser = WRITER;
    const WORKER: RealmUser = person(8);
    const ONCALL: RealmUser = person(20);
    const LEAD: RealmUser = person(21);
    const NOW: u64 = 1000;
    const RISK: Alert = Alert {
        kind: Kind::SuspiciousLogin,
        severity: Severity::Warning,
        subject: Some(ACTOR),
    };
    fn router() -> Router {
        Router::new(REALM, SOURCE, WORKER, ONCALL, LEAD).unwrap()
    }
    fn raise(r: &mut Router, now: u64, alert: Alert) -> Raised {
        r.raise(Some(SOURCE), now, alert).unwrap()
    }
    /// Deliver what is due and return the recipients.
    fn send(r: &mut Router, now: u64, ok: bool) -> Vec<RealmUser> {
        let mut sent = Vec::new();
        r.dispatch(Some(WORKER), now, |notice| {
            sent.push(notice.recipient);
            ok
        })
        .unwrap();
        sent
    }

    #[test]
    fn repeats_are_counted_without_another_notice() {
        let mut r = router();
        let Raised::New(id) = raise(&mut r, NOW, RISK) else {
            panic!()
        };
        assert_eq!(send(&mut r, NOW, true), [ONCALL]);
        for _ in 0..3 {
            assert_eq!(raise(&mut r, NOW + 1, RISK), Raised::Duplicate(id));
        }
        assert!(send(&mut r, NOW + 1, true).is_empty());
        assert_eq!(r.open(Some(ONCALL)).unwrap()[0].occurrences, 4);
        // A different account or kind is a different alert.
        for alert in [
            Alert {
                subject: Some(person(30)),
                ..RISK
            },
            Alert {
                kind: Kind::AuditIntegrity,
                ..RISK
            },
        ] {
            assert!(matches!(raise(&mut r, NOW + 1, alert), Raised::New(_)));
        }
        r.resolve(Some(ONCALL), id).unwrap();
        assert!(matches!(raise(&mut r, NOW + 2, RISK), Raised::New(_)));
    }

    #[test]
    fn higher_severity_notifies_again_even_after_acknowledgement() {
        let mut r = router();
        let Raised::New(id) = raise(&mut r, NOW, RISK) else {
            panic!()
        };
        send(&mut r, NOW, true);
        r.acknowledge(Some(ONCALL), id).unwrap();
        let critical = Alert {
            severity: Severity::Critical,
            ..RISK
        };
        assert_eq!(raise(&mut r, NOW + 1, critical), Raised::Duplicate(id));
        assert_eq!(send(&mut r, NOW + 1, true), [ONCALL]);
        // A later, lower report does not reduce the severity.
        raise(&mut r, NOW + 2, RISK);
        assert_eq!(
            r.open(Some(ONCALL)).unwrap()[0].severity,
            Severity::Critical
        );
        assert!(send(&mut r, NOW + 2, true).is_empty());
    }

    #[test]
    fn failed_delivery_backs_off_then_escalates_and_recovers() {
        let mut r = router();
        raise(&mut r, NOW, RISK);
        assert_eq!(send(&mut r, NOW, false), [ONCALL]);
        assert!(send(&mut r, NOW + 29, true).is_empty());
        assert_eq!(send(&mut r, NOW + 30, false), [ONCALL]);
        assert_eq!(send(&mut r, NOW + 90, false), [ONCALL]);
        assert_eq!(send(&mut r, NOW + 210, false), [LEAD]);
        let open = r.open(Some(LEAD)).unwrap();
        assert!(open[0].escalated && !open[0].delivered);
        // Attempts continue at a bounded interval until one succeeds.
        let mut now = NOW + 210;
        for _ in 0..6 {
            now += 300;
            assert_eq!(send(&mut r, now, false), [LEAD]);
        }
        assert_eq!(send(&mut r, now + 300, true), [LEAD]);
        assert!(r.open(Some(LEAD)).unwrap()[0].delivered);
        assert!(send(&mut r, now + 9000, true).is_empty());
    }

    #[test]
    fn unacknowledged_alerts_escalate_once() {
        let mut r = router();
        let Raised::New(id) = raise(&mut r, NOW, RISK) else {
            panic!()
        };
        send(&mut r, NOW, true);
        assert!(send(&mut r, NOW + 899, true).is_empty());
        assert_eq!(send(&mut r, NOW + 900, true), [LEAD]);
        assert!(send(&mut r, NOW + 9000, true).is_empty());
        r.resolve(Some(LEAD), id).unwrap();
        let Raised::New(id) = raise(&mut r, NOW + 9000, RISK) else {
            panic!()
        };
        send(&mut r, NOW + 9000, true);
        r.acknowledge(Some(ONCALL), id).unwrap();
        assert!(send(&mut r, NOW + 99_000, true).is_empty());
    }

    #[test]
    fn notices_are_redacted_and_scoped() {
        let mut r = router();
        raise(&mut r, NOW, RISK);
        r.dispatch(Some(WORKER), NOW, |notice| {
            let text = format!("{notice:?}");
            assert!(!text.contains(&ACTOR.user.to_string()));
            notice.recipient.realm == REALM
        })
        .unwrap();
        for caller in [None, Some(ONCALL), Some(foreign(SOURCE))] {
            assert_eq!(r.raise(caller, NOW, RISK), Err(Error::Denied));
        }
        for caller in [None, Some(SOURCE), Some(foreign(WORKER))] {
            assert_eq!(r.dispatch(caller, NOW, |_| panic!()), Err(Error::Denied));
        }
        let id = r.open(Some(LEAD)).unwrap()[0].id;
        for caller in [None, Some(SOURCE), Some(WORKER), Some(foreign(ONCALL))] {
            assert!(r.open(caller).is_err());
            assert_eq!(r.acknowledge(caller, id), Err(Error::Denied));
            assert_eq!(r.resolve(caller, id), Err(Error::Denied));
        }
        let west = Alert {
            subject: Some(foreign(ACTOR)),
            ..RISK
        };
        assert_eq!(r.raise(Some(SOURCE), NOW, west), Err(Error::Denied));
        assert_eq!(
            r.acknowledge(Some(ONCALL), Uuid::from_u128(1)),
            Err(Error::Invalid)
        );
        assert_eq!(r.raise(Some(SOURCE), NOW - 1, RISK), Err(Error::Invalid));
        assert!(Router::new(REALM, SOURCE, WORKER, ONCALL, ONCALL).is_err());
        assert!(Router::new(REALM, SOURCE, WORKER, ONCALL, foreign(LEAD)).is_err());
    }

    #[test]
    fn a_full_router_refuses_new_alerts_but_still_counts_known_ones() {
        let mut r = router();
        for n in 0..LIMIT as u128 {
            let subject = Some(person(100 + n));
            raise(&mut r, NOW, Alert { subject, ..RISK });
        }
        assert_eq!(r.raise(Some(SOURCE), NOW, RISK), Err(Error::Unavailable));
        let subject = Some(person(100));
        assert!(matches!(
            raise(&mut r, NOW, Alert { subject, ..RISK }),
            Raised::Duplicate(_)
        ));
        let id = r.open(Some(ONCALL)).unwrap()[0].id;
        r.resolve(Some(ONCALL), id).unwrap();
        raise(&mut r, NOW, RISK);
    }

    #[test]
    fn concurrent_sources_open_one_alert() {
        let r = Mutex::new(router());
        thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| raise(&mut r.lock().unwrap(), NOW, RISK));
            }
        });
        let r = r.into_inner().unwrap();
        let open = r.open(Some(ONCALL)).unwrap();
        assert_eq!((open.len(), open[0].occurrences), (1, 8));
    }
}
