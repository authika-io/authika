//! One realm's security dashboard as typed tiles (#228).
//! Each tile says what to do next. A source that cannot answer stays unknown.
use super::{
    activity::{Administrative, Report, Total},
    alerts::{Open, Severity},
    EventKind,
};
use crate::{
    audit_events::integrity::Fault,
    organization::{Denied, RealmUser},
};

/// Thresholds are starting points for review, not measured baselines.
pub const FAILED_LOGINS: usize = 20;
const FAILED_CHANGES: usize = 5;
const BACKLOG: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    CriticalAlerts,
    OpenAlerts,
    UndeliveredAlerts,
    FailedLogins,
    FailedAdministration,
    IntegrityFaults,
    ForwardingBacklog,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Normal,
    Act,
    /// The data is missing or too incomplete to rule out a problem.
    Unknown,
}

impl Metric {
    pub fn label(self) -> &'static str {
        match self {
            Self::CriticalAlerts => "Critical alerts",
            Self::OpenAlerts => "Open alerts",
            Self::UndeliveredAlerts => "Undelivered alerts",
            Self::FailedLogins => "Failed logins",
            Self::FailedAdministration => "Failed admin changes",
            Self::IntegrityFaults => "Audit integrity faults",
            Self::ForwardingBacklog => "Events waiting for SIEM",
        }
    }

    pub fn guidance(self, status: Status) -> &'static str {
        match (status, self) {
            (Status::Normal, _) => "No action needed.",
            (Status::Unknown, _) => "Check the data source. This is not a zero.",
            (_, Self::CriticalAlerts) => "Acknowledge and investigate now.",
            (_, Self::OpenAlerts) => "Review and resolve each alert.",
            (_, Self::UndeliveredAlerts) => "Check the notification channel.",
            (_, Self::FailedLogins) => "Look for repeated failures in audit search.",
            (_, Self::FailedAdministration) => "Check who attempted these changes.",
            (_, Self::IntegrityFaults) => "Preserve the records and start incident response.",
            (_, Self::ForwardingBacklog) => "Check the SIEM connection.",
        }
    }

    fn threshold(self) -> usize {
        match self {
            Self::FailedLogins => FAILED_LOGINS,
            Self::FailedAdministration => FAILED_CHANGES,
            Self::ForwardingBacklog => BACKLOG,
            _ => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tile {
    pub metric: Metric,
    pub value: Total,
    pub status: Status,
}

/// Read each source with the viewer's own permission. None means unavailable.
#[derive(Default)]
pub struct Sources {
    pub logins: Option<Report<EventKind>>,
    pub administration: Option<Report<Administrative>>,
    pub alerts: Option<Vec<Open>>,
    /// Result of the latest scheduled chain verification.
    pub integrity: Option<Result<(), Fault>>,
    pub forwarding_backlog: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Dashboard {
    pub tiles: Vec<Tile>,
}

impl Dashboard {
    /// Authorized is the reader currently permitted for the realm.
    pub fn build(
        viewer: Option<RealmUser>,
        authorized: RealmUser,
        sources: Sources,
    ) -> Result<Self, Denied> {
        let realm = authorized.realm;
        if viewer != Some(authorized)
            || realm.is_nil()
            || sources.logins.as_ref().is_some_and(|r| r.realm != realm)
            || sources
                .administration
                .as_ref()
                .is_some_and(|r| r.realm != realm)
            || sources.alerts.iter().flatten().any(|a| a.realm != realm)
        {
            return Err(Denied);
        }
        let alerts = |matches: fn(&Open) -> bool| {
            sources.alerts.as_ref().map_or(Total::Missing, |open| {
                Total::Exact(open.iter().filter(|alert| matches(alert)).count())
            })
        };
        let exact = |value: Option<usize>| value.map_or(Total::Missing, Total::Exact);
        let values = [
            (
                Metric::CriticalAlerts,
                alerts(|a| a.severity == Severity::Critical),
            ),
            (Metric::OpenAlerts, alerts(|_| true)),
            (
                Metric::UndeliveredAlerts,
                alerts(|a| !a.delivered && !a.acknowledged),
            ),
            (
                Metric::FailedLogins,
                sources.logins.map_or(Total::Missing, |report| {
                    report.total(|kind| *kind == EventKind::LoginFailed)
                }),
            ),
            (
                Metric::FailedAdministration,
                sources.administration.map_or(Total::Missing, |report| {
                    report.total(|kind| !kind.succeeded)
                }),
            ),
            (
                Metric::IntegrityFaults,
                exact(sources.integrity.map(|r| usize::from(r.is_err()))),
            ),
            (Metric::ForwardingBacklog, exact(sources.forwarding_backlog)),
        ];
        let tiles = values
            .into_iter()
            .map(|(metric, value)| Tile {
                metric,
                value,
                status: match value {
                    Total::Exact(n) | Total::AtLeast(n) if n >= metric.threshold() => Status::Act,
                    Total::Exact(_) => Status::Normal,
                    _ => Status::Unknown,
                },
            })
            .collect();
        Ok(Self { tiles })
    }
}

#[cfg(test)]
mod tests {
    use super::super::activity::Activity;
    use super::super::alerts::{Alert, Kind, Router};
    use super::*;
    use crate::audit_events::{testing::*, Details, EventV1, Outcome, DAY};

    const LEAD: RealmUser = person(21);
    fn blank() -> Sources {
        Sources::default()
    }
    fn value(dashboard: &Dashboard, metric: Metric) -> Tile {
        *dashboard
            .tiles
            .iter()
            .find(|tile| tile.metric == metric)
            .unwrap()
    }
    fn logins(failures: u128, confirmed: bool) -> Report<EventKind> {
        let mut a = Activity::new(WRITER, READER, 10).unwrap();
        for n in 0..failures {
            let event = EventV1 {
                outcome: Outcome::Failure,
                details: Details::Login { subject: None },
                ..login(n, 9 * DAY)
            };
            a.record(Some(WRITER), 10, event.projection().unwrap())
                .unwrap();
        }
        if confirmed {
            a.confirm(Some(WRITER), 10, 9).unwrap();
        }
        a.report(Some(READER), 10, 9, 9).unwrap()
    }

    #[test]
    fn unavailable_sources_are_missing_and_never_zero() {
        let d = Dashboard::build(Some(READER), READER, blank()).unwrap();
        assert_eq!(d.tiles.len(), 7);
        for tile in &d.tiles {
            assert_eq!(tile.value, Total::Missing);
            assert_eq!(tile.status, Status::Unknown);
            assert!(!tile.metric.guidance(tile.status).is_empty());
        }
    }

    #[test]
    fn zero_partial_and_missing_logins_differ() {
        for (report, total, status) in [
            (logins(0, true), Total::Exact(0), Status::Normal),
            (logins(0, false), Total::Missing, Status::Unknown),
            // A partial count can prove a problem but never its absence.
            (logins(3, false), Total::AtLeast(3), Status::Unknown),
            (
                logins(FAILED_LOGINS as u128, false),
                Total::AtLeast(FAILED_LOGINS),
                Status::Act,
            ),
            (
                logins(FAILED_LOGINS as u128, true),
                Total::Exact(FAILED_LOGINS),
                Status::Act,
            ),
        ] {
            let sources = Sources {
                logins: Some(report),
                ..blank()
            };
            let d = Dashboard::build(Some(READER), READER, sources).unwrap();
            let tile = value(&d, Metric::FailedLogins);
            assert_eq!((tile.value, tile.status), (total, status));
        }
    }

    #[test]
    fn alerts_integrity_and_forwarding_are_actionable() {
        let mut router = Router::new(REALM, WRITER, person(8), READER, LEAD).unwrap();
        for (kind, severity) in [
            (Kind::SuspiciousLogin, Severity::Warning),
            (Kind::AuditIntegrity, Severity::Critical),
        ] {
            let alert = Alert {
                kind,
                severity,
                subject: None,
            };
            router.raise(Some(WRITER), 1, alert).unwrap();
        }
        router.dispatch(Some(person(8)), 1, |_| false).unwrap();
        let sources = Sources {
            alerts: Some(router.open(Some(READER)).unwrap()),
            integrity: Some(Err(Fault::Missing(4))),
            forwarding_backlog: Some(0),
            ..blank()
        };
        let d = Dashboard::build(Some(READER), READER, sources).unwrap();
        for (metric, total, status) in [
            (Metric::CriticalAlerts, 1, Status::Act),
            (Metric::OpenAlerts, 2, Status::Act),
            (Metric::UndeliveredAlerts, 2, Status::Act),
            (Metric::IntegrityFaults, 1, Status::Act),
            (Metric::ForwardingBacklog, 0, Status::Normal),
        ] {
            let tile = value(&d, metric);
            assert_eq!((tile.value, tile.status), (Total::Exact(total), status));
        }
        // Recovery clears the tiles.
        let sources = Sources {
            alerts: Some(Vec::new()),
            integrity: Some(Ok(())),
            ..blank()
        };
        let d = Dashboard::build(Some(READER), READER, sources).unwrap();
        for metric in [Metric::CriticalAlerts, Metric::IntegrityFaults] {
            assert_eq!(value(&d, metric).status, Status::Normal);
        }
    }

    #[test]
    fn other_viewers_and_foreign_reports_are_denied() {
        for viewer in [None, Some(ACTOR), Some(foreign(READER))] {
            assert_eq!(
                Dashboard::build(viewer, READER, blank()).err(),
                Some(Denied)
            );
        }
        let sources = Sources {
            logins: Some(logins(1, true)),
            ..blank()
        };
        let west = foreign(READER);
        assert_eq!(
            Dashboard::build(Some(west), west, sources).err(),
            Some(Denied)
        );
    }
}
