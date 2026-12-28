//! `authika-server retention` applies configured expiry once and exits. Start it
//! from an external timer with the database role in
//! deploy/postgres/retention-role.sql. The listening server never deletes data.
use crate::config::Config;
use iam_core::postgres::{privacy::Sweep, RealmRepository};
use std::fmt::Write;

/// Accounts per transaction.
const BATCH: u16 = 500;

/// Counts and opaque realm IDs only. No account identifier is available here.
fn report(sweep: &Sweep) -> String {
    let mut line = format!(
        "{{\"event\":\"retention\",\"realms\":{},\"sessions\":{},\"accounts\":{},\"failed\":[",
        sweep.realms, sweep.removed.sessions, sweep.removed.accounts
    );
    for (index, realm) in sweep.failed.iter().enumerate() {
        let separator = if index == 0 { "" } else { "," };
        write!(line, "{separator}\"{realm}\"").expect("writing to a string");
    }
    line + "]}"
}

pub async fn run(settings: Config) -> Result<(), &'static str> {
    let url = settings
        .database_url
        .ok_or("AUTHIKA_DATABASE_URL is required for a retention run")?;
    // Driver errors can describe the connection. Replace them.
    let options = url
        .parse()
        .map_err(|_| "AUTHIKA_DATABASE_URL is not usable")?;
    let repository = RealmRepository::connect(options)
        .await
        .map_err(|_| "Retention could not connect to the database")?;
    let sweep = repository
        .sweep_retention(BATCH)
        .await
        .map_err(|_| "Retention could not read its assignments")?;
    println!("{}", report(&sweep));
    if sweep.failed.is_empty() {
        Ok(())
    } else {
        Err("Retention failed for at least one realm")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iam_core::postgres::privacy::Removed;
    use uuid::Uuid;

    #[test]
    fn report_is_one_json_line() {
        let mut sweep = Sweep {
            realms: 3,
            removed: Removed {
                sessions: 2,
                browsers: 4,
                messages: 5,
                accounts: 1,
            },
            failed: vec![],
        };
        assert_eq!(
            report(&sweep),
            r#"{"event":"retention","realms":3,"sessions":2,"accounts":1,"failed":[]}"#
        );
        sweep.failed = vec![Uuid::from_u128(1), Uuid::from_u128(2)];
        assert!(report(&sweep).ends_with(
            r#""failed":["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000002"]}"#
        ));
    }

    #[tokio::test]
    async fn missing_database_stops_the_run() {
        let settings = Config {
            bind: "127.0.0.1:8080".parse().unwrap(),
            database_url: None,
            sign_in: None,
        };
        assert!(run(settings)
            .await
            .unwrap_err()
            .contains("AUTHIKA_DATABASE_URL"));
    }
}
