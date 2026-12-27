//! Authorized, complete audit exports for one realm (#229).
//! Exports keep pseudonymous actor and target IDs. Treat them as personal data.
use super::*;
use sha2::{Digest, Sha256};
use std::{fmt::Write, ops::Range};

const SCHEMA: &str = "authika.audit.export/1";

pub(super) fn outcome(value: Outcome) -> &'static str {
    match value {
        Outcome::Success => "success",
        Outcome::Failure => "failure",
    }
}

pub(super) fn action(value: Action) -> &'static str {
    match value {
        Action::Create => "create",
        Action::Update => "update",
        Action::Disable => "disable",
        Action::Delete => "delete",
        Action::Grant => "grant",
        Action::Revoke => "revoke",
    }
}

pub(super) fn resource(value: Resource) -> &'static str {
    match value {
        Resource::Realm => "realm",
        Resource::User => "user",
        Resource::Client => "client",
        Resource::Role => "role",
    }
}

pub(super) fn agent_action(value: authorization::Action) -> &'static str {
    match value {
        authorization::Action::Read => "read",
        authorization::Action::Write => "write",
        authorization::Action::Delete => "delete",
        authorization::Action::Invoke => "invoke",
    }
}

pub(super) fn phase(value: Phase) -> &'static str {
    match value {
        Phase::Decided => "decided",
        Phase::Executed => "executed",
    }
}

/// Every value is a UUID, integer or fixed word, so nothing needs JSON escaping.
fn line(body: &mut String, sequence: u64, event: &EventV1) {
    let quoted = |value: Option<String>| value.map_or("null".into(), |v| format!("\"{v}\""));
    let (class, actor, act, kind, target) = match event.details {
        Details::Login { subject } => ("authentication", subject.map(|s| s.user), None, None, None),
        Details::Administrator {
            actor,
            target,
            action: act,
        } => (
            "administration",
            Some(actor.user),
            Some(action(act).to_owned()),
            Some(resource(target.kind).to_owned()),
            Some(target.id.to_string()),
        ),
        // The actor is the accountable person. The agent is named separately.
        Details::Agent(activity) => (
            "agent",
            Some(activity.delegator.user),
            Some(agent_action(activity.permission.action).to_owned()),
            Some("resource".to_owned()),
            Some(activity.permission.resource.to_string()),
        ),
    };
    let agent = match event.details {
        Details::Agent(activity) => format!(
            ",\"agent\":\"{}\",\"audience\":\"{}\",\"phase\":\"{}\"",
            activity.agent.id,
            activity.permission.audience,
            phase(activity.phase)
        ),
        _ => String::new(),
    };
    let _ = writeln!(
        body,
        "{{\"schema\":\"{SCHEMA}\",\"sequence\":{sequence},\"realm\":\"{}\",\"id\":\"{}\",\
         \"at\":{},\"class\":\"{class}\",\"outcome\":\"{}\",\"actor\":{},\"action\":{},\
         \"target_kind\":{},\"target\":{}{agent}}}",
        event.realm,
        event.id,
        event.at,
        outcome(event.outcome),
        quoted(actor.map(|id| id.to_string())),
        quoted(act),
        quoted(kind),
        quoted(target),
    );
}

/// Keep separately from the body, for example with a signed chain checkpoint.
/// The digest detects damage. It is not a signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    pub realm: Uuid,
    pub from: u64,
    pub until: u64,
    /// Last ingested position considered. Later arrivals are not included.
    pub through: u64,
    pub records: u64,
    pub digest: [u8; 32],
}

impl Manifest {
    fn digest(&self, body: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(SCHEMA);
        hash.update(self.realm.as_bytes());
        for value in [self.from, self.until, self.through, self.records] {
            hash.update(value.to_be_bytes());
        }
        hash.update(body);
        hash.finalize().into()
    }
}

pub struct Export {
    pub manifest: Manifest,
    /// One JSON object per line in ingestion order.
    pub body: Vec<u8>,
}

impl Export {
    /// Check a copy against its manifest before relying on it.
    pub fn verify(&self) -> Result<(), Error> {
        let lines = self.body.iter().filter(|b| **b == b'\n').count();
        if lines as u64 != self.manifest.records
            || self.manifest.digest(&self.body) != self.manifest.digest
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Write a new owner-only file into an existing owner-only directory.
    /// The final name appears only after the content has been synced.
    #[cfg(unix)]
    pub fn store(&self, directory: &std::path::Path) -> Result<std::path::PathBuf, Error> {
        use std::{
            fs,
            io::Write,
            os::unix::fs::{OpenOptionsExt, PermissionsExt},
        };
        let metadata = fs::symlink_metadata(directory).map_err(|_| Error::Unavailable)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Denied);
        }
        let name = Uuid::new_v4();
        let partial = directory.join(format!("{name}.partial"));
        let path = directory.join(format!("{name}.jsonl"));
        let written = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&partial)
            .and_then(|mut file| {
                file.write_all(&self.body)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&partial, &path))
            .and_then(|()| fs::File::open(directory)?.sync_all());
        if written.is_err() {
            let _ = fs::remove_file(&partial);
            return Err(Error::Unavailable);
        }
        Ok(path)
    }
}

/// Read back a stored export. Damaged or truncated files are a conflict.
pub fn load(path: &std::path::Path, manifest: &Manifest) -> Result<Export, Error> {
    let export = Export {
        manifest: *manifest,
        body: std::fs::read(path).map_err(|_| Error::Unavailable)?,
    };
    export.verify()?;
    Ok(export)
}

impl Journal {
    /// Authorize must check the caller's current export permission for this realm.
    /// Record the attempt as an administrative event, whatever the result.
    /// Refuses a range that starts before the oldest retained second, because
    /// erased records would make the export silently incomplete.
    pub fn export(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        range: Range<u64>,
        authorize: impl FnOnce(RealmUser) -> bool,
    ) -> Result<Export, Error> {
        let caller = caller.ok_or(Error::Denied)?;
        if caller.realm != self.writer.realm || caller == self.writer || !authorize(caller) {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        if range.is_empty() || range.start < self.floor || range.end - 1 > now {
            return Err(Error::Invalid);
        }
        let (mut body, mut records) = (String::new(), 0);
        for (sequence, event) in &self.entries {
            if range.contains(&event.at) {
                line(&mut body, *sequence, event);
                records += 1;
            }
        }
        let body = body.into_bytes();
        let mut manifest = Manifest {
            realm: self.writer.realm,
            from: range.start,
            until: range.end,
            through: self.sequence,
            records,
            digest: [0; 32],
        };
        manifest.digest = manifest.digest(&body);
        Ok(Export { manifest, body })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{retention::Hold, testing::*};
    use super::*;
    use std::{sync::Mutex, thread};

    const EXPORTER: RealmUser = person(7);
    fn ready() -> Journal {
        let mut j = journal(5);
        fill(
            &mut j,
            3 * DAY,
            &[login(1, DAY), admin(2, 2 * DAY), login(3, 3 * DAY)],
        );
        j
    }
    fn allow(caller: RealmUser) -> bool {
        caller == EXPORTER
    }

    #[test]
    fn exports_the_exact_range_and_verifies_completeness() {
        let mut j = ready();
        let export = j
            .export(Some(EXPORTER), 3 * DAY, DAY..3 * DAY, allow)
            .unwrap();
        assert_eq!(export.manifest.records, 2);
        assert_eq!(export.manifest.through, 3);
        assert_eq!(export.verify(), Ok(()));
        let text = std::str::from_utf8(&export.body).unwrap();
        assert_eq!(
            text.lines().nth(1).unwrap(),
            "{\"schema\":\"authika.audit.export/1\",\"sequence\":2,\
             \"realm\":\"00000000-0000-0000-0000-000000000001\",\
             \"id\":\"00000000-0000-0000-0000-0000000003ea\",\"at\":172800,\
             \"class\":\"administration\",\"outcome\":\"success\",\
             \"actor\":\"00000000-0000-0000-0000-000000000004\",\
             \"action\":\"disable\",\"target_kind\":\"user\",\
             \"target\":\"00000000-0000-0000-0000-000000000006\"}"
        );
        let first = text.lines().next().unwrap();
        assert!(first.contains("\"action\":null,\"target_kind\":null,\"target\":null"));
        let empty = j
            .export(Some(EXPORTER), 3 * DAY, DAY + 1..2 * DAY, allow)
            .unwrap();
        assert_eq!((empty.manifest.records, empty.verify()), (0, Ok(())));
    }

    #[test]
    fn agent_activity_names_the_agent_and_the_accountable_person() {
        let mut j = journal(5);
        fill(&mut j, DAY, &[agent(1, DAY)]);
        let export = j.export(Some(EXPORTER), DAY, DAY..DAY + 1, allow).unwrap();
        assert_eq!(export.verify(), Ok(()));
        assert_eq!(
            std::str::from_utf8(&export.body).unwrap(),
            "{\"schema\":\"authika.audit.export/1\",\"sequence\":1,\
             \"realm\":\"00000000-0000-0000-0000-000000000001\",\
             \"id\":\"00000000-0000-0000-0000-0000000003e9\",\"at\":86400,\
             \"class\":\"agent\",\"outcome\":\"success\",\
             \"actor\":\"00000000-0000-0000-0000-000000000004\",\
             \"action\":\"write\",\"target_kind\":\"resource\",\
             \"target\":\"00000000-0000-0000-0000-000000000006\",\
             \"agent\":\"00000000-0000-0000-0000-00000000000a\",\
             \"audience\":\"00000000-0000-0000-0000-00000000000b\",\
             \"phase\":\"executed\"}\n"
        );
    }

    #[test]
    fn truncated_altered_or_relabelled_exports_fail_verification() {
        let export = ready()
            .export(Some(EXPORTER), 3 * DAY, DAY..3 * DAY, allow)
            .unwrap();
        let end_of_first = export.body.iter().position(|b| *b == b'\n').unwrap() + 1;
        for body in [
            export.body[end_of_first..].to_vec(),
            export.body[..end_of_first].to_vec(),
            Vec::new(),
            [&export.body[..], b"\n"].concat(),
            String::from_utf8(export.body.clone())
                .unwrap()
                .replace("disable", "enabled")
                .into_bytes(),
        ] {
            let manifest = export.manifest;
            assert_eq!(Export { manifest, body }.verify(), Err(Error::Conflict));
        }
        for manifest in [
            Manifest {
                records: 1,
                ..export.manifest
            },
            Manifest {
                realm: WEST,
                ..export.manifest
            },
            Manifest {
                until: 4 * DAY,
                ..export.manifest
            },
        ] {
            let body = export.body.clone();
            assert_eq!(Export { manifest, body }.verify(), Err(Error::Conflict));
        }
    }

    #[test]
    fn denies_before_validation_and_rejects_unprovable_ranges() {
        let mut j = ready();
        for caller in [None, Some(foreign(EXPORTER)), Some(WRITER), Some(READER)] {
            assert!(matches!(
                j.export(caller, 3 * DAY, 9..9, allow),
                Err(Error::Denied)
            ));
        }
        // An unavailable policy decision supplies no approval.
        assert!(matches!(
            j.export(Some(EXPORTER), 3 * DAY, DAY..2 * DAY, |_| false),
            Err(Error::Denied)
        ));
        // The writer can never export, even if policy says otherwise.
        assert!(matches!(
            j.export(Some(WRITER), 3 * DAY, DAY..2 * DAY, |_| true),
            Err(Error::Denied)
        ));
        for (now, range) in [
            (3 * DAY, 2 * DAY..2 * DAY),
            (3 * DAY, DAY..3 * DAY + 2),
            // The first day has already expired.
            (6 * DAY, DAY..2 * DAY),
        ] {
            assert!(matches!(
                j.export(Some(EXPORTER), now, range, allow),
                Err(Error::Invalid)
            ));
        }
    }

    #[test]
    fn a_past_shorter_retention_still_blocks_the_erased_range() {
        let mut j = ready();
        for (revision, days) in [(0, 1), (1, 5)] {
            j.set_retention(Some(CUSTODIAN), 3 * DAY, revision, days)
                .unwrap();
        }
        assert!(matches!(
            j.export(Some(EXPORTER), 3 * DAY, DAY..3 * DAY, allow),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn held_expired_records_do_not_leak_into_exports() {
        let mut j = ready();
        let hold = Hold {
            from: 0,
            until: 9 * DAY,
            subject: None,
        };
        j.place_hold(Some(CUSTODIAN), 3 * DAY, 0, Uuid::from_u128(50), hold)
            .unwrap();
        let export = j
            .export(Some(EXPORTER), 6 * DAY, DAY + 1..6 * DAY, allow)
            .unwrap();
        assert_eq!(export.manifest.records, 2);
    }

    #[cfg(unix)]
    #[test]
    fn storage_is_private_exclusive_and_recoverable() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let base = std::env::temp_dir().join(format!("authika-export-{}", Uuid::new_v4()));
        fs::create_dir(&base).unwrap();
        let export = ready()
            .export(Some(EXPORTER), 3 * DAY, DAY..3 * DAY, allow)
            .unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(export.store(&base), Err(Error::Denied)));
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        // Concurrent and repeated requests produce separate complete files.
        let paths = Mutex::new(Vec::new());
        thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    let path = export.store(&base).unwrap();
                    paths.lock().unwrap().push(path);
                });
            }
        });
        let mut paths = paths.into_inner().unwrap();
        for path in &paths {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(load(path, &export.manifest).unwrap().body == export.body);
        }
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), 3);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 3);
        fs::write(&paths[0], b"partial").unwrap();
        assert!(matches!(
            load(&paths[0], &export.manifest),
            Err(Error::Conflict)
        ));
        fs::remove_file(&paths[1]).unwrap();
        assert!(matches!(
            load(&paths[1], &export.manifest),
            Err(Error::Unavailable)
        ));
        fs::remove_dir_all(&base).unwrap();
        assert!(matches!(export.store(&base), Err(Error::Unavailable)));
    }
}
