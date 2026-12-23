//! Metadata only. No WASM loading, host calls, signature checks or guest execution.
use crate::organization::RealmUser;
use uuid::Uuid;

const VERSIONS: usize = 64;
const EVENT_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Denied;

/// Exact manifest previously approved by a trusted external verifier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    pub realm: Uuid,
    pub plugin: Uuid,
    pub version: u64,
    pub digest: [u8; 32],
    pub host_api: u16,
    pub event_schema: u16,
}

impl Manifest {
    fn compatible(self) -> bool {
        self.version != 0 && self.digest != [0; 32] && self.host_api == 1 && self.event_schema == 1
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    TransformEvent,
    Filesystem,
    Network,
    Secrets,
    Clock,
    Database,
    Signing,
}

/// Resolve this binding from the trusted loader and event source, never guest claims.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub realm: Uuid,
    pub plugin: Uuid,
    pub manifest: Manifest,
    pub event: Uuid,
}

#[derive(Clone, Copy)]
pub struct Administration {
    pub actor: RealmUser,
    pub plugin: Uuid,
    pub expected_revision: u64,
}

struct Version {
    manifest: Manifest,
    revoked: bool,
}

pub struct Catalog {
    manager: RealmUser,
    plugin: Uuid,
    revision: u64,
    versions: Vec<Version>,
    active: Option<Manifest>,
    selected_version: u64,
    grant: Option<Binding>,
}

impl Catalog {
    /// Provision exactly once under a verified realm. New catalogs grant nothing.
    pub fn new(manager: RealmUser, plugin: Uuid) -> Result<Self, Denied> {
        if manager.realm.is_nil() || manager.user.is_nil() || plugin.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            plugin,
            revision: 0,
            versions: Vec::new(),
            active: None,
            selected_version: 0,
            grant: None,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn next(&self, admin: Administration) -> Result<u64, Denied> {
        if admin.actor != self.manager
            || admin.plugin != self.plugin
            || admin.expected_revision != self.revision
        {
            return Err(Denied);
        }
        self.revision.checked_add(1).ok_or(Denied)
    }

    /// The caller validates signatures and trust policy over the entire scoped
    /// manifest before each activation. A verifier outage supplies None.
    pub fn publish(
        &mut self,
        admin: Administration,
        verified: Option<Manifest>,
    ) -> Result<(), Denied> {
        let next = self.next(admin)?;
        let manifest = verified.ok_or(Denied)?;
        if !manifest.compatible()
            || manifest.realm != self.manager.realm
            || manifest.plugin != self.plugin
            || self.versions.len() >= VERSIONS
            || self.versions.iter().any(|v| {
                v.manifest.version >= manifest.version || v.manifest.digest == manifest.digest
            })
        {
            return Err(Denied);
        }
        self.versions.push(Version {
            manifest,
            revoked: false,
        });
        self.activate(next, manifest);
        Ok(())
    }

    fn activate(&mut self, next: u64, manifest: Manifest) {
        self.active = Some(manifest);
        self.selected_version = manifest.version;
        self.revision = next;
        self.grant = None;
    }

    pub fn rollback(
        &mut self,
        admin: Administration,
        verified: Option<Manifest>,
    ) -> Result<(), Denied> {
        let next = self.next(admin)?;
        let manifest = verified.ok_or(Denied)?;
        if !manifest.compatible()
            || manifest.version >= self.selected_version
            || !self
                .versions
                .iter()
                .any(|v| v.manifest == manifest && !v.revoked)
        {
            return Err(Denied);
        }
        self.activate(next, manifest);
        Ok(())
    }

    /// Never auto-fallback when an active module is revoked.
    pub fn revoke(&mut self, admin: Administration, version: u64) -> Result<(), Denied> {
        let next = self.next(admin)?;
        let entry = self
            .versions
            .iter_mut()
            .find(|v| v.manifest.version == version && !v.revoked)
            .ok_or(Denied)?;
        entry.revoked = true;
        if self.active == Some(entry.manifest) {
            self.active = None;
        }
        self.grant = None;
        self.revision = next;
        Ok(())
    }

    /// Replace the single outstanding one-event authorization, or clear it.
    pub fn set_grant(
        &mut self,
        admin: Administration,
        grant: Option<Binding>,
    ) -> Result<(), Denied> {
        let next = self.next(admin)?;
        if grant.is_some_and(|b| {
            b.realm != self.manager.realm
                || b.plugin != self.plugin
                || Some(b.manifest) != self.active
                || b.event.is_nil()
        }) {
            return Err(Denied);
        }
        self.grant = grant;
        self.revision = next;
        Ok(())
    }

    /// Consume only after fresh host authorization, and before any guest work.
    pub fn consume(
        &mut self,
        revision: u64,
        current: Option<Binding>,
        capability: Capability,
        bytes: usize,
    ) -> Result<(), Denied> {
        let binding = current.ok_or(Denied)?;
        if revision != self.revision
            || capability != Capability::TransformEvent
            || !(1..=EVENT_LIMIT).contains(&bytes)
            || self.grant != Some(binding)
            || self.active != Some(binding.manifest)
        {
            return Err(Denied);
        }
        self.revision = self.revision.checked_add(1).ok_or(Denied)?;
        self.grant = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Capability::*;

    fn binding(version: u8) -> Binding {
        Binding {
            realm: Uuid::from_u128(1),
            plugin: Uuid::from_u128(2),
            event: Uuid::from_u128(3),
            manifest: Manifest {
                realm: Uuid::from_u128(1),
                plugin: Uuid::from_u128(2),
                version: u64::from(version),
                digest: [version; 32],
                host_api: 1,
                event_schema: 1,
            },
        }
    }

    fn admin(expected_revision: u64) -> Administration {
        Administration {
            actor: RealmUser {
                realm: binding(1).realm,
                user: Uuid::from_u128(4),
            },
            plugin: binding(1).plugin,
            expected_revision,
        }
    }

    fn catalog() -> Catalog {
        Catalog::new(admin(0).actor, admin(0).plugin).unwrap()
    }

    #[test]
    fn exact_capability_or_deny() {
        let mut c = catalog();
        let b = binding(1);
        c.publish(admin(0), Some(b.manifest)).unwrap();
        assert_eq!(c.consume(1, Some(b), TransformEvent, 1), Err(Denied));
        c.set_grant(admin(1), Some(b)).unwrap();
        for capability in [Filesystem, Network, Secrets, Clock, Database, Signing] {
            assert_eq!(c.consume(2, Some(b), capability, 1), Err(Denied));
        }
        let other = Uuid::from_u128(8);
        for foreign in [
            Binding { realm: other, ..b },
            Binding { plugin: other, ..b },
            Binding { event: other, ..b },
            binding(2),
        ] {
            assert_eq!(c.consume(2, Some(foreign), TransformEvent, 1), Err(Denied));
        }
        for size in [0, EVENT_LIMIT + 1] {
            assert_eq!(c.consume(2, Some(b), TransformEvent, size), Err(Denied));
        }
        assert_eq!(c.consume(2, None, TransformEvent, 1), Err(Denied));
        assert_eq!(c.consume(2, Some(b), TransformEvent, EVENT_LIMIT), Ok(()));
        assert_eq!(c.consume(3, Some(b), TransformEvent, 1), Err(Denied));
    }

    #[test]
    fn immutable_compatible_and_reauthorized_rollback() {
        let mut c = catalog();
        let first = binding(1);
        let second = binding(2);
        c.publish(admin(0), Some(first.manifest)).unwrap();
        c.set_grant(admin(1), Some(first)).unwrap();
        for bad in [
            None,
            Some(first.manifest),
            Some(Manifest {
                version: 1,
                ..second.manifest
            }),
            Some(Manifest {
                host_api: 2,
                ..second.manifest
            }),
            Some(Manifest {
                event_schema: 2,
                ..second.manifest
            }),
        ] {
            assert_eq!(c.publish(admin(2), bad), Err(Denied));
        }
        c.publish(admin(2), Some(second.manifest)).unwrap();
        assert_eq!(c.rollback(admin(3), None), Err(Denied));
        assert_eq!(
            c.rollback(
                admin(3),
                Some(Manifest {
                    digest: [9; 32],
                    ..first.manifest
                })
            ),
            Err(Denied)
        );
        c.rollback(admin(3), Some(first.manifest)).unwrap();
        assert_eq!(c.consume(4, Some(first), TransformEvent, 1), Err(Denied));
        c.set_grant(admin(4), Some(first)).unwrap();
        c.revoke(admin(5), 1).unwrap();
        assert_eq!(c.consume(6, Some(first), TransformEvent, 1), Err(Denied));
        assert_eq!(c.rollback(admin(6), Some(first.manifest)), Err(Denied));
        assert_eq!(
            c.publish(
                admin(6),
                Some(Manifest {
                    version: 3,
                    ..first.manifest
                })
            ),
            Err(Denied)
        );
        assert!(c.active.is_none());
    }

    #[test]
    fn scope_capacity_and_replay() {
        let mut c = catalog();
        let mut foreign = admin(0);
        foreign.actor.realm = Uuid::from_u128(5);
        assert_eq!(c.publish(foreign, Some(binding(1).manifest)), Err(Denied));
        assert_eq!(
            c.publish(
                admin(0),
                Some(Manifest {
                    realm: foreign.actor.realm,
                    ..binding(1).manifest
                })
            ),
            Err(Denied)
        );
        for n in 1..=VERSIONS as u8 {
            c.publish(admin(c.revision()), Some(binding(n).manifest))
                .unwrap();
        }
        let current = admin(c.revision());
        assert_eq!(c.publish(current, Some(binding(80).manifest)), Err(Denied));
        let b = binding(VERSIONS as u8);
        c.set_grant(current, Some(b)).unwrap();
        assert_eq!(c.revoke(current, b.manifest.version), Err(Denied));
        c.set_grant(admin(c.revision()), None).unwrap();
        assert_eq!(
            c.consume(c.revision(), Some(b), TransformEvent, 1),
            Err(Denied)
        );
        assert_eq!(format!("{:?}", Denied), "Denied");
    }

    #[test]
    fn concurrent_grant_redemption() {
        let mut c = catalog();
        let b = binding(1);
        c.publish(admin(0), Some(b.manifest)).unwrap();
        c.set_grant(admin(1), Some(b)).unwrap();
        let shared = std::sync::Mutex::new(c);
        let attempt = || {
            shared
                .lock()
                .unwrap()
                .consume(2, Some(b), TransformEvent, 1)
                .is_ok()
        };
        std::thread::scope(|s| {
            let first = s.spawn(attempt);
            let second = s.spawn(attempt);
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });
    }
}
