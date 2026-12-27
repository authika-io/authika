//! Publisher trust, provenance and revocation for one realm. Signatures use
//! Ed25519 from the cryptography library that already serves PostgreSQL TLS.
use crate::Failure;
use iam_core::{
    organization::RealmUser,
    plugin_catalog::{Capability, Manifest},
};
use plugin_contract::{EVENT_SCHEMA, HOST_API};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

const DOMAIN: &[u8] = b"authika plugin manifest v1\0";
const PUBLISHERS: usize = 64;
const REVOCATIONS: usize = 4096;
const LIST: usize = 64;

/// Everything except the signature is signed. The source digest identifies
/// the reviewed source revision and the builder identifies who built it.
#[derive(Clone)]
pub struct SignedManifest {
    pub manifest: Manifest,
    pub capabilities: Vec<Capability>,
    pub publisher: Uuid,
    pub builder: Uuid,
    pub source: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedManifest {
    /// Domain-separated bytes to sign. Every field but the trailing
    /// capability list has a fixed width.
    pub fn message(&self) -> Vec<u8> {
        let m = &self.manifest;
        let mut out = DOMAIN.to_vec();
        for id in [self.publisher, self.builder, m.realm, m.plugin] {
            out.extend_from_slice(id.as_bytes());
        }
        out.extend_from_slice(&m.version.to_le_bytes());
        out.extend_from_slice(&m.digest);
        out.extend_from_slice(&m.host_api.to_le_bytes());
        out.extend_from_slice(&m.event_schema.to_le_bytes());
        out.extend_from_slice(&self.source);
        out.extend(self.capabilities.iter().map(|capability| match capability {
            Capability::TransformEvent => 1,
            Capability::Filesystem => 2,
            Capability::Network => 3,
            Capability::Secrets => 4,
            Capability::Clock => 5,
            Capability::Database => 6,
            Capability::Signing => 7,
        }));
        out
    }
}

/// Provision from an out-of-band review, never from a downloaded manifest.
pub struct Publisher {
    pub key: [u8; 32],
    pub plugins: Vec<Uuid>,
    pub builders: Vec<Uuid>,
}

impl Publisher {
    fn valid(&self) -> bool {
        self.key != [0; 32]
            && [&self.plugins, &self.builders]
                .iter()
                .all(|list| (1..=LIST).contains(&list.len()) && !list.iter().any(|id| id.is_nil()))
    }
}

pub enum Change {
    Trust(Uuid, Publisher),
    /// Terminal for this publisher identifier. Rotate keys under a new one.
    RevokePublisher(Uuid),
    /// Works for modules this registry has never seen.
    RevokeModule([u8; 32]),
}

/// Created only by [`Registry::approve`]. Check it again before every use.
pub struct Approval {
    manifest: Manifest,
    publisher: Uuid,
}

impl Approval {
    pub fn manifest(&self) -> Manifest {
        self.manifest
    }
    pub(crate) fn copy(&self) -> Self {
        Self { ..*self }
    }
}

pub struct Registry {
    manager: RealmUser,
    revision: u64,
    /// A revoked publisher stays as None.
    publishers: HashMap<Uuid, Option<Publisher>>,
    modules: HashSet<[u8; 32]>,
}

impl Registry {
    /// Provision exactly once per realm. A new registry trusts nobody.
    pub fn new(manager: RealmUser) -> Result<Self, Failure> {
        if manager.realm.is_nil() || manager.user.is_nil() {
            return Err(Failure::Denied);
        }
        Ok(Self {
            manager,
            revision: 0,
            publishers: HashMap::new(),
            modules: HashSet::new(),
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The caller verifies the actor's current management authority.
    pub fn change(
        &mut self,
        actor: RealmUser,
        expected_revision: u64,
        change: Change,
    ) -> Result<(), Failure> {
        if actor != self.manager || expected_revision != self.revision {
            return Err(Failure::Denied);
        }
        let next = self.revision.checked_add(1).ok_or(Failure::Denied)?;
        match change {
            Change::Trust(id, publisher)
                if !id.is_nil()
                    && publisher.valid()
                    && self.publishers.len() < PUBLISHERS
                    && !self.publishers.contains_key(&id) =>
            {
                self.publishers.insert(id, Some(publisher));
            }
            Change::RevokePublisher(id) => {
                let entry = self.publishers.get_mut(&id).ok_or(Failure::Denied)?;
                entry.take().ok_or(Failure::Denied)?;
            }
            Change::RevokeModule(digest) if self.modules.len() < REVOCATIONS => {
                self.modules.insert(digest);
            }
            _ => return Err(Failure::Denied),
        }
        self.revision = next;
        Ok(())
    }

    fn trusted(&self, publisher: Uuid, manifest: &Manifest) -> Option<&Publisher> {
        self.publishers
            .get(&publisher)?
            .as_ref()
            .filter(|p| p.plugins.contains(&manifest.plugin))
            .filter(|_| {
                manifest.realm == self.manager.realm && !self.modules.contains(&manifest.digest)
            })
    }

    /// Check publisher, plugin, builder, permissions, versions, module bytes
    /// and signature before anything compiles the module.
    pub fn approve(&self, signed: &SignedManifest, module: &[u8]) -> Result<Approval, Failure> {
        let manifest = signed.manifest;
        let publisher = self
            .trusted(signed.publisher, &manifest)
            .ok_or(Failure::Denied)?;
        if !publisher.builders.contains(&signed.builder)
            || signed.source == [0; 32]
            || signed.capabilities != [Capability::TransformEvent]
            || manifest.host_api != HOST_API
            || manifest.event_schema != EVENT_SCHEMA
            || manifest.version == 0
            || module.len() > crate::MAX_MODULE
            || manifest.digest != <[u8; 32]>::from(Sha256::digest(module))
        {
            return Err(Failure::Denied);
        }
        UnparsedPublicKey::new(&ED25519, publisher.key)
            .verify(&signed.message(), &signed.signature)
            .map_err(|_| Failure::Denied)?;
        Ok(Approval {
            manifest,
            publisher: signed.publisher,
        })
    }

    /// Whether an earlier approval still holds.
    pub fn allows(&self, approval: &Approval) -> bool {
        self.trusted(approval.publisher, &approval.manifest)
            .is_some()
    }
}
