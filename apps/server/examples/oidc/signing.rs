//! Only the active signing key retains private material.
use super::*;

pub(super) struct Signer {
    pub key: EncodingKey,
    pub kid: String,
    public: Jwk,
}

impl Signer {
    pub fn generate() -> Result<Self, ()> {
        let output = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .map_err(|_| ())?;
        if !output.status.success() {
            return Err(());
        }
        let key = EncodingKey::from_rsa_pem(&output.stdout).map_err(|_| ())?;
        let kid = random();
        let mut public = Jwk::from_encoding_key(&key, Algorithm::RS256).map_err(|_| ())?;
        public.common.key_id = Some(kid.clone());
        Ok(Self { key, kid, public })
    }
}

#[derive(Default)]
pub(super) struct Keys {
    pub active: Option<Signer>,
    retiring: Option<(Jwk, Instant)>,
}

impl Keys {
    pub fn install(&mut self, next: Signer, now: Instant) -> Result<(), ()> {
        if self
            .retiring
            .as_ref()
            .is_some_and(|(_, expiry)| *expiry > now)
        {
            return Err(());
        }
        // Cover the last ID token's lifetime plus a minute of verifier leeway.
        self.retiring = self
            .active
            .replace(next)
            .map(|s| (s.public, now + Duration::from_secs(180)));
        Ok(())
    }

    pub fn public(&self, now: Instant) -> JwkSet {
        let mut keys = Vec::new();
        if let Some(active) = &self.active {
            keys.push(active.public.clone());
        }
        if let Some((old, until)) = &self.retiring {
            if now < *until {
                keys.push(old.clone());
            }
        }
        JwkSet { keys }
    }
}

pub(super) fn administer(realm: &Realm, command: &str) -> Result<(), ()> {
    // Generate before taking locks. Always acquire the store before keys, like issuance.
    let next = match command {
        "rotate" => Some(Signer::generate()?),
        "revoke" => None,
        _ => return Err(()),
    };
    let mut store = realm.store.lock().map_err(|_| ())?;
    let mut keys = realm.signing.lock().map_err(|_| ())?;
    if let Some(signer) = next {
        keys.install(signer, Instant::now())
    } else {
        *keys = Keys::default();
        store.codes.clear();
        store.sessions.clear();
        store.service_tokens.clear();
        Ok(())
    }
}

#[test]
fn overlap_cannot_be_shortened_by_repeat_rotation() {
    let now = Instant::now();
    let mut keys = Keys::default();
    keys.install(Signer::generate().unwrap(), now).unwrap();
    keys.install(Signer::generate().unwrap(), now).unwrap();
    let end = now + Duration::from_secs(180);
    let before = end - Duration::from_nanos(1);
    assert!(keys.install(Signer::generate().unwrap(), before).is_err());
    assert_eq!(keys.public(before).keys.len(), 2);
    assert_eq!(keys.public(end).keys.len(), 1);
    keys.install(Signer::generate().unwrap(), end).unwrap();
}
