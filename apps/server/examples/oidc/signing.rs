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
    administer_with(realm, command, Signer::generate)
}

fn administer_with(
    realm: &Realm,
    command: &str,
    generate: impl FnOnce() -> Result<Signer, ()>,
) -> Result<(), ()> {
    // Generate before taking locks. Always acquire the store before keys, like issuance.
    let next = match command {
        "rotate" => Some(generate()?),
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

#[cfg(test)]
fn kids(realm: &Realm) -> Vec<String> {
    let keys = realm.signing.lock().unwrap().public(Instant::now());
    keys.keys
        .into_iter()
        .map(|key| key.common.key_id.unwrap())
        .collect()
}

#[test]
fn interrupted_rotation_keeps_the_current_key() {
    let realm = fixture("east");
    let before = kids(&realm);
    realm
        .store
        .lock()
        .unwrap()
        .service_tokens
        .insert("fixture".into(), Instant::now() + Duration::from_secs(60));
    // The signer failed before a replacement existed.
    assert!(administer_with(&realm, "rotate", || Err(())).is_err());
    assert_eq!(kids(&realm), before);
    administer(&realm, "rotate").unwrap();
    let overlap = kids(&realm);
    assert_eq!((overlap.len(), &overlap[1]), (2, &before[0]));
    // A repeated command after a lost acknowledgement must not drop the old key.
    assert!(administer(&realm, "rotate").is_err());
    assert_eq!(kids(&realm), overlap);
    assert_eq!(realm.store.lock().unwrap().service_tokens.len(), 1);
}

#[test]
fn revocation_survives_a_failed_replacement() {
    let realm = fixture("east");
    let other = fixture("west");
    let foreign = kids(&other);
    administer(&realm, "rotate").unwrap();
    let compromised = kids(&realm);
    realm
        .store
        .lock()
        .unwrap()
        .service_tokens
        .insert("fixture".into(), Instant::now() + Duration::from_secs(60));
    administer(&realm, "revoke").unwrap();
    // No key generator is needed to revoke. A later outage cannot restore trust.
    assert!(administer_with(&realm, "rotate", || Err(())).is_err());
    assert!(kids(&realm).is_empty());
    assert!(realm.store.lock().unwrap().service_tokens.is_empty());
    administer(&realm, "rotate").unwrap();
    let recovered = kids(&realm);
    assert_eq!(recovered.len(), 1);
    assert!(!compromised.contains(&recovered[0]));
    assert_eq!(kids(&other), foreign);
}

#[tokio::test]
async fn lost_signer_stops_issuance_without_exposing_private_members() {
    let realm = fixture("east");
    let response = keys(State(realm.clone())).await.into_response();
    let body = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let published = std::str::from_utf8(&body).unwrap();
    assert!(published.contains("\"n\":") && published.contains("\"kid\":"));
    for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        assert!(!published.contains(&format!("\"{private}\":")));
    }
    realm.signing.lock().unwrap().active = None;
    let request = Request {
        client_id: realm.client.clone(),
        redirect_uri: CALLBACK.into(),
        response_type: "code".into(),
        scope: "openid".into(),
        state: random(),
        nonce: random(),
        code_challenge_method: "S256".into(),
        code_challenge: random(),
    };
    let denied = authorize(State(realm.clone()), Ok(Query(request)))
        .await
        .unwrap_err();
    assert_eq!(denied.1["error"], "temporarily_unavailable");
    assert!(realm.store.lock().unwrap().codes.is_empty());
    administer(&realm, "rotate").unwrap();
    assert_eq!(kids(&realm).len(), 1);
}
