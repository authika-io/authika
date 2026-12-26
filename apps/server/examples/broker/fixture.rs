use super::*;

pub(super) fn signer() -> Result<EncodingKey, Denied> {
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .map_err(|_| Denied)?;
    if !output.status.success() {
        return Err(Denied);
    }
    EncodingKey::from_rsa_pem(&output.stdout).map_err(|_| Denied)
}

struct Local(Account);
impl Directory for Local {
    fn active(&self, account: Account) -> Result<bool, Denied> {
        Ok(account == self.0)
    }
    fn conflicts(&self, realm: Uuid, _: &Verified) -> Result<bool, Denied> {
        Ok(realm != self.0.realm)
    }
}

struct Fixture {
    registration: Registration,
    local: Local,
    discovery: Discovery,
}

impl Fixture {
    fn new(profile: Profile, signer: &EncodingKey) -> Result<(Self, Broker), Denied> {
        let [authorization_endpoint, token_endpoint, jwks_uri] = profile.endpoints()?;
        let discovery = Discovery {
            issuer: profile.issuer()?,
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            id_token_signing_alg_values_supported: vec!["RS256".into()],
        };
        let provider = Provider {
            id: Uuid::new_v4(),
            realm: Uuid::new_v4(),
            enabled: true,
        };
        let audience = Uuid::new_v4();
        let metadata = Metadata::pinned(provider, profile.issuer()?, audience, Uuid::new_v4())?;
        let broker = Broker::new(
            metadata,
            Policy {
                allow_registration: true,
                allow_linking: true,
            },
        );
        let jwk = Jwk::from_encoding_key(signer, RS256).map_err(|_| Denied)?;
        let registration = Registration {
            fixture_contact: Uuid::new_v4(),
            provider,
            profile,
            audience,
            kid: Uuid::new_v4().to_string(),
            key: DecodingKey::from_jwk(&jwk).map_err(|_| Denied)?,
        };
        let local = Local(Account {
            realm: provider.realm,
            user: Uuid::new_v4(),
        });
        Ok((
            Self {
                registration,
                local,
                discovery,
            },
            broker,
        ))
    }

    fn begin(&self, broker: &mut Broker, link: bool) -> Result<(Callback, Pending<'_>), Denied> {
        let registration = &self.registration;
        self.discovery.validate(&registration.profile)?;
        let provider = registration.provider;
        let binding = Binding {
            realm: provider.realm,
            client: Uuid::new_v4(),
            interaction: Uuid::new_v4(),
        };
        let now = Instant::now();
        let session = Session {
            account: self.local.0,
            realm_state: Active,
            id: Uuid::new_v4(),
            revision: 1,
            reauthenticated: Some(now),
            proven_factor: Some(Uuid::new_v4()),
        };
        let nonce = broker.begin(binding, provider, Active, link.then_some(session), now)?;
        let callback = Callback {
            binding,
            provider,
            state: Active,
            nonce,
            now,
            local_proof: link.then_some((nonce, session)),
        };
        Ok((
            callback,
            Pending {
                registration,
                binding,
                nonce,
                state: Uuid::new_v4(),
            },
        ))
    }
}

impl<'a> Pending<'a> {
    fn respond(
        self,
        signer: &EncodingKey,
        edit: impl FnOnce(&mut Header, &mut Claims),
    ) -> Result<Exchange<'a>, Denied> {
        let reg = self.registration;
        let issuer = reg.profile.issuer()?;
        let now = get_current_timestamp();
        let mut claims = Claims {
            iss: issuer.clone(),
            sub: "fixture-user".into(),
            aud: reg.audience.to_string(),
            azp: Some(reg.audience.to_string()),
            tid: match &reg.profile {
                Profile::Entra(id) => Some(id.to_string()),
                _ => None,
            },
            nonce: self.nonce.to_string(),
            exp: now + 120,
            iat: now,
            nbf: Some(now),
            email_verified: true,
        };
        let mut header = Header::new(RS256);
        header.kid = Some(reg.kid.clone());
        edit(&mut header, &mut claims);
        let token = encode(&header, &claims, signer).map_err(|_| Denied)?;
        let response = Some(Response {
            issuer,
            state: self.state,
            exchange: Some(Ok(token)),
        });
        Ok(Exchange {
            pending: self,
            response,
        })
    }
}

pub(super) fn exercise(profile: Profile, signer: &EncodingKey) -> Result<(), Denied> {
    let (f, mut broker) = Fixture::new(profile, signer)?;
    for expected in [Decision::Linked(f.local.0), Decision::Existing(f.local.0)] {
        let (callback, pending) = f.begin(&mut broker, matches!(expected, Decision::Linked(_)))?;
        let mut adapter = pending.respond(signer, |_, _| {})?;
        if broker.finish(callback, &mut adapter, &f.local)? != expected {
            return Err(Denied);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, thread};

    #[test]
    fn link_then_return_and_reject_untrusted_discovery() {
        let key = signer().unwrap();
        for profile in Profile::samples() {
            exercise(profile.clone(), &key).unwrap();
            let (mut f, mut broker) = Fixture::new(profile, &key).unwrap();
            let trusted = f.discovery.clone();
            for index in 0..5 {
                f.discovery = trusted.clone();
                let internal = "https://127.0.0.1/secrets".to_string();
                match index {
                    0 => f.discovery.issuer = "https://other.example.invalid".into(),
                    1 => f.discovery.authorization_endpoint = internal,
                    2 => f.discovery.token_endpoint = internal,
                    3 => f.discovery.jwks_uri = internal,
                    _ => f.discovery.id_token_signing_alg_values_supported.clear(),
                }
                assert!(f.begin(&mut broker, false).is_err());
            }
        }
    }

    #[test]
    fn denied_consent_outage_mixup_and_invalid_evidence_consume_attempt() {
        let key = signer().unwrap();
        let other = signer().unwrap();
        for profile in Profile::samples() {
            let (f, mut broker) = Fixture::new(profile, &key).unwrap();
            for index in 0..18 {
                let (mut callback, pending) = f.begin(&mut broker, true).unwrap();
                let original = callback;
                let mut retry = pending.clone().respond(&key, |_, _| {}).unwrap();
                let actual = if index == 0 { &other } else { &key };
                let mut adapter = pending
                    .respond(actual, |header, claims| {
                        let foreign = Uuid::new_v4().to_string();
                        match index {
                            1 => claims.iss = "https://wrong.example.invalid".into(),
                            2 => claims.nonce = foreign,
                            3 => claims.aud = foreign,
                            4 => claims.azp = Some(foreign),
                            5 => claims.exp = claims.iat,
                            6 => claims.nbf = Some(claims.exp),
                            7 => claims.email_verified = false,
                            8 => header.kid = Some(foreign),
                            9 => header.jku = Some("https://127.0.0.1".into()),
                            17 => claims.tid = Some(foreign),
                            _ => (),
                        }
                    })
                    .unwrap();
                let response = adapter.response.as_mut().unwrap();
                match index {
                    10 => response.state = Uuid::new_v4(),
                    11 => response.issuer = "https://wrong.example.invalid".into(),
                    12 => response.exchange = None,
                    13 => response.exchange = Some(Err(Denied)),
                    14 => response.exchange = Some(Ok("sensitive.invalid".into())),
                    15 => callback.binding.realm = Uuid::new_v4(),
                    16 => callback.local_proof = None,
                    _ => (),
                }
                let err = broker
                    .finish(callback, &mut adapter, &f.local)
                    .err()
                    .unwrap();
                assert_eq!(format!("{err:?}"), "Denied");
                // Fresh valid evidence cannot revive the spent attempt.
                assert!(broker.finish(original, &mut retry, &f.local).is_err());
            }
        }
    }

    #[test]
    fn competing_callbacks_only_link_once() {
        let key = signer().unwrap();
        for profile in Profile::samples() {
            let (f, mut broker) = Fixture::new(profile, &key).unwrap();
            let (callback, pending) = f.begin(&mut broker, true).unwrap();
            let broker = Mutex::new(broker);
            thread::scope(|s| {
                let workers = [pending.clone(), pending].map(|p| {
                    let mut adapter = p.respond(&key, |_, _| {}).unwrap();
                    let broker = &broker;
                    let local = &f.local;
                    s.spawn(move || broker.lock().unwrap().finish(callback, &mut adapter, local))
                });
                assert_eq!(
                    workers
                        .into_iter()
                        .map(|w| w.join().unwrap())
                        .filter(Result::is_ok)
                        .count(),
                    1
                );
            });
        }
    }
}
