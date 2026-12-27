//! Offline #145 rehearsal. No socket, DNS resolver or redirect handler.
use iam_core::{
    audit_events::{Delivery, Details, Error, EventV1, Journal, Outcome},
    organization::RealmUser,
};
use jsonwebtoken::{
    decode, encode, get_current_timestamp, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

const DESTINATION: &str = "https://audit.example.invalid/v1/events";
const TTL: u64 = 60;
const CAPACITY: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Notice {
    iss: String,
    aud: String,
    jti: String,
    iat: u64,
    exp: u64,
    version: u8,
    administrative: bool,
    succeeded: bool,
}

struct Job {
    body: String,
    expires: u64,
    due: u64,
    attempts: u8,
}

struct Outbox {
    journal: Journal,
    worker: RealmUser,
    signer: EncodingKey,
    pending: HashMap<Uuid, Job>,
}

struct Inbox {
    realm: Uuid,
    verifier: DecodingKey,
    seen: HashMap<Uuid, u64>,
    observed: u64,
}

fn provision(
    writer: RealmUser,
    worker: RealmUser,
    endpoint: &str,
) -> Result<(Outbox, Inbox), Error> {
    // Match the entire trusted synthetic route, never a URL prefix or suffix.
    if endpoint != DESTINATION {
        return Err(Error::Denied);
    }
    let journal = Journal::new(writer, worker, 1)?;
    let secret = rand::random::<[u8; 32]>();
    Ok((
        Outbox {
            journal,
            worker,
            signer: EncodingKey::from_secret(&secret).map_err(|_| Error::Unavailable)?,
            pending: HashMap::new(),
        },
        Inbox {
            realm: writer.realm,
            verifier: DecodingKey::from_secret(&secret).map_err(|_| Error::Unavailable)?,
            seen: HashMap::new(),
            observed: 0,
        },
    ))
}

impl Outbox {
    fn record(
        &mut self,
        writer: Option<RealmUser>,
        now: u64,
        event: EventV1,
    ) -> Result<Delivery, Error> {
        self.journal.record(writer, now, event, |valid| {
            // Notice version 1 cannot describe agent activity. Refuse rather
            // than deliver it mislabeled as an authentication event.
            if matches!(valid.details, Details::Agent(_)) {
                return false;
            }
            self.pending.retain(|_, job| now < job.expires);
            if self.pending.len() >= CAPACITY {
                return false;
            }
            let claims = Notice {
                iss: valid.realm.to_string(),
                aud: DESTINATION.to_owned(),
                jti: valid.id.to_string(),
                iat: now,
                exp: now + TTL, // The journal bounds Unix days to u32.
                version: EventV1::SCHEMA_VERSION,
                administrative: matches!(valid.details, Details::Administrator { .. }),
                succeeded: valid.outcome == Outcome::Success,
            };
            let Ok(body) = encode(&Header::new(Algorithm::HS256), &claims, &self.signer) else {
                return false;
            };
            self.pending.insert(
                valid.id,
                Job {
                    body,
                    expires: claims.exp,
                    due: now,
                    attempts: 0,
                },
            );
            true
        })
    }

    /// The callback models a single attempt. None represents a transport timeout.
    fn deliver(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        id: Uuid,
        post: impl FnOnce(&str, &str) -> Option<u16>,
    ) -> Result<(), Error> {
        if caller != Some(self.worker) {
            return Err(Error::Denied);
        }
        self.journal.advance(now)?;
        let job = self.pending.get(&id).ok_or(Error::Invalid)?;
        if now < job.due {
            return Err(Error::Unavailable);
        }
        let mut job = self.pending.remove(&id).ok_or(Error::Invalid)?;
        if now >= job.expires {
            return Err(Error::Invalid);
        }
        job.attempts += 1;
        match post(DESTINATION, &job.body) {
            Some(200..=299) => Ok(()),
            None | Some(408 | 429 | 500..=599) => {
                job.due = now + (1 << (job.attempts - 1));
                if job.attempts < 3 && job.due < job.expires {
                    self.pending.insert(id, job);
                }
                Err(Error::Unavailable)
            }
            _ => Err(Error::Denied), // Includes every redirect.
        }
    }
}

impl Inbox {
    /// One authoritative receiver serializes validation and idempotent acceptance.
    fn accept(&mut self, now: u64, body: &str) -> Result<Delivery, Error> {
        if now < self.observed || body.len() > 2048 {
            return Err(Error::Invalid);
        }
        self.observed = now;
        let mut policy = Validation::new(Algorithm::HS256);
        policy.leeway = 0;
        policy.set_audience(&[DESTINATION]);
        policy.set_issuer(&[self.realm]);
        let notice = decode::<Notice>(body, &self.verifier, &policy)
            .map_err(|_| Error::Denied)?
            .claims;
        let id = Uuid::parse_str(&notice.jti).map_err(|_| Error::Invalid)?;
        if id.is_nil()
            || notice.version != EventV1::SCHEMA_VERSION
            || now < notice.iat
            || now >= notice.exp
            || notice.exp.checked_sub(notice.iat) != Some(TTL)
        {
            return Err(Error::Invalid);
        }
        self.seen.retain(|_, expires| now < *expires);
        if self.seen.contains_key(&id) {
            return Ok(Delivery::Duplicate);
        }
        if self.seen.len() >= CAPACITY {
            return Err(Error::Unavailable);
        }
        self.seen.insert(id, notice.exp);
        Ok(Delivery::Recorded)
    }
}

fn sample() -> (RealmUser, RealmUser, EventV1) {
    let realm = Uuid::new_v4();
    let principal = || RealmUser {
        realm,
        user: Uuid::new_v4(),
    };
    let writer = principal();
    let event = EventV1 {
        realm,
        id: Uuid::new_v4(),
        at: get_current_timestamp(),
        outcome: Outcome::Success,
        details: Details::Login {
            subject: Some(principal()),
        },
    };
    (writer, principal(), event)
}

fn main() -> Result<(), Error> {
    let (writer, worker, event) = sample();
    let (mut sender, mut receiver) = provision(writer, worker, DESTINATION)?;
    sender.record(Some(writer), event.at, event)?;
    sender.deliver(Some(worker), event.at, event.id, |_, body| {
        receiver.accept(event.at, body).ok().map(|_| 204)
    })?;
    println!("Synthetic audit delivery accepted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn only_fixed_route_and_local_authorities() {
        let (writer, worker, event) = sample();
        for bad in [
            "http://127.0.0.1/",
            "https://audit.example.invalid@localhost/v1/events",
            "https://[::1]/",
            "https://audit.example.invalid/v1/events?url=internal",
        ] {
            assert!(provision(writer, worker, bad).is_err());
        }
        let (mut sender, _) = provision(writer, worker, DESTINATION).unwrap();
        let now = event.at;
        for caller in [None, Some(worker), Some(sample().0)] {
            assert_eq!(sender.record(caller, now, event), Err(Error::Denied));
        }
        assert_eq!(
            sender.record(Some(writer), now, sample().2),
            Err(Error::Denied)
        );
        sender.record(Some(writer), now, event).unwrap();
        assert_eq!(
            sender.record(Some(writer), now, event),
            Ok(Delivery::Duplicate)
        );
        assert_eq!(
            sender.record(
                Some(writer),
                now,
                EventV1 {
                    outcome: Outcome::Failure,
                    ..event
                }
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            sender.deliver(Some(writer), now, event.id, |_, _| unreachable!()),
            Err(Error::Denied)
        );
        assert_eq!(
            sender.deliver(Some(worker), now, event.id, |_, _| Some(307)),
            Err(Error::Denied)
        );
        assert!(sender.pending.is_empty());
    }

    #[test]
    fn signed_projection_and_serialized_replay() {
        let (writer, worker, event) = sample();
        let (mut sender, receiver) = provision(writer, worker, DESTINATION).unwrap();
        let now = event.at;
        sender.record(Some(writer), now, event).unwrap();
        let body = &sender.pending[&event.id].body;
        let mut other = provision(writer, worker, DESTINATION).unwrap().1;
        assert_eq!(other.accept(now, body), Err(Error::Denied));
        let mut receiver = receiver;
        receiver.realm = Uuid::new_v4();
        assert_eq!(receiver.accept(now, body), Err(Error::Denied));
        receiver.realm = writer.realm;
        let mut altered = body.clone().into_bytes();
        let pos = body.rfind('.').unwrap() + 1;
        altered[pos] = if altered[pos] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            receiver.accept(now, std::str::from_utf8(&altered).unwrap()),
            Err(Error::Denied)
        );
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let json = String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(body.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        let Details::Login {
            subject: Some(actor),
        } = event.details
        else {
            unreachable!()
        };
        for excluded in [actor.user, writer.user, worker.user] {
            assert!(!json.contains(&excluded.to_string()));
        }
        let inbox = Mutex::new(receiver);
        std::thread::scope(|s| {
            let accept = || inbox.lock().unwrap().accept(now, body).unwrap();
            let a = s.spawn(accept);
            let b = s.spawn(accept);
            assert_ne!(a.join().unwrap(), b.join().unwrap());
        });
        let mut receiver = inbox.into_inner().unwrap();
        assert_eq!(receiver.accept(now + TTL, body), Err(Error::Invalid));
        assert!(receiver.accept(now, body).is_err());
    }

    #[test]
    fn expired_jobs_never_reach_the_transport() {
        let (writer, worker, event) = sample();
        let (mut sender, mut receiver) = provision(writer, worker, DESTINATION).unwrap();
        let now = event.at;
        sender.record(Some(writer), now, event).unwrap();
        let body = &sender.pending[&event.id].body;
        assert_eq!(receiver.accept(now - 1, body), Err(Error::Invalid));
        assert_eq!(receiver.accept(now, "malformed"), Err(Error::Denied));
        assert_eq!(receiver.accept(now, &"a".repeat(2049)), Err(Error::Invalid));
        assert!(receiver.seen.is_empty());
        assert_eq!(
            sender.deliver(Some(worker), now + TTL, event.id, |_, _| unreachable!()),
            Err(Error::Invalid)
        );
        assert!(sender.pending.is_empty());
    }

    #[test]
    fn lost_ack_is_safe_and_retry_budget_is_finite() {
        for success in [true, false] {
            let (writer, worker, event) = sample();
            let (mut sender, mut receiver) = provision(writer, worker, DESTINATION).unwrap();
            let now = event.at;
            sender.record(Some(writer), now, event).unwrap();
            let mut attempt = |delay, code| {
                sender.deliver(Some(worker), now + delay, event.id, |url, body| {
                    assert_eq!(url, DESTINATION);
                    assert_eq!(
                        receiver.accept(now + delay, body),
                        Ok(if delay == 0 {
                            Delivery::Recorded
                        } else {
                            Delivery::Duplicate
                        })
                    );
                    code
                })
            };
            assert_eq!(attempt(0, None), Err(Error::Unavailable));
            assert_eq!(attempt(1, Some(429)), Err(Error::Unavailable));
            assert_eq!(attempt(2, Some(204)), Err(Error::Unavailable));
            assert_eq!(
                attempt(3, Some(if success { 204 } else { 503 })).is_ok(),
                success
            );
            assert_eq!(attempt(10, Some(204)), Err(Error::Invalid));
        }
    }
}
