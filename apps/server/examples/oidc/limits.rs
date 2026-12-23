//! Admission for the single-source, single-process loopback fixture.
use super::*;
use axum::{extract::Request, middleware::Next};
use iam_core::{
    rate_limit::{Limiter, Limits, Risk},
    realm::RealmState,
};
use uuid::Uuid;

const WINDOW: Duration = Duration::from_secs(10);
const DENIED: StatusCode = StatusCode::TOO_MANY_REQUESTS;

pub(super) struct Budgets {
    realm: Uuid,
    limiter: Limiter,
    web: Client,
    service: Client,
    inspector: Client,
}

struct Client {
    id: Uuid,
    maximum: u16,
    failures: Mutex<Window>,
}

struct Window {
    opened: Instant,
    reserved: u16,
}

impl Client {
    fn new(maximum: u16) -> Self {
        Self {
            id: Uuid::new_v4(),
            maximum,
            failures: Mutex::new(Window {
                opened: Instant::now(),
                reserved: 0,
            }),
        }
    }

    // One source per client. The core FailureGuard expects a synchronous
    // verifier. These reservations span an asynchronous Axum handler.
    fn reserve(&self) -> Result<Instant, StatusCode> {
        let mut window = self.failures.lock().map_err(|_| DENIED)?;
        let now = Instant::now();
        if now.checked_duration_since(window.opened).ok_or(DENIED)? >= WINDOW {
            *window = Window {
                opened: now,
                reserved: 0,
            };
        }
        if window.reserved >= self.maximum {
            return Err(DENIED);
        }
        window.reserved += 1;
        Ok(window.opened)
    }

    fn refund(&self, opened: Instant) -> Result<(), StatusCode> {
        let mut window = self.failures.lock().map_err(|_| DENIED)?;
        if window.opened == opened {
            window.reserved = window.reserved.checked_sub(1).ok_or(DENIED)?;
        }
        Ok(())
    }
}

impl Budgets {
    pub fn new() -> Self {
        let realm = Uuid::new_v4();
        let web = Client::new(96);
        let service = Client::new(16);
        let inspector = Client::new(16);
        let limiter = Limiter::new(
            realm,
            Limits {
                window: WINDOW,
                realm: 1024,
                client: 768,
                elevated: 256,
            },
            &[web.id, service.id, inspector.id],
        )
        .expect("invalid demo limits");
        Self {
            realm,
            limiter,
            web,
            service,
            inspector,
        }
    }

    pub async fn run(&self, request: Request, next: Next) -> Result<Response, StatusCode> {
        // Match the credential verifier selected by the endpoint. Arbitrary
        // IDs, usernames and forwarding headers never allocate counters.
        let (client, elevated) = match request.uri().path() {
            "/introspect" => (&self.inspector, true),
            "/token" | "/revoke" if request.headers().contains_key("authorization") => {
                (&self.service, true)
            }
            "/token" => (&self.web, true),
            "/authorize" | "/revoke" | "/userinfo" | "/logout" => (&self.web, false),
            "/keys" | "/.well-known/openid-configuration" => return Ok(next.run(request).await),
            _ => return Err(DENIED),
        };
        let risk = if elevated {
            Risk::Elevated
        } else {
            Risk::Normal
        };
        self.limiter
            .admit(self.realm, RealmState::Active, client.id, Some(risk))
            .map_err(|_| DENIED)?;
        // Reserve before polling the handler. Cancellation, malformed inputs,
        // verifier outages and failed credentials all keep the reservation.
        let reservation = elevated.then(|| client.reserve()).transpose()?;
        let response = next.run(request).await;
        if let Some(opened) = reservation {
            if response.status().is_success() {
                client.refund(opened)?;
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[test]
    fn concurrent_reservations_cannot_overspend_or_refund_another_window() {
        let client = Client::new(2);
        let accepted = std::thread::scope(|s| {
            let attempts: Vec<_> = (0..12).map(|_| s.spawn(|| client.reserve())).collect();
            attempts
                .into_iter()
                .filter_map(|j| j.join().unwrap().ok())
                .collect::<Vec<_>>()
        });
        assert_eq!(accepted.len(), 2);
        client.refund(accepted[0]).unwrap();
        client.reserve().unwrap();
        assert_eq!(client.reserve(), Err(DENIED));
        client.failures.lock().unwrap().opened -= WINDOW;
        client.reserve().unwrap();
        client.refund(accepted[1]).unwrap();
        client.reserve().unwrap();
        assert_eq!(client.reserve(), Err(DENIED));
    }

    async fn attempt(app: &Router, realm: &str, path: &str) -> Response {
        let req = Request::post(format!("/{realm}/{path}"))
            .header("authorization", "Basic malformed")
            .header("x-forwarded-for", random())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id={}",
                random()
            )))
            .unwrap();
        app.clone().oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn failed_credentials_are_bounded_by_realm_and_verifier() {
        let east = fixture("east");
        let app = Router::new()
            .nest("/east", routes(east.clone()))
            .nest("/west", routes(fixture("west")));
        for _ in 0..16 {
            assert_eq!(
                attempt(&app, "east", "token").await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        for path in ["token", "revoke"] {
            let denied = attempt(&app, "east", path).await;
            assert_eq!(denied.status(), DENIED);
            assert!(axum::body::to_bytes(denied.into_body(), 1)
                .await
                .unwrap()
                .is_empty());
        }
        assert_eq!(
            attempt(&app, "west", "token").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            attempt(&app, "east", "introspect").await.status(),
            StatusCode::NOT_FOUND
        );
        east.limits.service.failures.lock().unwrap().opened -= WINDOW;
        assert_eq!(
            attempt(&app, "east", "token").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(std::thread::spawn(move || {
            let _guard = east.limits.service.failures.lock().unwrap();
            panic!("simulated counter failure")
        })
        .join()
        .is_err());
        assert_eq!(attempt(&app, "east", "token").await.status(), DENIED);
    }
}
