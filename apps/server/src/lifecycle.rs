//! Drain before exit. Readiness fails first so load balancers stop routing,
//! then the listener closes, then accepted requests get a bounded finish.
use std::{
    ffi::OsString,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::signal::unix::{signal, SignalKind};

/// Applies after the listener closes. Keep the orchestrator's kill deadline
/// above the drain delay plus this value.
pub const FINISH: Duration = Duration::from_secs(10);
const DEFAULT_DRAIN: u64 = 5;
const MAX_DRAIN: u64 = 60;

#[derive(Clone)]
pub struct Lifecycle {
    draining: Arc<AtomicBool>,
    delay: Duration,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self::new(None).expect("the default drain delay is valid")
    }
}

impl Lifecycle {
    /// Seconds between failing readiness and closing the listener on SIGTERM.
    pub fn new(raw: Option<OsString>) -> Result<Self, &'static str> {
        let delay = match raw {
            None => DEFAULT_DRAIN,
            Some(value) => value
                .to_str()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .filter(|s| *s <= MAX_DRAIN)
                .ok_or("AUTHIKA_DRAIN_SECONDS must be a whole number from 0 to 60")?,
        };
        Ok(Self {
            draining: Arc::default(),
            delay: Duration::from_secs(delay),
        })
    }

    pub fn accepting(&self) -> bool {
        !self.draining.load(Ordering::Acquire)
    }

    pub fn drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Resolves when the listener should close. SIGINT skips the delay because
    /// no load balancer sits in front of an interactive process.
    pub fn listen(&self) -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let state = self.clone();
        Ok(async move {
            tokio::select! {
                _ = terminate.recv() => {
                    state.drain();
                    // A second signal ends the wait early.
                    tokio::select! {
                        _ = tokio::time::sleep(state.delay) => {}
                        _ = terminate.recv() => {}
                        _ = interrupt.recv() => {}
                    }
                }
                _ = interrupt.recv() => state.drain(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_is_bounded() {
        for (raw, seconds) in [("0", 0), ("60", 60)] {
            let state = Lifecycle::new(Some(raw.into())).unwrap();
            assert_eq!(state.delay, Duration::from_secs(seconds));
            assert!(state.accepting());
        }
        assert_eq!(Lifecycle::default().delay, Duration::from_secs(5));
        for raw in ["", "61", "-1", "+1", "1.5", "private"] {
            let error = Lifecycle::new(Some(raw.into())).err().unwrap();
            assert!(error.contains("AUTHIKA_DRAIN_SECONDS") && !error.contains("private"));
        }
    }
}
