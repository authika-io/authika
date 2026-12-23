//! Synthetic adapters only. No public endpoints or production enrollment.
#![forbid(unsafe_code)]
#[path = "authenticators/passkey.rs"]
mod passkey;
#[path = "authenticators/totp.rs"]
mod totp;
