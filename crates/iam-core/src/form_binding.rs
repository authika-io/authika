//! Ties a rendered form to the browser that loaded it, without server state.
//! The browser holds a random cookie and the form a digest of it. Another site
//! can submit the form but can neither read the cookie nor compute the digest.
use crate::activation::Challenge;
use argon2::password_hash::Output;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};
use std::time::Instant;

fn digest(cookie: &str) -> Option<Output> {
    let secret: [u8; 32] = URL_SAFE_NO_PAD.decode(cookie).ok()?.try_into().ok()?;
    let mut hash = Sha256::new();
    hash.update(b"authika form\0");
    hash.update(secret);
    Output::new(&hash.finalize()).ok()
}

/// A new cookie value.
pub fn issue() -> Option<String> {
    let (_, secret) = Challenge::issue(Instant::now()).ok()?;
    Some(URL_SAFE_NO_PAD.encode(secret.into_bytes()))
}

/// The hidden form value for a cookie. None if the cookie is malformed.
pub fn proof(cookie: &str) -> Option<String> {
    Some(URL_SAFE_NO_PAD.encode(digest(cookie)?.as_bytes()))
}

/// Compares in constant time.
pub fn matches(cookie: &str, proof: &str) -> bool {
    let supplied = URL_SAFE_NO_PAD
        .decode(proof)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .and_then(|bytes| Output::new(&bytes).ok());
    matches!((digest(cookie), supplied), (Some(a), Some(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_browser_matches() {
        let (first, second) = (issue().unwrap(), issue().unwrap());
        assert_ne!(first, second);
        let form = proof(&first).unwrap();
        assert!(matches(&first, &form));
        assert_ne!(form, first);
        for (cookie, value) in [
            (second.as_str(), form.as_str()),
            (&first, &first),
            (&first, ""),
            ("", &form),
            ("", ""),
            (&first[1..], &form),
        ] {
            assert!(!matches(cookie, value));
        }
        assert!(proof("short").is_none());
    }
}
