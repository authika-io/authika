//! RS256 signing keys of one realm, read from mounted files.
//!
//! ADR 0004 asks for a signer that never releases its key. None has been
//! selected, so this is the replaceable stand-in: private keys live in this
//! process and nothing outside this module can read them.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{
    rand::SystemRandom,
    rsa::{KeyPair, PublicKeyComponents},
    signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256},
};
use rustls::pki_types::{pem::PemObject, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::ErrorKind, path::Path};

const LARGEST_FILE: u64 = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidKey;

// Deliberately no Debug, Clone or serialization.
struct Key {
    pair: KeyPair,
    id: String,
    public: Value,
}

impl Key {
    fn parse(pem: &[u8]) -> Result<Self, InvalidKey> {
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem).map_err(|_| InvalidKey)?;
        let pair = KeyPair::from_pkcs8(der.secret_pkcs8_der()).map_err(|_| InvalidKey)?;
        let parts: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
        let (n, e) = (
            URL_SAFE_NO_PAD.encode(parts.n),
            URL_SAFE_NO_PAD.encode(parts.e),
        );
        // RFC 7638 thumbprint, so every node derives the same key ID.
        let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
        let id = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical));
        let public = json!({"kty":"RSA","use":"sig","alg":"RS256","kid":id,"n":n,"e":e});
        Ok(Self { pair, id, public })
    }

    /// None if the file does not exist.
    fn load(path: &Path) -> Result<Option<Self>, InvalidKey> {
        let length = match fs::metadata(path) {
            Ok(file) if file.is_file() => file.len(),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            _ => return Err(InvalidKey),
        };
        if length > LARGEST_FILE {
            return Err(InvalidKey);
        }
        Self::parse(&fs::read(path).map_err(|_| InvalidKey)?).map(Some)
    }
}

/// `active.pem` signs. `next.pem` and `previous.pem` are only published, so
/// that verifiers know a key before it signs and after it stopped.
pub struct KeyRing {
    active: Key,
    published: Value,
}

impl KeyRing {
    pub fn load(directory: &Path) -> Result<Self, InvalidKey> {
        let active = Key::load(&directory.join("active.pem"))?.ok_or(InvalidKey)?;
        let mut keys = vec![active.public.clone()];
        for name in ["next.pem", "previous.pem"] {
            if let Some(key) = Key::load(&directory.join(name))? {
                if keys.iter().any(|known| known["kid"] == key.public["kid"]) {
                    return Err(InvalidKey);
                }
                keys.push(key.public);
            }
        }
        Ok(Self {
            active,
            published: json!({ "keys": keys }),
        })
    }

    /// The public key set.
    pub fn published(&self) -> &Value {
        &self.published
    }

    /// Whether two realms were given a common key.
    pub fn overlaps(&self, other: &Self) -> bool {
        let ids = |ring: &Self| -> Vec<Value> {
            let keys = ring.published["keys"].as_array();
            keys.into_iter()
                .flatten()
                .map(|k| k["kid"].clone())
                .collect()
        };
        ids(self).iter().any(|id| ids(other).contains(id))
    }

    /// Sign claims that the caller has already decided on.
    pub fn sign(&self, claims: &Value) -> Option<String> {
        let header = json!({"alg":"RS256","typ":"JWT","kid":self.active.id});
        let mut token = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut signature = vec![0; self.active.pair.public().modulus_len()];
        self.active
            .pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                token.as_bytes(),
                &mut signature,
            )
            .ok()?;
        token.push('.');
        token.push_str(&URL_SAFE_NO_PAD.encode(signature));
        Some(token)
    }

    /// The claims of a token that one of the published keys signed. The caller
    /// decides on issuer, audience and expiry.
    pub fn open(&self, token: &str) -> Option<Value> {
        let (message, signature) = token.rsplit_once('.')?;
        let (header, claims) = message.split_once('.')?;
        let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();
        let header: Value = serde_json::from_slice(&decode(header)?).ok()?;
        if header["alg"] != "RS256" {
            return None;
        }
        let keys = self.published["keys"].as_array()?;
        let key = keys.iter().find(|key| key["kid"] == header["kid"])?;
        let part = |name: &str| decode(key[name].as_str()?);
        PublicKeyComponents {
            n: part("n")?,
            e: part("e")?,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            message.as_bytes(),
            &decode(signature)?,
        )
        .ok()?;
        serde_json::from_slice(&decode(claims)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::RsaPublicKeyComponents;
    use std::{path::PathBuf, process::Command};

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn generate(&self, name: &str, bits: u16) {
            let status = Command::new("openssl")
                .args(["genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt"])
                .arg(format!("rsa_keygen_bits:{bits}"))
                .arg("-out")
                .arg(self.0.join(name))
                .status()
                .unwrap();
            assert!(status.success());
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn signs_with_the_active_key_and_publishes_no_private_part() {
        let files = Directory::new();
        assert!(KeyRing::load(&files.0).is_err());
        files.generate("active.pem", 2048);
        files.generate("next.pem", 2048);
        let ring = KeyRing::load(&files.0).unwrap();
        let keys = ring.published()["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        for key in keys {
            let mut names: Vec<_> = key.as_object().unwrap().keys().collect();
            names.sort();
            assert_eq!(names, ["alg", "e", "kid", "kty", "n", "use"]);
        }
        let token = ring.sign(&json!({"sub":"fixture"})).unwrap();
        let (message, signature) = token.rsplit_once('.').unwrap();
        let decode = |value: &Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
        let verify = |key: &Value| {
            RsaPublicKeyComponents {
                n: decode(&key["n"]),
                e: decode(&key["e"]),
            }
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                message.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .is_ok()
        };
        assert!(verify(&keys[0]) && !verify(&keys[1]));
        // Another node reads the same files and publishes the same key IDs.
        let again = KeyRing::load(&files.0).unwrap();
        assert_eq!(again.published(), ring.published());
        assert!(again.overlaps(&ring));
        assert_eq!(again.open(&token), Some(json!({"sub":"fixture"})));
        let (head, body) = message.split_once('.').unwrap();
        let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let id = &keys[0]["kid"];
        for forged in [
            format!("{head}.{}.{signature}", encode(json!({"sub":"other"}))),
            format!("{}.{body}.", encode(json!({"alg":"none","kid":id}))),
            format!(
                "{}.{body}.{signature}",
                encode(json!({"alg":"HS256","kid":id}))
            ),
            format!(
                "{}.{body}.{signature}",
                encode(json!({"alg":"RS256","kid":keys[1]["kid"]}))
            ),
            message.to_owned(),
            String::new(),
        ] {
            assert!(ring.open(&forged).is_none());
        }
    }

    #[test]
    fn unusable_files_are_refused() {
        let files = Directory::new();
        files.generate("active.pem", 2048);
        fs::copy(files.0.join("active.pem"), files.0.join("previous.pem")).unwrap();
        assert!(KeyRing::load(&files.0).is_err());
        files.generate("previous.pem", 1024);
        assert!(KeyRing::load(&files.0).is_err());
        for content in ["", "private", &"x".repeat(LARGEST_FILE as usize + 1)] {
            fs::write(files.0.join("previous.pem"), content).unwrap();
            assert!(KeyRing::load(&files.0).is_err());
        }
        fs::remove_file(files.0.join("previous.pem")).unwrap();
        assert!(KeyRing::load(&files.0).is_ok());
    }
}
