//! Offline OIDC callback exercise. No networking, credentials or session issuance.
#![forbid(unsafe_code)]
use iam_core::{
    broker::{Adapter, Broker, Callback, Decision, Directory, Metadata, Policy, Verified},
    flow::{authentication::Provider, Binding},
    mfa_recovery::Session,
    password_policy::history::{Account, Denied},
    realm::RealmState::Active,
};
use jsonwebtoken::{
    decode, encode, get_current_timestamp, jwk::Jwk, Algorithm::RS256, DecodingKey, EncodingKey,
    Header, Validation,
};
use serde::{Deserialize, Serialize};
use std::{process::Command, time::Instant};
use uuid::Uuid;

#[path = "broker/profiles.rs"]
mod profiles;
use profiles::Profile;

#[derive(Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    id_token_signing_alg_values_supported: Vec<String>,
}

impl Discovery {
    // Match all routes against trusted configuration before using any metadata.
    fn validate(&self, profile: &Profile) -> Result<(), Denied> {
        let [authorization, token, keys] = profile.endpoints()?;
        if self.issuer != profile.issuer()?
            || self.authorization_endpoint != authorization
            || self.token_endpoint != token
            || self.jwks_uri != keys
            || !self
                .id_token_signing_alg_values_supported
                .iter()
                .any(|a| a == "RS256")
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    azp: Option<String>,
    tid: Option<String>,
    nonce: String,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    email_verified: bool,
}

// Immutable, trusted per-provider configuration. No key material from callback headers.
struct Registration {
    provider: Provider,
    profile: Profile,
    audience: Uuid,
    kid: String,
    fixture_contact: Uuid,
    key: DecodingKey,
}

#[cfg_attr(test, derive(Clone))]
struct Pending<'a> {
    registration: &'a Registration,
    binding: Binding,
    nonce: Uuid,
    state: Uuid,
}

struct Response {
    issuer: String,
    state: Uuid,
    // None represents denied consent. Err represents an unavailable token exchange.
    exchange: Option<Result<String, Denied>>,
}

struct Exchange<'a> {
    pending: Pending<'a>,
    response: Option<Response>,
}

impl Adapter for Exchange<'_> {
    fn verify(
        &mut self,
        metadata: &Metadata,
        flow: Binding,
        nonce: Uuid,
    ) -> Result<Verified, Denied> {
        let response = self.response.take().ok_or(Denied)?;
        let pending = &self.pending;
        let reg = pending.registration;
        if pending.state != response.state
            || pending.binding != flow
            || pending.nonce != nonce
            || flow.realm != reg.provider.realm
            || metadata.provider().id != reg.provider.id
            || metadata.provider().realm != reg.provider.realm
            || !reg.provider.enabled
            || metadata.audience() != reg.audience
            || metadata.issuer() != reg.profile.issuer()?
            || response.issuer != metadata.issuer()
        {
            return Err(Denied);
        }

        let jwt = response.exchange.ok_or(Denied)??;
        if jwt.len() > 16384 {
            return Err(Denied);
        }
        let mut policy = Validation::new(RS256);
        policy.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
        policy.set_audience(&[reg.audience]);
        policy.set_issuer(&[metadata.issuer()]);
        policy.leeway = 0;
        policy.validate_nbf = true;
        let signed = decode::<Claims>(&jwt, &reg.key, &policy).map_err(|_| Denied)?;
        let mut expected = Header::new(RS256);
        expected.kid = Some(reg.kid.clone());
        let c = signed.claims;
        let now = get_current_timestamp();
        if signed.header != expected
            || c.nonce != nonce.to_string()
            || c.iat > now
            || c.exp <= now
            || c.exp - c.iat > 3600
            || c.sub.is_empty()
            || c.sub.len() > 255
            || !c.sub.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Denied);
        }
        reg.profile
            .validate_claims(c.tid.as_deref(), c.azp.as_deref(), reg.audience)?;
        // Synthetic trusted mapping for the only contact known to this fixture.
        if c.sub != "fixture-user" {
            return Err(Denied);
        }
        Ok(Verified {
            issuer: c.iss,
            audience: reg.audience,
            nonce,
            subject: c.sub,
            contact: reg.fixture_contact,
            email_verified: c.email_verified,
            profile_complete: true,
        })
    }
}

#[path = "broker/fixture.rs"]
mod fixture;

fn main() -> Result<(), Denied> {
    let signer = fixture::signer()?;
    for profile in Profile::samples() {
        fixture::exercise(profile, &signer)?;
    }
    println!("Offline OIDC linking and returning login passed for four profiles.");
    Ok(())
}
