//! Policy for OAuth token exchange (RFC 8693). A trusted verifier checks token
//! signatures, issuer and type first. The result is evidence for a signer.
use super::Scopes;
use crate::{
    organization::RealmUser,
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MAX_LIFETIME: Duration = Duration::from_secs(300);
/// Includes the actor added by the current exchange.
pub const MAX_ACTORS: usize = 4;
const MAX_RULES: usize = 256;

/// Claims of a verified access token. An ID token is never acceptable here.
pub struct Subject {
    pub token: Uuid,
    pub account: Account,
    pub audience: Uuid,
    pub scopes: Scopes,
    pub expires: Instant,
    /// Prior delegators from the signed act claim, most recent first.
    pub actors: Vec<Uuid>,
}

/// A verified token that the requesting client holds for itself.
pub struct Actor {
    pub token: Uuid,
    pub realm: Uuid,
    pub client: Uuid,
    pub expires: Instant,
}

/// The realm and client come from confidential client authentication.
pub struct Request {
    pub realm: Uuid,
    pub state: RealmState,
    pub client: Uuid,
    pub subject: Subject,
    pub actor: Option<Actor>,
    pub audience: Option<Uuid>,
    pub scope: Option<String>,
    pub now: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The issued token names the client as actor. An actor token is required.
    Delegation,
    /// The issued token hides the client. Reserve for reviewed exceptions.
    Impersonation,
}

/// The client may exchange tokens addressed to source for tokens to target.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Route {
    pub client: Uuid,
    pub source: Uuid,
    pub target: Uuid,
}

pub struct Rule {
    pub scopes: Scopes,
    pub mode: Mode,
}

/// Current authoritative status. Return Denied when no answer is available.
pub trait Authority {
    fn token_live(&self, realm: Uuid, token: Uuid) -> Result<bool, Denied>;
    fn account_active(&self, account: Account) -> Result<bool, Denied>;
    fn client_active(&self, realm: Uuid, client: Uuid) -> Result<bool, Denied>;
}

/// Claims for the signer. Actors become nested act claims, most recent first.
pub struct Exchanged {
    pub id: Uuid,
    pub realm: Uuid,
    pub account: Account,
    pub client: Uuid,
    pub audience: Uuid,
    pub scopes: Scopes,
    pub expires: Instant,
    pub actors: Vec<Uuid>,
}

/// Send only to a protected audit sink, never a public log.
pub struct Event {
    pub id: Uuid,
    pub realm: Uuid,
    pub subject_token: Uuid,
    pub actor_token: Option<Uuid>,
    pub route: Route,
    pub policy_revision: u64,
}

/// Deny by default. Keep one authoritative instance per realm.
pub struct Exchanger {
    manager: RealmUser,
    rules: HashMap<Route, Rule>,
    revision: u64,
}

impl Exchanger {
    /// Trusted provisioning only. The manager controls every route in the realm.
    pub fn new(manager: RealmUser) -> Result<Self, Denied> {
        if manager.realm.is_nil() || manager.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            rules: HashMap::new(),
            revision: 0,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Set or remove one route. The caller authenticates the actor and checks
    /// that both resource IDs belong to active registrations in this realm.
    pub fn set_rule(
        &mut self,
        actor: RealmUser,
        expected: u64,
        route: Route,
        rule: Option<Rule>,
    ) -> Result<(), Denied> {
        if actor != self.manager
            || expected != self.revision
            || [route.client, route.source, route.target]
                .iter()
                .any(Uuid::is_nil)
        {
            return Err(Denied);
        }
        let next = expected.checked_add(1).ok_or(Denied)?;
        match rule {
            Some(rule) => {
                if self.rules.len() >= MAX_RULES && !self.rules.contains_key(&route) {
                    return Err(Denied);
                }
                self.rules.insert(route, rule);
            }
            None => {
                self.rules.remove(&route).ok_or(Denied)?;
            }
        }
        self.revision = next;
        Ok(())
    }

    /// Require audit acceptance before releasing the result to the signer.
    pub fn exchange(
        &self,
        request: Request,
        authority: &impl Authority,
        audit: impl FnOnce(&Event) -> Result<(), Denied>,
    ) -> Result<Exchanged, Denied> {
        let Request {
            realm,
            state,
            client,
            subject,
            actor,
            audience,
            scope,
            now,
        } = request;
        let route = Route {
            client,
            source: subject.audience,
            target: audience.ok_or(Denied)?,
        };
        if realm != self.manager.realm
            || state != RealmState::Active
            || subject.account.realm != realm
            || subject.account.user.is_nil()
            || subject.token.is_nil()
            || subject.expires <= now
        {
            return Err(Denied);
        }
        let rule = self.rules.get(&route).ok_or(Denied)?;
        let scopes = Scopes::parse(&scope.ok_or(Denied)?)?;
        if !scopes.within(&rule.scopes) || !scopes.within(&subject.scopes) {
            return Err(Denied);
        }

        let limit = now.checked_add(MAX_LIFETIME).ok_or(Denied)?;
        let mut expires = subject.expires.min(limit);
        let mut actors = subject.actors;
        let actor_token = match (rule.mode, actor) {
            (Mode::Delegation, Some(actor)) => {
                if actor.realm != realm
                    || actor.client != client
                    || actor.token.is_nil()
                    || actor.token == subject.token
                    || actor.expires <= now
                    || actors.len() >= MAX_ACTORS
                    || actors.contains(&client)
                {
                    return Err(Denied);
                }
                expires = expires.min(actor.expires);
                actors.insert(0, client);
                Some(actor.token)
            }
            // Dropping recorded delegators would hide them from the audience.
            (Mode::Impersonation, None) if actors.is_empty() => None,
            _ => return Err(Denied),
        };

        for token in [Some(subject.token), actor_token].into_iter().flatten() {
            if !authority.token_live(realm, token)? {
                return Err(Denied);
            }
        }
        if !authority.account_active(subject.account)?
            || !authority.client_active(realm, client)?
            || !authority.client_active(realm, route.target)?
        {
            return Err(Denied);
        }
        let id = Uuid::new_v4();
        audit(&Event {
            id,
            realm,
            subject_token: subject.token,
            actor_token,
            route,
            policy_revision: self.revision,
        })?;
        Ok(Exchanged {
            id,
            realm,
            account: subject.account,
            client,
            audience: route.target,
            scopes,
            expires,
            actors,
        })
    }
}

#[cfg(test)]
mod tests;
