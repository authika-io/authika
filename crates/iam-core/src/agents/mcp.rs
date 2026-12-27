//! Resource-server decisions for MCP over HTTP, specification 2026-07-28.
//! A trusted verifier checks the token signature first. This module has no
//! transport, never sees the bearer token and never forwards one.
use super::{
    activity::{self, Phase},
    authorization::{Grant, Permission, Request},
    delegation::{Authorized, Operation},
    identity::Agent,
    Denied,
};
use crate::audit_events::{EventV1, Outcome};
use uuid::Uuid;

const TOOLS: usize = 64;
const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

pub struct Tool {
    pub name: String,
    /// The OAuth scope advertised for this tool. Scopes have no hierarchy.
    pub scope: String,
    pub permission: Permission,
    pub approval: bool,
}

/// Claims from a token whose signature, algorithm and key were verified
/// against this realm's issuer. The grant comes from the token record.
pub struct VerifiedToken {
    pub issuer: String,
    pub audience: Vec<String>,
    pub scopes: Vec<String>,
    pub grant: Grant,
}

pub struct Call<'a> {
    pub token: Option<&'a VerifiedToken>,
    /// Resolved for this request. An unavailable directory supplies None.
    pub agent: Option<&'a Agent>,
    pub tool: &'a str,
    pub arguments: &'a [u8],
    pub approved: Option<Authorized>,
}

/// Challenge strings are complete WWW-Authenticate values.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    Unauthenticated(String),
    InsufficientScope(String),
    /// Also covers unknown tools, so names cannot be probed.
    Forbidden,
    Unavailable,
    /// The tool ran and reported failure. Map to a tool error, not HTTP.
    ToolFailed,
}

impl Refusal {
    pub fn status(&self) -> u16 {
        match self {
            Self::Unauthenticated(_) => 401,
            Self::InsufficientScope(_) | Self::Forbidden => 403,
            Self::Unavailable => 503,
            Self::ToolFailed => 200,
        }
    }
}

pub struct Server {
    realm: Uuid,
    issuer: String,
    resource: String,
    metadata: String,
    tools: Vec<Tool>,
}

impl Server {
    /// Take every value from reviewed configuration, never from a request.
    pub fn new(
        realm: Uuid,
        issuer: &str,
        resource: &str,
        audience: Uuid,
        tools: Vec<Tool>,
    ) -> Result<Self, Denied> {
        split(issuer)?;
        let (origin, path) = split(resource)?;
        let unique = tools.iter().enumerate().all(|(i, tool)| {
            tools[..i]
                .iter()
                .all(|other| other.name != tool.name && other.scope != tool.scope)
        });
        if realm.is_nil()
            || !(1..=TOOLS).contains(&tools.len())
            || !unique
            || !tools.iter().all(|tool| {
                label(&tool.name)
                    && label(&tool.scope)
                    && tool.scope != "offline_access"
                    && tool.permission.valid()
                    && tool.permission.audience == audience
            })
        {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            issuer: issuer.to_owned(),
            resource: resource.to_owned(),
            metadata: format!("{origin}{WELL_KNOWN}{path}"),
            tools,
        })
    }

    fn scopes(&self, separator: &str) -> String {
        let scopes: Vec<_> = self.tools.iter().map(|t| t.scope.as_str()).collect();
        scopes.join(separator)
    }

    /// Protected resource metadata. Construction limits every inserted value
    /// to characters that need no JSON escaping.
    pub fn metadata(&self) -> String {
        format!(
            "{{\"resource\":\"{}\",\"authorization_servers\":[\"{}\"],\
             \"scopes_supported\":[\"{}\"],\"bearer_methods_supported\":[\"header\"]}}",
            self.resource,
            self.issuer,
            self.scopes("\",\"")
        )
    }

    fn unauthenticated(&self, presented: bool) -> Refusal {
        let error = if presented {
            "error=\"invalid_token\", "
        } else {
            ""
        };
        Refusal::Unauthenticated(format!(
            "Bearer {error}resource_metadata=\"{}\", scope=\"{}\"",
            self.metadata,
            self.scopes(" ")
        ))
    }

    /// Accept only a token issued by this realm for this server alone.
    fn authenticate<'a>(
        &self,
        now: u64,
        token: Option<&'a VerifiedToken>,
        agent: Option<&'a Agent>,
    ) -> Result<(&'a VerifiedToken, &'a Agent), Refusal> {
        let token = token.ok_or_else(|| self.unauthenticated(false))?;
        if token.issuer != self.issuer || token.audience != [self.resource.as_str()] {
            return Err(self.unauthenticated(true));
        }
        let agent = agent.ok_or(Refusal::Unavailable)?;
        if agent.machine().realm != self.realm || !token.grant.live(agent.principal(), now) {
            return Err(self.unauthenticated(true));
        }
        Ok((token, agent))
    }

    fn permits(&self, now: u64, token: &VerifiedToken, agent: &Agent, tool: &Tool) -> bool {
        token.scopes.contains(&tool.scope)
            && token
                .grant
                .authorize(
                    Some(agent),
                    now,
                    Request {
                        realm: self.realm,
                        permission: tool.permission,
                    },
                )
                .is_ok()
    }

    /// List only tools this token can use. Listing never authorizes a call.
    pub fn list(
        &self,
        now: u64,
        token: Option<&VerifiedToken>,
        agent: Option<&Agent>,
    ) -> Result<Vec<&Tool>, Refusal> {
        let (token, agent) = self.authenticate(now, token, agent)?;
        Ok(self
            .tools
            .iter()
            .filter(|tool| self.permits(now, token, agent, tool))
            .collect())
    }

    /// Decide, record the decision, then run. A refused decision record stops
    /// the tool. A refused execution record withholds the result.
    pub fn call<T>(
        &self,
        now: u64,
        call: Call<'_>,
        mut audit: impl FnMut(EventV1) -> Result<(), Denied>,
        run: impl FnOnce(&Tool, &[u8]) -> Result<T, Denied>,
    ) -> Result<T, Refusal> {
        let (token, agent) = self.authenticate(now, call.token, call.agent)?;
        let tool = self
            .tools
            .iter()
            .find(|tool| tool.name == call.tool)
            .filter(|tool| agent.principal().scope().includes(tool.permission))
            .ok_or(Refusal::Forbidden)?;
        let decision = if !self.permits(now, token, agent, tool) {
            Err(Refusal::InsufficientScope(format!(
                "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{}\"",
                tool.scope, self.metadata
            )))
        } else {
            match (tool.approval, &call.approved) {
                (false, None) => Ok(agent.owner()),
                (true, Some(approved)) => {
                    let op = approved.operation();
                    (op.agent == agent.machine()
                        && op.permission == tool.permission
                        && op.parameters == Operation::digest(call.arguments))
                    .then_some(op.delegator)
                    .ok_or(Refusal::Forbidden)
                }
                _ => Err(Refusal::Forbidden),
            }
        };
        let mut record = |delegator, phase, success| {
            let outcome = if success {
                Outcome::Success
            } else {
                Outcome::Failure
            };
            activity::event(now, agent, delegator, tool.permission, phase, outcome)
                .and_then(&mut audit)
                .map_err(|_| Refusal::Unavailable)
        };
        let delegator = match decision {
            Ok(delegator) => delegator,
            Err(refusal) => {
                // The call stays denied whether or not the sink is available.
                let _ = record(agent.owner(), Phase::Decided, false);
                return Err(refusal);
            }
        };
        record(delegator, Phase::Decided, true)?;
        let result = run(tool, call.arguments);
        record(delegator, Phase::Executed, result.is_ok())?;
        result.map_err(|_| Refusal::ToolFailed)
    }
}

fn label(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// Split a canonical HTTPS URI into origin and path. Reject instead of
/// normalizing. Queries, fragments, user information, percent encoding,
/// empty or dot segments and a trailing slash are all invalid.
fn split(uri: &str) -> Result<(&str, &str), Denied> {
    let rest = uri.strip_prefix("https://").ok_or(Denied)?;
    let slash = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(slash);
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host_ok = (1..=253).contains(&host.len())
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    // The default port and leading zeros have a shorter canonical form.
    let port_ok = port.is_none_or(|port| {
        port.parse::<u16>()
            .is_ok_and(|n| n != 0 && n != 443 && n.to_string() == port)
    });
    let path_ok = path.is_empty()
        || path[1..].split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        });
    if uri.len() > 512 || !host_ok || !port_ok || !path_ok {
        return Err(Denied);
    }
    Ok(uri.split_at("https://".len() + slash))
}
