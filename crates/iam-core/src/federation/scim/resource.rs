//! Supported subset of the SCIM core User schema (RFC 7643).
use super::Error;

/// A decoded JSON scalar. The transport flattens complex attributes to a path.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    Text(&'a str),
    Flag(bool),
    Null,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Attribute {
    UserName,
    ExternalId,
    DisplayName,
    Email,
    Active,
}

impl Attribute {
    /// Attribute names are case-insensitive. One work email is supported.
    pub(super) fn parse(path: &str) -> Option<Self> {
        [
            ("userName", Self::UserName),
            ("externalId", Self::ExternalId),
            ("displayName", Self::DisplayName),
            ("emails.value", Self::Email),
            ("emails[type eq \"work\"].value", Self::Email),
            ("active", Self::Active),
        ]
        .into_iter()
        .find_map(|(name, attribute)| name.eq_ignore_ascii_case(path).then_some(attribute))
    }
}

/// Server-owned attributes that clients commonly echo back.
pub(super) fn read_only(path: &str) -> bool {
    let root = path.split('.').next().unwrap_or(path);
    ["id", "meta", "schemas"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(root))
}

/// Contains personal data, so there is deliberately no Debug implementation.
/// The email comes from the client and is never evidence of a verified contact.
#[derive(Clone, PartialEq, Eq)]
pub struct User {
    user_name: String,
    external_id: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    active: bool,
}

fn printable(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len())
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

impl User {
    /// Reject unknown attributes, so that a password or role is never dropped
    /// silently. An omitted active flag falls back to the supplied value.
    pub(super) fn map(attributes: &[(&str, Value<'_>)], active: bool) -> Result<Self, Error> {
        let mut user = Self {
            user_name: String::new(),
            external_id: None,
            display_name: None,
            email: None,
            active,
        };
        let mut seen = Vec::new();
        for (path, value) in attributes {
            if read_only(path) {
                continue;
            }
            let attribute = Attribute::parse(path).ok_or(Error::InvalidValue)?;
            if seen.contains(&attribute) {
                return Err(Error::InvalidValue);
            }
            seen.push(attribute);
            user.set(attribute, *value)?;
        }
        if user.user_name.is_empty() {
            return Err(Error::InvalidValue);
        }
        Ok(user)
    }

    pub(super) fn set(&mut self, attribute: Attribute, value: Value<'_>) -> Result<(), Error> {
        match (attribute, value) {
            // ASCII only, so that case folding cannot merge distinct logins.
            (Attribute::UserName, Value::Text(v))
                if (1..=255).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                self.user_name = v.to_owned();
            }
            (Attribute::ExternalId, Value::Text(v)) if printable(v, 255) => {
                self.external_id = Some(v.to_owned());
            }
            (Attribute::DisplayName, Value::Text(v)) if printable(v, 128) => {
                self.display_name = Some(v.to_owned());
            }
            (Attribute::Email, Value::Text(v))
                if v.len() <= 254
                    && v.bytes().all(|b| b.is_ascii_graphic())
                    && v.split_once('@').is_some_and(|(local, domain)| {
                        !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                    }) =>
            {
                self.email = Some(v.to_owned());
            }
            (Attribute::Active, Value::Flag(v)) => self.active = v,
            (Attribute::ExternalId | Attribute::DisplayName | Attribute::Email, Value::Null) => {
                self.clear(attribute)?;
            }
            _ => return Err(Error::InvalidValue),
        }
        Ok(())
    }

    pub(super) fn clear(&mut self, attribute: Attribute) -> Result<(), Error> {
        match attribute {
            Attribute::ExternalId => self.external_id = None,
            Attribute::DisplayName => self.display_name = None,
            Attribute::Email => self.email = None,
            Attribute::UserName | Attribute::Active => return Err(Error::Mutability),
        }
        Ok(())
    }

    /// Text attributes only. The active flag has its own accessor.
    pub(super) fn text(&self, attribute: Attribute) -> Option<&str> {
        match attribute {
            Attribute::UserName => Some(&self.user_name),
            Attribute::ExternalId => self.external_id(),
            Attribute::DisplayName => self.display_name(),
            Attribute::Email => self.email(),
            Attribute::Active => None,
        }
    }

    pub(super) fn collides(&self, other: &Self) -> bool {
        self.user_name.eq_ignore_ascii_case(&other.user_name)
            || (self.external_id.is_some() && self.external_id == other.external_id)
    }

    pub fn user_name(&self) -> &str {
        &self.user_name
    }
    pub fn external_id(&self) -> Option<&str> {
        self.external_id.as_deref()
    }
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }
    pub fn active(&self) -> bool {
        self.active
    }
}
