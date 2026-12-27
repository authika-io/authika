//! A bounded subset of RFC 7644 filters: eq, co, sw and pr joined by "and".
//! Anything else is an error. Ignoring a term would widen the result.
use super::{
    resource::{Attribute, User},
    Error,
};
use uuid::Uuid;

enum Test {
    Id(Uuid),
    Active(bool),
    Present(Attribute),
    Equals(Attribute, String),
    Contains(Attribute, String),
    StartsWith(Attribute, String),
}

pub(super) struct Filter(Vec<Test>);

/// Take one word and the single space after it, if any.
fn word<'a>(rest: &mut &'a str) -> &'a str {
    let (word, tail) = rest.split_once(' ').unwrap_or((rest, ""));
    *rest = tail;
    word
}

/// Quoted text with \" and \\ as the only escapes. Leaves the rest untouched.
fn quoted(rest: &mut &str) -> Option<String> {
    let body = rest.strip_prefix('"')?;
    let mut value = String::new();
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => {
                *rest = &body[at + 1..];
                return Some(value);
            }
            '\\' => value.push(
                chars
                    .next()
                    .map(|(_, c)| c)
                    .filter(|c| "\"\\".contains(*c))?,
            ),
            c if c.is_control() => return None,
            c => value.push(c),
        }
    }
    None
}

impl Filter {
    pub(super) fn parse(input: &str) -> Result<Self, Error> {
        if input.len() > 512 {
            return Err(Error::InvalidFilter);
        }
        Self::terms(input).ok_or(Error::InvalidFilter)
    }

    fn terms(mut rest: &str) -> Option<Self> {
        let mut tests = Vec::new();
        loop {
            if tests.len() >= 4 {
                return None;
            }
            tests.push(Self::term(&mut rest)?);
            if rest.is_empty() {
                return Some(Self(tests));
            }
            rest = rest.strip_prefix(' ')?;
            if !word(&mut rest).eq_ignore_ascii_case("and") {
                return None;
            }
        }
    }

    fn term(rest: &mut &str) -> Option<Test> {
        let name = word(rest);
        // Presence takes no value, so keep the separator for the caller.
        if let Some(tail) = rest
            .get(..2)
            .filter(|op| op.eq_ignore_ascii_case("pr"))
            .map(|_| &rest[2..])
            .filter(|tail| tail.is_empty() || tail.starts_with(' '))
        {
            *rest = tail;
            return Attribute::parse(name)
                .filter(|a| *a != Attribute::Active)
                .map(Test::Present);
        }
        let op = word(rest).to_ascii_lowercase();
        if name.eq_ignore_ascii_case("id") {
            let id = quoted(rest)?;
            return (op == "eq")
                .then(|| Uuid::parse_str(&id).ok().map(Test::Id))
                .flatten();
        }
        let attribute = Attribute::parse(name)?;
        if attribute == Attribute::Active {
            for (text, value) in [("true", true), ("false", false)] {
                if let Some(tail) = rest.strip_prefix(text) {
                    *rest = tail;
                    return (op == "eq").then_some(Test::Active(value));
                }
            }
            return None;
        }
        let value = fold(attribute, &quoted(rest)?);
        match op.as_str() {
            "eq" => Some(Test::Equals(attribute, value)),
            "co" => Some(Test::Contains(attribute, value)),
            "sw" => Some(Test::StartsWith(attribute, value)),
            _ => None,
        }
    }

    pub(super) fn matches(&self, id: Uuid, user: &User) -> bool {
        let check = |attribute, test: &dyn Fn(&str) -> bool| {
            user.text(attribute)
                .is_some_and(|v| test(&fold(attribute, v)))
        };
        self.0.iter().all(|test| match test {
            Test::Id(want) => id == *want,
            Test::Active(want) => user.active() == *want,
            Test::Present(a) => user.text(*a).is_some(),
            Test::Equals(a, want) => check(*a, &|v| v == want),
            Test::Contains(a, want) => check(*a, &|v| v.contains(want.as_str())),
            Test::StartsWith(a, want) => check(*a, &|v| v.starts_with(want.as_str())),
        })
    }
}

/// Only externalId is case-sensitive in the supported schema.
fn fold(attribute: Attribute, value: &str) -> String {
    if attribute == Attribute::ExternalId {
        value.to_owned()
    } else {
        value.to_lowercase()
    }
}
