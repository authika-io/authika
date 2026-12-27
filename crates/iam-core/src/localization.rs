//! Versioned translations for one realm. A fixed base catalog defines every key
//! and its placeholders, so a translation cannot add or hide data.
use crate::organization::RealmUser;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[cfg(test)]
mod tests;

pub const MAX_TEXT: usize = 500;
const MAX_KEYS: usize = 512;
const MAX_LOCALES: usize = 64;
const RETAINED: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone)]
enum Part {
    Text(String),
    Value(String),
}

#[derive(Clone)]
struct Message(Vec<Part>);

type Messages = BTreeMap<String, Message>;

#[derive(Default)]
struct History {
    revision: u64,
    versions: VecDeque<(u64, Messages)>,
}

pub struct Translations {
    manager: RealmUser,
    locale: String,
    base: Messages,
    locales: HashMap<String, History>,
}

fn check_identifier(value: &str) -> Result<(), Denied> {
    let valid = |b: u8| b.is_ascii_lowercase() || b == b'_';
    if !(1..=64).contains(&value.len()) || !value.bytes().all(valid) {
        return Err(Denied);
    }
    Ok(())
}

/// Two-letter language with an optional two-letter region, in lowercase.
fn check_locale(value: &str) -> Result<(), Denied> {
    let pair = |part: &str| part.len() == 2 && part.bytes().all(|b| b.is_ascii_lowercase());
    let (language, region) = match value.split_once('-') {
        Some((language, region)) => (language, Some(region)),
        None => (value, None),
    };
    if !pair(language) || !region.is_none_or(pair) {
        return Err(Denied);
    }
    Ok(())
}

// Reject controls and bidirectional overrides that can disguise displayed text.
fn check_text(value: &str) -> Result<(), Denied> {
    if value.len() > MAX_TEXT
        || value.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(Denied);
    }
    Ok(())
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

impl Message {
    fn parse(source: &str) -> Result<Self, Denied> {
        check_text(source)?;
        if source.trim().is_empty() {
            return Err(Denied);
        }
        let mut parts = Vec::new();
        let mut rest = source;
        while let Some(at) = rest.find(['{', '}']) {
            let (text, tail) = rest.split_at(at);
            let tail = tail.strip_prefix('{').ok_or(Denied)?;
            let (name, tail) = tail.split_once('}').ok_or(Denied)?;
            check_identifier(name)?;
            parts.push(Part::Text(text.to_owned()));
            parts.push(Part::Value(name.to_owned()));
            rest = tail;
        }
        parts.push(Part::Text(rest.to_owned()));
        Ok(Self(parts))
    }

    fn placeholders(&self) -> BTreeSet<&str> {
        self.0
            .iter()
            .filter_map(|part| match part {
                Part::Value(name) => Some(name.as_str()),
                Part::Text(_) => None,
            })
            .collect()
    }
}

fn parse(messages: &[(&str, &str)]) -> Result<Messages, Denied> {
    if messages.is_empty() || messages.len() > MAX_KEYS {
        return Err(Denied);
    }
    let mut parsed = Messages::new();
    for (key, text) in messages {
        check_identifier(key)?;
        if parsed
            .insert((*key).to_owned(), Message::parse(text)?)
            .is_some()
        {
            return Err(Denied);
        }
    }
    Ok(parsed)
}

impl Translations {
    /// The base ships with the application and cannot be replaced at runtime.
    pub fn new(
        manager: RealmUser,
        locale: &str,
        messages: &[(&str, &str)],
    ) -> Result<Self, Denied> {
        check_locale(locale)?;
        if manager.realm.is_nil() || manager.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            locale: locale.to_owned(),
            base: parse(messages)?,
            locales: HashMap::new(),
        })
    }

    fn store(
        &mut self,
        actor: RealmUser,
        locale: &str,
        expected: u64,
        messages: Messages,
    ) -> Result<u64, Denied> {
        let current = self.locales.get(locale).map_or(0, |h| h.revision);
        if actor != self.manager
            || locale == self.locale
            || expected != current
            || (current == 0 && self.locales.len() >= MAX_LOCALES)
        {
            return Err(Denied);
        }
        let revision = expected.checked_add(1).ok_or(Denied)?;
        let history = self.locales.entry(locale.to_owned()).or_default();
        history.revision = revision;
        if history.versions.len() == RETAINED {
            history.versions.pop_front();
        }
        history.versions.push_back((revision, messages));
        Ok(revision)
    }

    /// Returns the untranslated keys, which fall back at render time.
    pub fn publish(
        &mut self,
        actor: RealmUser,
        locale: &str,
        expected: u64,
        messages: &[(&str, &str)],
    ) -> Result<Vec<String>, Denied> {
        check_locale(locale)?;
        let messages = parse(messages)?;
        for (key, message) in &messages {
            let base = self.base.get(key).ok_or(Denied)?;
            if message.placeholders() != base.placeholders() {
                return Err(Denied);
            }
        }
        let missing = self
            .base
            .keys()
            .filter(|key| !messages.contains_key(*key))
            .cloned()
            .collect();
        self.store(actor, locale, expected, messages)?;
        Ok(missing)
    }

    /// Restore a retained version under a new revision.
    pub fn rollback(
        &mut self,
        actor: RealmUser,
        locale: &str,
        expected: u64,
        version: u64,
    ) -> Result<u64, Denied> {
        let messages = self
            .locales
            .get(locale)
            .ok_or(Denied)?
            .versions
            .iter()
            .find_map(|(revision, messages)| (*revision == version).then(|| messages.clone()))
            .ok_or(Denied)?;
        self.store(actor, locale, expected, messages)
    }

    fn find(&self, locale: &str, key: &str) -> Option<&Message> {
        let (_, messages) = self.locales.get(locale)?.versions.back()?;
        messages.get(key)
    }

    /// Returns escaped text for an HTML element or a quoted attribute. Never
    /// use it inside a script, a style or a URL. Requires the exact arguments.
    pub fn render(
        &self,
        locale: &str,
        key: &str,
        arguments: &[(&str, &str)],
    ) -> Result<String, Denied> {
        check_locale(locale)?;
        let base = self.base.get(key).ok_or(Denied)?;
        let language = locale.split('-').next().ok_or(Denied)?;
        let message = self
            .find(locale, key)
            .or_else(|| self.find(language, key))
            .unwrap_or(base);
        let values: BTreeMap<_, _> = arguments.iter().copied().collect();
        if values.len() != arguments.len()
            || !values.keys().copied().eq(base.placeholders())
            || values.values().any(|value| check_text(value).is_err())
        {
            return Err(Denied);
        }
        let mut out = String::new();
        for part in &message.0 {
            out.push_str(&escape(match part {
                Part::Text(text) => text,
                Part::Value(name) => values.get(name.as_str()).ok_or(Denied)?,
            }));
        }
        Ok(out)
    }
}
