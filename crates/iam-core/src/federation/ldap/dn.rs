use crate::password_policy::history::Denied;

/// A parsed distinguished name, leaf first. Rejects multivalued components,
/// quoted strings and BER values. Comparison ignores case.
#[derive(Clone, PartialEq, Eq)]
pub struct Dn(Vec<(String, String)>);

impl Dn {
    pub fn parse(input: &str) -> Result<Self, Denied> {
        if input.len() > 2048 {
            return Err(Denied);
        }
        let mut components = Vec::new();
        let mut rest = Some(input);
        while let Some(text) = rest {
            let (name, value) = text.split_once('=').ok_or(Denied)?;
            let name = name.trim_matches(' ').to_ascii_lowercase();
            if !name.starts_with(|c: char| c.is_ascii_lowercase())
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(Denied);
            }
            let (value, tail) = value_of(value)?;
            components.push((name, value));
            rest = tail;
        }
        Ok(Self(components))
    }

    /// Strictly below the base, compared by whole components.
    pub fn beneath(&self, base: &Self) -> bool {
        self.0.len() > base.0.len() && self.0.ends_with(&base.0)
    }

    /// Each domain label must occupy exactly one trailing DC component.
    pub(in crate::federation) fn in_domain(&self, domain: &str) -> bool {
        let mut parts = self.0.iter().rev();
        domain.rsplit('.').all(|label| {
            parts
                .next()
                .is_some_and(|(key, value)| key == "dc" && value == label)
        }) && parts.all(|(key, _)| key != "dc")
    }
}

/// Decode one attribute value. Returns the text after the separating comma.
fn value_of(input: &str) -> Result<(String, Option<&str>), Denied> {
    let input = input.trim_start_matches(' ');
    if input.starts_with('#') {
        return Err(Denied);
    }
    let bytes = input.as_bytes();
    let mut value = Vec::new();
    // Unescaped trailing spaces are padding, escaped ones are data.
    let mut kept = 0;
    let mut at = 0;
    let mut tail = None;
    while let Some(&byte) = bytes.get(at) {
        at += 1;
        match byte {
            b',' => {
                tail = Some(&input[at..]);
                break;
            }
            b'\\' => {
                let next = *bytes.get(at).ok_or(Denied)?;
                if b",+\"\\<>;=# ".contains(&next) {
                    value.push(next);
                    at += 1;
                } else {
                    let pair = input.get(at..at + 2).ok_or(Denied)?;
                    if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(Denied);
                    }
                    value.push(u8::from_str_radix(pair, 16).map_err(|_| Denied)?);
                    at += 2;
                }
                kept = value.len();
            }
            b'+' | b'"' | b'<' | b'>' | b';' => return Err(Denied),
            b' ' => value.push(byte),
            _ => {
                value.push(byte);
                kept = value.len();
            }
        }
    }
    value.truncate(kept);
    let value = String::from_utf8(value).map_err(|_| Denied)?.to_lowercase();
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(Denied);
    }
    Ok((value, tail))
}
