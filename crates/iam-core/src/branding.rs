//! Versioned visual settings for one realm. Themes hold colors, a font family
//! and a logo reference. They cannot carry markup, copy or security policy.
use crate::organization::RealmUser;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;

#[cfg(test)]
mod tests;

pub const MAX_LOGO: usize = 256 * 1024;
const MAX_LOGO_SIDE: u32 = 1024;
const MAX_LOGOS: usize = 32;
const MAX_SCOPES: usize = 1024;
const RETAINED: usize = 32;
/// WCAG 2 level AA for normal text.
const MIN_CONTRAST: f64 = 4.5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Color([u8; 3]);

impl Color {
    fn parse(value: &str) -> Result<Self, Denied> {
        let digits = value.strip_prefix('#').ok_or(Denied)?;
        if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Denied);
        }
        let number = u32::from_str_radix(digits, 16).map_err(|_| Denied)?;
        let [_, red, green, blue] = number.to_be_bytes();
        Ok(Self([red, green, blue]))
    }

    // Relative luminance as defined by WCAG 2.
    fn luminance(self) -> f64 {
        let [r, g, b] = self.0.map(|channel| {
            let value = f64::from(channel) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        });
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fn readable_on(self, other: Self) -> bool {
        let (a, b) = (self.luminance(), other.luminance());
        (a.max(b) + 0.05) / (a.min(b) + 0.05) >= MIN_CONTRAST
    }

    fn css(self) -> String {
        let [r, g, b] = self.0;
        format!("#{r:02x}{g:02x}{b:02x}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Font {
    System,
    Serif,
}

/// Always readable. The default is the fallback for unbranded realms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    text: Color,
    background: Color,
    accent: Color,
    on_accent: Color,
    font: Font,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            text: Color([0x1a, 0x1a, 0x1a]),
            background: Color([0xff; 3]),
            accent: Color([0x0b, 0x5c, 0xad]),
            on_accent: Color([0xff; 3]),
            font: Font::System,
        }
    }
}

impl Theme {
    /// Requires each known setting exactly once. Reject unknown names, so a
    /// theme can never appear to change authentication requirements.
    pub fn parse(settings: &[(&str, &str)]) -> Result<Self, Denied> {
        let (mut text, mut background, mut accent, mut on_accent) = (None, None, None, None);
        let mut font = None;
        for &(name, value) in settings {
            let slot = match name {
                "text" => &mut text,
                "background" => &mut background,
                "accent" => &mut accent,
                "on_accent" => &mut on_accent,
                "font" => {
                    let parsed = match value {
                        "system" => Font::System,
                        "serif" => Font::Serif,
                        _ => return Err(Denied),
                    };
                    if font.replace(parsed).is_some() {
                        return Err(Denied);
                    }
                    continue;
                }
                _ => return Err(Denied),
            };
            if slot.replace(Color::parse(value)?).is_some() {
                return Err(Denied);
            }
        }
        let theme = Self {
            text: text.ok_or(Denied)?,
            background: background.ok_or(Denied)?,
            accent: accent.ok_or(Denied)?,
            on_accent: on_accent.ok_or(Denied)?,
            font: font.ok_or(Denied)?,
        };
        if !theme.text.readable_on(theme.background) || !theme.on_accent.readable_on(theme.accent) {
            return Err(Denied);
        }
        Ok(theme)
    }

    /// Generated from parsed values only. No source text reaches the page.
    pub fn css(&self) -> String {
        let font = match self.font {
            Font::System => "system-ui,sans-serif",
            Font::Serif => "serif",
        };
        format!(
            "body{{color:{};background:{};font-family:{font}}}button{{color:{};background:{}}}",
            self.text.css(),
            self.background.css(),
            self.on_accent.css(),
            self.accent.css()
        )
    }
}

/// Content address of an admitted image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogoId([u8; 32]);

impl LogoId {
    /// Serve with `image/png` and `nosniff` after resolving the realm.
    pub fn path(&self) -> String {
        let digest: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        format!("/assets/{digest}.png")
    }
}

// Check the container only: signature, dimensions, chunk bounds and a final
// IEND with nothing after it. Decoding stays in the browser sandbox.
fn check_png(bytes: &[u8]) -> Result<(), Denied> {
    if bytes.len() > MAX_LOGO {
        return Err(Denied);
    }
    let mut rest = bytes.strip_prefix(b"\x89PNG\r\n\x1a\n").ok_or(Denied)?;
    let mut first = true;
    loop {
        let (length, after) = rest.split_first_chunk::<4>().ok_or(Denied)?;
        let (kind, after) = after.split_first_chunk::<4>().ok_or(Denied)?;
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Denied)?;
        let data = after.get(..length).ok_or(Denied)?;
        rest = after
            .get(length..)
            .and_then(|tail| tail.get(4..))
            .ok_or(Denied)?;
        if first != (kind == b"IHDR") {
            return Err(Denied);
        }
        if first {
            let (width, tail) = data.split_first_chunk::<4>().ok_or(Denied)?;
            let (height, tail) = tail.split_first_chunk::<4>().ok_or(Denied)?;
            let sides = [width, height].map(|side| u32::from_be_bytes(*side));
            if tail.len() != 5 || !sides.iter().all(|s| (1..=MAX_LOGO_SIDE).contains(s)) {
                return Err(Denied);
            }
            first = false;
        }
        if kind == b"IEND" {
            return (length == 0 && rest.is_empty()).then_some(()).ok_or(Denied);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    Realm,
    Client(Uuid),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub theme: Theme,
    pub logo: Option<LogoId>,
}

#[derive(Default)]
struct History {
    revision: u64,
    versions: VecDeque<(u64, Applied)>,
}

pub struct Branding {
    manager: RealmUser,
    logos: HashMap<LogoId, Vec<u8>>,
    scopes: HashMap<Scope, History>,
}

impl Branding {
    pub fn new(manager: RealmUser) -> Result<Self, Denied> {
        if manager.realm.is_nil() || manager.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            logos: HashMap::new(),
            scopes: HashMap::new(),
        })
    }

    /// PNG only. SVG can carry scripts and external references.
    pub fn admit_logo(&mut self, actor: RealmUser, bytes: &[u8]) -> Result<LogoId, Denied> {
        if actor != self.manager {
            return Err(Denied);
        }
        check_png(bytes)?;
        let id = LogoId(Sha256::digest(bytes).into());
        if !self.logos.contains_key(&id) {
            if self.logos.len() >= MAX_LOGOS {
                return Err(Denied);
            }
            self.logos.insert(id, bytes.to_vec());
        }
        Ok(id)
    }

    pub fn logo(&self, realm: Uuid, id: LogoId) -> Result<&[u8], Denied> {
        if realm != self.manager.realm {
            return Err(Denied);
        }
        self.logos.get(&id).map(Vec::as_slice).ok_or(Denied)
    }

    /// The caller verifies that a client scope belongs to this realm. A failed
    /// publication leaves the active version in place.
    pub fn publish(
        &mut self,
        actor: RealmUser,
        scope: Scope,
        expected: u64,
        theme: Theme,
        logo: Option<LogoId>,
    ) -> Result<u64, Denied> {
        let current = self.scopes.get(&scope).map_or(0, |h| h.revision);
        if actor != self.manager
            || expected != current
            || matches!(scope, Scope::Client(id) if id.is_nil())
            || logo.is_some_and(|id| !self.logos.contains_key(&id))
            || (current == 0 && self.scopes.len() >= MAX_SCOPES)
        {
            return Err(Denied);
        }
        let revision = expected.checked_add(1).ok_or(Denied)?;
        let history = self.scopes.entry(scope).or_default();
        history.revision = revision;
        if history.versions.len() == RETAINED {
            history.versions.pop_front();
        }
        history
            .versions
            .push_back((revision, Applied { theme, logo }));
        Ok(revision)
    }

    /// Restore a retained version under a new revision.
    pub fn rollback(
        &mut self,
        actor: RealmUser,
        scope: Scope,
        expected: u64,
        version: u64,
    ) -> Result<u64, Denied> {
        let history = self.scopes.get(&scope).ok_or(Denied)?;
        let applied = history
            .versions
            .iter()
            .find_map(|(revision, applied)| (*revision == version).then_some(*applied))
            .ok_or(Denied)?;
        self.publish(actor, scope, expected, applied.theme, applied.logo)
    }

    /// Client settings first, then the realm, then the built-in default.
    pub fn resolve(&self, realm: Uuid, client: Option<Uuid>) -> Result<Applied, Denied> {
        if realm != self.manager.realm {
            return Err(Denied);
        }
        Ok(client
            .and_then(|id| self.scopes.get(&Scope::Client(id)))
            .or_else(|| self.scopes.get(&Scope::Realm))
            .and_then(|history| history.versions.back())
            .map_or_else(Applied::default, |(_, applied)| *applied))
    }
}
