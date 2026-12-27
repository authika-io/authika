#![forbid(unsafe_code)]
//! The versioned contract between the Authika plugin host and its guests.
//! It has no dependencies, so host and guest can compile the same types.
//!
//! A guest receives one event and returns one event. There are no host
//! functions: a guest cannot ask for files, network, time, secrets, storage
//! or signing.

pub const HOST_API: u16 = 1;
pub const EVENT_SCHEMA: u16 = 1;
/// Largest encoded event, in either direction.
pub const MAX_EVENT: usize = 4096;
const ATTRIBUTES: usize = 16;
const NAME: usize = 63;
const VALUE: usize = 256;

/// Function names every guest exports, next to its linear `memory`.
pub mod exports {
    /// `() -> i32`, the host API version.
    pub const API: &str = "authika_api";
    /// `() -> i32`, address of a `MAX_EVENT` byte input buffer.
    pub const INPUT: &str = "authika_input";
    /// `() -> i32`, address of the output buffer.
    pub const OUTPUT: &str = "authika_output";
    /// `(length: i32) -> i32`, output length, or -1 to reject the event.
    pub const TRANSFORM: &str = "authika_transform";
}

/// Deliberately carries no detail about the rejected content.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rejected;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    LoginSucceeded = 1,
    LoginFailed = 2,
}

/// The size-limited projection of one event. Attributes are sorted by name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Event {
    kind: Kind,
    attributes: Vec<(String, String)>,
}

fn name_ok(name: &str) -> bool {
    (1..=NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn value_ok(value: &str) -> bool {
    value.len() <= VALUE && !value.chars().any(char::is_control)
}

impl Event {
    pub fn new(kind: Kind, attributes: &[(&str, &str)]) -> Result<Self, Rejected> {
        let mut attributes: Vec<_> = attributes
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        attributes.sort();
        Self { kind, attributes }.checked()
    }

    fn size(&self) -> usize {
        self.attributes.iter().fold(3, |total, (name, value)| {
            total + 3 + name.len() + value.len()
        })
    }

    fn checked(self) -> Result<Self, Rejected> {
        let ordered = self.attributes.windows(2).all(|w| w[0].0 < w[1].0);
        (ordered
            && self.attributes.len() <= ATTRIBUTES
            && self
                .attributes
                .iter()
                .all(|(name, value)| name_ok(name) && value_ok(value))
            && self.size() <= MAX_EVENT)
            .then_some(self)
            .ok_or(Rejected)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Replace an existing value. A transform cannot introduce attributes.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), Rejected> {
        let size = self.size();
        let slot = self
            .attributes
            .iter_mut()
            .find(|(key, _)| key == name)
            .ok_or(Rejected)?;
        if !value_ok(value) || size - slot.1.len() + value.len() > MAX_EVENT {
            return Err(Rejected);
        }
        slot.1 = value.to_owned();
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.attributes.len();
        self.attributes.retain(|(key, _)| key != name);
        self.attributes.len() != before
    }

    /// The host applies this rule to every output.
    pub fn derives_from(&self, input: &Self) -> bool {
        self.kind == input.kind
            && self
                .attributes
                .iter()
                .all(|(name, _)| input.get(name).is_some())
    }

    /// Schema, kind and count bytes, then a length-prefixed name (one byte)
    /// and value (two bytes, little endian) for each attribute.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![
            EVENT_SCHEMA as u8,
            self.kind as u8,
            self.attributes.len() as u8,
        ];
        for (name, value) in &self.attributes {
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Rejected> {
        fn take<'a>(rest: &mut &'a [u8], length: usize) -> Result<&'a [u8], Rejected> {
            let (head, tail) = rest.split_at_checked(length).ok_or(Rejected)?;
            *rest = tail;
            Ok(head)
        }
        fn text(bytes: &[u8]) -> Result<String, Rejected> {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| Rejected)
        }
        if bytes.len() > MAX_EVENT {
            return Err(Rejected);
        }
        let mut rest = bytes;
        let header = take(&mut rest, 3)?;
        let kind = match (u16::from(header[0]), header[1]) {
            (EVENT_SCHEMA, 1) => Kind::LoginSucceeded,
            (EVENT_SCHEMA, 2) => Kind::LoginFailed,
            _ => return Err(Rejected),
        };
        let mut attributes = Vec::new();
        for _ in 0..header[2] {
            let length = usize::from(take(&mut rest, 1)?[0]);
            let name = text(take(&mut rest, length)?)?;
            let size = take(&mut rest, 2)?;
            let length = usize::from(u16::from_le_bytes([size[0], size[1]]));
            attributes.push((name, text(take(&mut rest, length)?)?));
        }
        if !rest.is_empty() {
            return Err(Rejected);
        }
        Self { kind, attributes }.checked()
    }
}

/// Implement this in a guest, then call [`export_transform!`].
pub trait Transform {
    fn transform(event: Event) -> Result<Event, Rejected>;
}

/// The guest entry point on plain bytes. Unit tests can call it natively.
pub fn run<T: Transform>(input: &[u8]) -> Result<Vec<u8>, Rejected> {
    let event = Event::decode(input)?;
    let output = T::transform(event.clone())?;
    output
        .derives_from(&event)
        .then(|| output.encode())
        .ok_or(Rejected)
}

/// Export the guest functions for one [`Transform`]. The shared buffers are
/// atomics, so the generated code needs no unsafe blocks.
#[macro_export]
macro_rules! export_transform {
    ($transform:ty) => {
        const _: () = {
            use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
            static INPUT: [AtomicU8; $crate::MAX_EVENT] =
                [const { AtomicU8::new(0) }; $crate::MAX_EVENT];
            static OUTPUT: [AtomicU8; $crate::MAX_EVENT] =
                [const { AtomicU8::new(0) }; $crate::MAX_EVENT];

            #[no_mangle]
            extern "C" fn authika_api() -> i32 {
                i32::from($crate::HOST_API)
            }
            #[no_mangle]
            extern "C" fn authika_input() -> i32 {
                INPUT.as_ptr() as usize as i32
            }
            #[no_mangle]
            extern "C" fn authika_output() -> i32 {
                OUTPUT.as_ptr() as usize as i32
            }
            #[no_mangle]
            extern "C" fn authika_transform(length: i32) -> i32 {
                let Some(input) = usize::try_from(length).ok().and_then(|n| INPUT.get(..n)) else {
                    return -1;
                };
                let input: Vec<u8> = input.iter().map(|b| b.load(Relaxed)).collect();
                let Ok(output) = $crate::run::<$transform>(&input) else {
                    return -1;
                };
                for (slot, byte) in OUTPUT.iter().zip(&output) {
                    slot.store(*byte, Relaxed);
                }
                output.len() as i32
            }
        };
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Event {
        Event::new(
            Kind::LoginFailed,
            &[("client", "synthetic-web"), ("country", "ZZ")],
        )
        .unwrap()
    }

    #[test]
    fn version_one_wire_format_is_stable() {
        let bytes = event().encode();
        assert_eq!(
            bytes,
            b"\x01\x02\x02\x06client\x0d\x00synthetic-web\x07country\x02\x00ZZ"
        );
        assert_eq!(Event::decode(&bytes), Ok(event()));
        assert_eq!((HOST_API, EVENT_SCHEMA, MAX_EVENT), (1, 1, 4096));
    }

    #[test]
    fn malformed_input_is_rejected() {
        let good = event().encode();
        for end in 0..good.len() {
            assert_eq!(Event::decode(&good[..end]), Err(Rejected));
        }
        let mut trailing = good.clone();
        trailing.push(0);
        let mut schema = good.clone();
        schema[0] = 2;
        let mut kind = good.clone();
        kind[1] = 9;
        for bad in [trailing, schema, kind, vec![0xff; MAX_EVENT + 1]] {
            assert_eq!(Event::decode(&bad), Err(Rejected));
        }
        // Names must be canonical: sorted, unique and lowercase.
        assert_eq!(
            Event::decode(b"\x01\x01\x02\x01b\x00\x00\x01a\x00\x00"),
            Err(Rejected)
        );
        assert_eq!(
            Event::decode(b"\x01\x01\x02\x01a\x00\x00\x01a\x00\x00"),
            Err(Rejected)
        );
        assert_eq!(
            Event::decode(b"\x01\x01\x01\x01a\x01\x00\xff"),
            Err(Rejected)
        );
    }

    #[test]
    fn construction_is_bounded() {
        let long = "v".repeat(257);
        for bad in [
            vec![("Client", "x")],
            vec![("", "x")],
            vec![("a", long.as_str())],
            vec![("a", "line\nbreak")],
            vec![("a", "1"), ("a", "2")],
        ] {
            assert_eq!(Event::new(Kind::LoginSucceeded, &bad), Err(Rejected));
        }
        let names: Vec<_> = (0..17).map(|n| format!("n{n}")).collect();
        let many: Vec<_> = names.iter().map(|n| (n.as_str(), "")).collect();
        assert_eq!(Event::new(Kind::LoginSucceeded, &many), Err(Rejected));
        // Sixteen maximum values fit individually but not together.
        let value = "v".repeat(256);
        let large: Vec<_> = names[..16]
            .iter()
            .map(|n| (n.as_str(), value.as_str()))
            .collect();
        assert_eq!(Event::new(Kind::LoginSucceeded, &large), Err(Rejected));
    }

    #[test]
    fn output_may_only_edit_or_drop_existing_attributes() {
        let input = event();
        let mut edited = input.clone();
        edited.set("client", "redacted").unwrap();
        assert!(edited.derives_from(&input));
        assert!(edited.remove("country"));
        assert!(!edited.remove("country"));
        assert!(edited.derives_from(&input));
        assert_eq!(edited.get("client"), Some("redacted"));
        assert_eq!(edited.set("admin", "true"), Err(Rejected));
        assert_eq!(edited.set("client", "a\0"), Err(Rejected));
        let added = Event::new(Kind::LoginFailed, &[("admin", "true")]).unwrap();
        let flipped = Event::new(Kind::LoginSucceeded, &[]).unwrap();
        assert!(!added.derives_from(&input) && !flipped.derives_from(&input));
    }

    struct Fails;
    impl Transform for Fails {
        fn transform(_: Event) -> Result<Event, Rejected> {
            Err(Rejected)
        }
    }
    struct Echo;
    impl Transform for Echo {
        fn transform(event: Event) -> Result<Event, Rejected> {
            Ok(event)
        }
    }

    #[test]
    fn native_harness_matches_the_guest_entry_point() {
        let input = event().encode();
        assert_eq!(run::<Echo>(&input), Ok(input.clone()));
        assert_eq!(run::<Fails>(&input), Err(Rejected));
        assert_eq!(run::<Echo>(b"private"), Err(Rejected));
        assert_eq!(format!("{Rejected:?}"), "Rejected");
    }
}
