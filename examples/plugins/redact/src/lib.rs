//! Drop the client address and shorten the country before analytics sees them.
use plugin_contract::{export_transform, Event, Rejected, Transform};

pub struct Redact;

impl Transform for Redact {
    fn transform(mut event: Event) -> Result<Event, Rejected> {
        event.remove("address");
        if event.get("country").is_some_and(|value| value.len() != 2) {
            event.set("country", "ZZ")?;
        }
        Ok(event)
    }
}

export_transform!(Redact);

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_contract::{run, Kind};

    #[test]
    fn removes_the_address_and_normalizes_the_country() {
        let input = Event::new(
            Kind::LoginFailed,
            &[
                ("address", "192.0.2.1"),
                ("client", "web"),
                ("country", "Synthetic"),
            ],
        )
        .unwrap();
        let output = Event::decode(&run::<Redact>(&input.encode()).unwrap()).unwrap();
        assert_eq!(output.get("address"), None);
        assert_eq!(output.get("client"), Some("web"));
        assert_eq!(output.get("country"), Some("ZZ"));
    }
}
