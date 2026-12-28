//! Parameters from a query or a form body. Bounded in size and time.
use super::{page, unavailable};
use axum::{
    body::to_bytes,
    extract::Request,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::time::Duration;

const LARGEST: usize = 16 * 1024;
const DEADLINE: Duration = Duration::from_secs(5);

pub struct Fields(Vec<(String, String)>);

/// The parameter appeared more than once.
#[derive(Debug, PartialEq, Eq)]
pub struct Repeated;

impl Fields {
    pub fn parse(raw: &[u8]) -> Self {
        Self(url::form_urlencoded::parse(raw).into_owned().collect())
    }

    /// An empty value counts as absent (RFC 6749 section 3.1).
    pub fn one(&self, name: &str) -> Result<Option<&str>, Repeated> {
        let mut values = self.0.iter().filter(|(key, _)| key == name);
        let first = values.next();
        if values.next().is_some() {
            return Err(Repeated);
        }
        Ok(first.map(|(_, v)| v.as_str()).filter(|v| !v.is_empty()))
    }

    /// Encoded again for a page address. The result needs only HTML escaping.
    pub fn query(&self) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&self.0)
            .finish()
    }
}

/// Read a form body. A slow or oversized one is refused without a reply that
/// depends on its content.
pub async fn read(request: Request) -> Result<(HeaderMap, Fields), Response> {
    let (parts, body) = request.into_parts();
    let form = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form {
        return Err(page::plain(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    match tokio::time::timeout(DEADLINE, to_bytes(body, LARGEST)).await {
        Ok(Ok(bytes)) => Ok((parts.headers, Fields::parse(&bytes))),
        Ok(Err(_)) => Err(page::plain(StatusCode::PAYLOAD_TOO_LARGE)),
        // The rest of the body may still arrive, so do not reuse the connection.
        Err(_) => Err((
            [(header::CONNECTION, "close")],
            page::plain(StatusCode::REQUEST_TIMEOUT),
        )
            .into_response()),
    }
}

/// For handlers that could not decide.
pub fn outage<E>(_: E) -> Response {
    unavailable()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_and_empty_parameters() {
        let fields = Fields::parse(b"a=1&b=&c=1&c=2&d=%26%22%3Cx");
        assert_eq!(fields.one("a"), Ok(Some("1")));
        assert_eq!(fields.one("b"), Ok(None));
        assert_eq!(fields.one("c"), Err(Repeated));
        assert_eq!(fields.one("missing"), Ok(None));
        assert_eq!(fields.one("d"), Ok(Some("&\"<x")));
        let query = fields.query();
        assert!(!query.contains(['"', '<', '\'', '>']));
        assert_eq!(Fields::parse(query.as_bytes()).0, fields.0);
    }
}
