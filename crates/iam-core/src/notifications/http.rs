//! Minimal HTTPS client for fixed hosts. No redirects, proxies,
//! cookies, compression or connection reuse.
use super::wire::{Timed, Trust};
use std::{
    io::{Read, Write},
    time::Instant,
};

const MAX_RESPONSE: usize = 64 * 1024;

/// A POST request. It contains credentials, so it has no debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    pub path: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct Response {
    pub status: u16,
    /// Lowercase names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// The connection failed before any request byte was written.
    Unsent,
    /// The provider may have received and accepted the request.
    Ambiguous,
}

/// Implementations must stop at the deadline and never retry or redirect.
pub trait Transport {
    fn post(&self, request: &Request, deadline: Instant) -> Result<Response, Failure>;
}

pub struct Https {
    trust: Trust,
    port: u16,
}

impl Https {
    pub fn new(trust: Trust) -> Self {
        Self { trust, port: 443 }
    }

    pub(crate) fn on_port(trust: Trust, port: u16) -> Self {
        Self { trust, port }
    }
}

impl Transport for Https {
    fn post(&self, request: &Request, deadline: Instant) -> Result<Response, Failure> {
        let mut wire = Timed::connect(&request.host, self.port, deadline)
            .and_then(|wire| wire.secure(&request.host, &self.trust))
            .map_err(|_| Failure::Unsent)?;
        if self.port == 443 {
            return exchange(&mut wire, request);
        }
        let mut request = request.clone();
        request.host = format!("{}:{}", request.host, self.port);
        let response = exchange(&mut wire, &request);
        // This copy can hold a password.
        request.body.fill(0);
        std::hint::black_box(&request.body);
        response
    }
}

fn exchange(wire: &mut (impl Read + Write), request: &Request) -> Result<Response, Failure> {
    let head = head(request).ok_or(Failure::Unsent)?;
    let ambiguous = |_| Failure::Ambiguous;
    wire.write_all(&[head.as_bytes(), &request.body].concat())
        .map_err(ambiguous)?;
    wire.flush().map_err(ambiguous)?;
    let mut received = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = wire.read(&mut chunk).map_err(ambiguous)?;
        received.extend_from_slice(&chunk[..count]);
        if received.len() > MAX_RESPONSE {
            return Err(Failure::Ambiguous);
        }
        match parse(&received, count == 0) {
            Ok(response) => return Ok(response),
            Err(Parse::Partial) if count > 0 => {}
            Err(_) => return Err(Failure::Ambiguous),
        }
    }
}

fn head(request: &Request) -> Option<String> {
    let graphic = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_graphic());
    let value = |text: &str| text.bytes().all(|c| c.is_ascii_graphic() || c == b' ');
    if !graphic(&request.host)
        || !graphic(&request.path)
        || !request.headers.iter().all(|(_, text)| value(text))
    {
        return None;
    }
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: authika\r\nAccept: application/json\r\n\
         Connection: close\r\nContent-Length: {}\r\n",
        request.path,
        request.host,
        request.body.len()
    );
    for (name, value) in &request.headers {
        head += &format!("{name}: {value}\r\n");
    }
    Some(head + "\r\n")
}

enum Parse {
    Partial,
    Invalid,
}

fn parse(mut input: &[u8], ended: bool) -> Result<Response, Parse> {
    loop {
        let mut slots = [httparse::EMPTY_HEADER; 64];
        let mut head = httparse::Response::new(&mut slots);
        let length = match head.parse(input).map_err(|_| Parse::Invalid)? {
            httparse::Status::Complete(length) => length,
            httparse::Status::Partial => return Err(Parse::Partial),
        };
        let status = head.code.ok_or(Parse::Invalid)?;
        input = &input[length..];
        match status {
            101 => return Err(Parse::Invalid),
            // Interim responses precede the real one.
            100..=199 => continue,
            _ => {}
        }
        let mut headers = Vec::new();
        for header in head.headers.iter() {
            let value = std::str::from_utf8(header.value).map_err(|_| Parse::Invalid)?;
            headers.push((header.name.to_ascii_lowercase(), value.to_owned()));
        }
        let body = body(input, &headers, ended)?;
        return Ok(Response {
            status,
            headers,
            body,
        });
    }
}

fn body(input: &[u8], headers: &[(String, String)], ended: bool) -> Result<Vec<u8>, Parse> {
    let mut framing = headers
        .iter()
        .filter(|(name, _)| name == "content-length" || name == "transfer-encoding");
    let frame = framing.next();
    if framing.next().is_some() {
        return Err(Parse::Invalid);
    }
    match frame {
        None if ended => Ok(input.to_vec()),
        None => Err(Parse::Partial),
        Some((name, value)) if name == "content-length" => {
            let length: usize = value.parse().map_err(|_| Parse::Invalid)?;
            input
                .get(..length)
                .map(<[u8]>::to_vec)
                .ok_or(Parse::Partial)
        }
        Some((_, value)) if value.eq_ignore_ascii_case("chunked") => unchunk(input),
        Some(_) => Err(Parse::Invalid),
    }
}

fn unchunk(mut input: &[u8]) -> Result<Vec<u8>, Parse> {
    let mut body = Vec::new();
    loop {
        let (start, size) = match httparse::parse_chunk_size(input).map_err(|_| Parse::Invalid)? {
            httparse::Status::Complete(chunk) => chunk,
            httparse::Status::Partial => return Err(Parse::Partial),
        };
        if size == 0 {
            return Ok(body);
        }
        let size = usize::try_from(size)
            .ok()
            .filter(|size| *size <= MAX_RESPONSE)
            .ok_or(Parse::Invalid)?;
        let data = &input[start..];
        let end = data.get(size..size + 2).ok_or(Parse::Partial)?;
        if end != b"\r\n" {
            return Err(Parse::Invalid);
        }
        body.extend_from_slice(&data[..size]);
        input = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests;
