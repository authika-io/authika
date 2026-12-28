//! SMTP submission with mandatory TLS outside the local development host.
use super::{
    delivery::{Clock, Directory, Message, Route, Secret},
    wire::{valid_host, Secure, Timed},
    Denied, Email, Key, Lookup, Outcome, Provider,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io::{self, Read, Write},
    sync::Arc,
    time::Instant,
};

pub use super::wire::Trust;

const MAX_REPLY: usize = 4096;

pub struct Login {
    pub username: Secret,
    pub password: Secret,
}

pub enum Security {
    /// Upgrade on the submission port. Stop if the server does not offer it.
    StartTls(Trust),
    /// TLS from the first byte, normally port 465.
    Implicit(Trust),
    /// Local mail catcher. Always dials 127.0.0.1 and refuses credentials.
    LoopbackPlaintext,
}

pub struct Server {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub login: Option<Login>,
}

pub struct Smtp<D> {
    route: Route<D>,
    server: Arc<Server>,
}

impl<D: Directory> Smtp<D> {
    /// Share one loaded server between the routes of several realms.
    pub fn new(route: Route<D>, server: impl Into<Arc<Server>>) -> Result<Self, Denied> {
        let server = server.into();
        let plaintext = matches!(server.security, Security::LoopbackPlaintext);
        if !valid_host(&server.host)
            || server.port == 0
            || (plaintext && (server.host != "localhost" || server.login.is_some()))
        {
            return Err(Denied);
        }
        Ok(Self { route, server })
    }

    fn submit(&self, message: &Message, deadline: Instant) -> Result<(), Outcome> {
        let Server {
            host,
            port,
            security,
            login,
        } = &*self.server;
        let dial = |host: &str| Timed::connect(host, *port, deadline).map_err(unsent);
        // The sending domain is a valid name that reveals no internal host.
        let hello = format!("EHLO {}\r\n", message.from.domain());
        let (mut session, offers) = match security {
            Security::LoopbackPlaintext => {
                let mut session = Session::new(Wire::Plain(dial("127.0.0.1")?));
                session.reply().map_err(unsent)?.expect(220)?;
                let offers = session.command(&hello)?.expect(250)?;
                (session, offers)
            }
            Security::Implicit(trust) => {
                let secure = dial(host)?.secure(host, trust).map_err(unsent)?;
                let mut session = Session::new(Wire::Tls(Box::new(secure)));
                session.reply().map_err(unsent)?.expect(220)?;
                let offers = session.command(&hello)?.expect(250)?;
                (session, offers)
            }
            Security::StartTls(trust) => {
                let mut session = Session::new(dial(host)?);
                session.reply().map_err(unsent)?.expect(220)?;
                if !session.command(&hello)?.expect(250)?.offers("STARTTLS") {
                    return Err(Outcome::Permanent);
                }
                session.command("STARTTLS\r\n")?.expect(220)?;
                // Bytes already received here were not protected by TLS.
                if !session.buffer.is_empty() {
                    return Err(Outcome::Permanent);
                }
                let secure = session.wire.secure(host, trust).map_err(unsent)?;
                let mut session = Session::new(Wire::Tls(Box::new(secure)));
                let offers = session.command(&hello)?.expect(250)?;
                (session, offers)
            }
        };
        if let Some(login) = login {
            session.login(login, &offers)?;
        }
        let from = message.from.as_str();
        session
            .command(&format!("MAIL FROM:<{from}>\r\n"))?
            .expect(250)?;
        // 251 means that the server will forward to the current mailbox.
        let recipient = session.command(&format!("RCPT TO:<{}>\r\n", message.to.as_str()))?;
        if recipient.code != 251 {
            recipient.expect(250)?;
        }
        session.command("DATA\r\n")?.expect(354)?;
        // From here a lost connection cannot prove that delivery failed.
        session
            .write(&compose(message))
            .map_err(|_| Outcome::Unknown)?;
        let last = session.reply().map_err(|_| Outcome::Unknown)?;
        let result = last.expect(250);
        let _ = session.write("QUIT\r\n");
        result.map(|_| ())
    }
}

fn unsent(_: io::Error) -> Outcome {
    Outcome::Transient
}

enum Wire {
    Plain(Timed),
    Tls(Box<Secure>),
}

impl Read for Wire {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(wire) => wire.read(buffer),
            Self::Tls(wire) => wire.read(buffer),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(wire) => wire.write(buffer),
            Self::Tls(wire) => wire.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(wire) => wire.flush(),
            Self::Tls(wire) => wire.flush(),
        }
    }
}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn expect(self, code: u16) -> Result<Self, Outcome> {
        match self.code {
            actual if actual == code => Ok(self),
            400..=499 => Err(Outcome::Transient),
            _ => Err(Outcome::Permanent),
        }
    }

    /// The first line names the server. Only later lines list extensions.
    fn offers(&self, extension: &str) -> bool {
        let mut words = extension.split(' ');
        let (name, option) = (words.next(), words.next());
        self.lines.iter().skip(1).any(|line| {
            let mut words = line.split(' ');
            words.next().map(str::to_ascii_uppercase).as_deref() == name
                && option.is_none_or(|option| words.any(|word| word.eq_ignore_ascii_case(option)))
        })
    }
}

struct Session<W> {
    wire: W,
    buffer: Vec<u8>,
}

impl<W: Read + Write> Session<W> {
    fn new(wire: W) -> Self {
        Self {
            wire,
            buffer: Vec::new(),
        }
    }

    fn write(&mut self, text: &str) -> io::Result<()> {
        self.wire.write_all(text.as_bytes())?;
        self.wire.flush()
    }

    fn command(&mut self, line: &str) -> Result<Reply, Outcome> {
        // A reply that arrives before its command belongs to no command.
        if !self.buffer.is_empty() {
            return Err(Outcome::Transient);
        }
        self.write(line).map_err(unsent)?;
        self.reply().map_err(unsent)
    }

    fn reply(&mut self) -> io::Result<Reply> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let mut reply = Reply {
            code: 0,
            lines: Vec::new(),
        };
        let mut total = 0;
        loop {
            let line = self.line(MAX_REPLY - total)?;
            total += line.len() + 2;
            let code = line.get(..3).ok_or_else(invalid)?;
            if !code.bytes().all(|c| c.is_ascii_digit()) {
                return Err(invalid());
            }
            let code = code.parse().map_err(|_| invalid())?;
            let last = match line.as_bytes().get(3) {
                None | Some(b' ') => true,
                Some(b'-') => false,
                _ => return Err(invalid()),
            };
            if !(200..600).contains(&code) || (reply.code != 0 && reply.code != code) {
                return Err(invalid());
            }
            reply.code = code;
            reply.lines.push(line.get(4..).unwrap_or("").into());
            if last {
                return Ok(reply);
            }
            if total >= MAX_REPLY {
                return Err(invalid());
            }
        }
    }

    fn line(&mut self, limit: usize) -> io::Result<String> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let mut line: Vec<u8> = self.buffer.drain(..end + 2).collect();
                line.truncate(end);
                return String::from_utf8(line).map_err(io::Error::other);
            }
            if self.buffer.len() >= limit {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut chunk = [0; 512];
            let count = self.wire.read(&mut chunk)?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
    }

    /// Only called after TLS is established. The constructor refuses
    /// credentials for a plaintext connection.
    fn login(&mut self, login: &Login, offers: &Reply) -> Result<(), Outcome> {
        let (username, password) = (login.username.expose(), login.password.expose());
        if offers.offers("AUTH PLAIN") {
            let response = STANDARD.encode(format!("\0{username}\0{password}"));
            self.command(&format!("AUTH PLAIN {response}\r\n"))?
                .expect(235)?;
        } else if offers.offers("AUTH LOGIN") {
            self.command("AUTH LOGIN\r\n")?.expect(334)?;
            self.command(&format!("{}\r\n", STANDARD.encode(username)))?
                .expect(334)?;
            self.command(&format!("{}\r\n", STANDARD.encode(password)))?
                .expect(235)?;
        } else {
            return Err(Outcome::Permanent);
        }
        Ok(())
    }
}

/// A Base64 body has no leading dots, bare line endings or long lines.
fn compose(message: &Message) -> String {
    let from = message.from.as_str();
    let mut text = format!(
        "Date: {}\r\nFrom: <{from}>\r\nTo: <{}>\r\nSubject: {}\r\n\
         Message-ID: <{}@{}>\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\nAuto-Submitted: auto-generated\r\n\r\n",
        Clock::new(message.now).mail(),
        message.to.as_str(),
        encoded_words(message.subject),
        message.reference,
        message.from.domain(),
    );
    for line in message.html.as_bytes().chunks(57) {
        text += &STANDARD.encode(line);
        text += "\r\n";
    }
    text + ".\r\n"
}

/// RFC 2047 words of at most 75 characters, split between characters.
fn encoded_words(subject: &str) -> String {
    let mut words = vec![String::new()];
    for character in subject.chars() {
        if words.last().map_or(0, String::len) + character.len_utf8() > 45 {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut() {
            word.push(character);
        }
    }
    let encode = |word: &String| format!("=?utf-8?B?{}?=", STANDARD.encode(word));
    words.iter().map(encode).collect::<Vec<_>>().join("\r\n ")
}

impl<D: Directory> Provider for Smtp<D> {
    fn send(&self, email: Email) -> Outcome {
        let submitted = self
            .route
            .message(&email)
            .and_then(|message| self.submit(&message, email.deadline));
        match submitted {
            Ok(()) => Outcome::Accepted,
            Err(outcome) => outcome,
        }
    }

    /// SMTP has no delivery query. An ambiguous submission stays unknown.
    fn lookup(&self, _: Key, _: Instant) -> Lookup {
        Lookup::Unknown
    }
}

#[cfg(test)]
mod tests;
