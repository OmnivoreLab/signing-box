use std::{fmt, io};

/// Everything box-transport can refuse or fail with. Every variant means "no connection": callers never get a
/// stream that failed a check.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    Tls(rustls::Error),
    /// The peer did not finish the TLS handshake in time.
    HandshakeTimeout,
    /// The outbound TCP/vsock connection did not open in time.
    ConnectTimeout,
    /// The handshake finished on something other than X25519MLKEM768 (defence in depth: configs already forbid it).
    NotPostQuantum(Option<rustls::NamedGroup>),
    /// The handshake finished on something other than TLS 1.3 (defence in depth).
    NotTls13,
    /// The session was resumed instead of a full handshake (defence in depth: no profile resumes).
    Resumed,
    /// A mutual-TLS listener accepted a connection without a verified caller certificate (defence in depth).
    MissingPeerCertificate,
    /// The door refused to open the named destination (its HTTP status), or answered with something else (0).
    DoorRefused(u16),
    /// The outbound destination is not on the fixed list.
    DestinationNotAllowed {
        host: String,
        port: u16,
    },
    /// A certificate could not be parsed or does not meet the policy.
    BadCertificate(String),
    /// Invalid configuration (empty CA list, empty allow-list, duplicate route, mismatched key, ...).
    Config(String),
}

impl Error {
    /// Unwrap the `rustls::Error` that tokio-rustls hides inside an `io::Error`, so refusals stay typed.
    pub(crate) fn from_handshake_io(e: io::Error) -> Self {
        match e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(tls) => Error::Tls(tls.clone()),
            None => Error::Io(e),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o: {e}"),
            Error::Tls(e) => write!(f, "tls: {e}"),
            Error::HandshakeTimeout => f.write_str("tls handshake timed out"),
            Error::ConnectTimeout => f.write_str("connect timed out"),
            Error::NotPostQuantum(g) => write!(f, "key exchange is not X25519MLKEM768 (got {g:?})"),
            Error::NotTls13 => f.write_str("protocol is not TLS 1.3"),
            Error::Resumed => f.write_str("session was resumed, not a full handshake"),
            Error::MissingPeerCertificate => {
                f.write_str("mutual TLS without a verified peer certificate")
            }
            Error::DoorRefused(status) => write!(f, "the door refused the destination ({status})"),
            Error::DestinationNotAllowed { host, port } => {
                write!(f, "destination {host}:{port} is not on the fixed list")
            }
            Error::BadCertificate(m) => write!(f, "certificate: {m}"),
            Error::Config(m) => write!(f, "config: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Tls(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Self {
        Error::Tls(e)
    }
}
