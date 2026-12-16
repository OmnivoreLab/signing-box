//! box-transport — the sealed box's I/O (SPEC "The sealed box", "The door", "Connections and cryptography").
//!
//! - [`listen`]: vsock listeners the door relays into; TLS ends inside the box.
//! - [`tls`]: TLS 1.3 profiles. Links we control and the keys page: X25519MLKEM768 only, never a classic handshake.
//! - [`peer`]: caller certificates on mutual TLS (pinned OpenBao CA, ≤ 1 h, EKU clientAuth, SAN allow-list).
//! - [`identity`]: the box's own certificates (attested key; hot-swappable slot; SPKI hash for attestation).
//! - [`connect`]: outbound only through the door's vsock-proxy to a fixed list of destinations.
//!
//! vsock only. TCP variants (`BindAddr::Tcp`, `Via::Tcp`, `BoxStream::Tcp`) exist only with the `loopback-tests` feature,
//! which only dev-dependencies and test targets enable (FORMATS §71.192): a shipped box-main has no TCP code.

pub mod connect;
mod error;
pub mod identity;
pub mod listen;
pub mod peer;
pub mod stream;
pub mod tls;

pub use error::Error;
pub use stream::BoxStream;

/// Most headers an HTTP client of the box, the door or PB's sidecar accepts in one response. S3 returns an object's user
/// metadata as one header per entry. It allows 2 KB of it, counted as the bytes of all names and values
/// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingMetadata.html), so at most about 1,050 distinct entries
/// plus S3's own headers. HTTP libraries often stop at 100.
pub const MAX_RESPONSE_HEADERS: usize = 2048;
