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

