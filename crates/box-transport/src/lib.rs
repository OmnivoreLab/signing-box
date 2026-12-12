//! box-transport — the sealed box's I/O (SPEC "The sealed box", "The door", "Connections and cryptography").
//!
//! - [`listen`]: vsock listeners the door relays into; TLS ends inside the box.
//! - [`tls`]: TLS 1.3 profiles. Links we control and the keys page: X25519MLKEM768 only, never a classic handshake.
//! - [`peer`]: caller certificates on mutual TLS (pinned OpenBao CA, ≤ 1 h, EKU clientAuth, SAN allow-list).
//! - [`identity`]: the box's own certificates (attested key; hot-swappable slot; SPKI hash for attestation).
//! - [`connect`]: outbound only through the door's vsock-proxy to a fixed list of destinations.
//!
//! The `local-standin` feature adds TCP listeners and TCP routes for the local build; release builds never have it.

pub mod connect;
mod error;
pub mod identity;
pub mod listen;
pub mod peer;
pub mod stream;
pub mod tls;

pub use error::Error;
pub use stream::BoxStream;

/// True only in the local stand-in build (feeds `AttestationResponse.local_standin`).
pub const LOCAL_STANDIN: bool = cfg!(feature = "local-standin");

#[cfg(all(test, not(feature = "local-standin")))]
mod tests {
    // SPEC "Testing": the stand-in exists only behind the build flag; without it the attestation flag is false.
    #[test]
    fn local_standin_is_false_without_the_feature() {
        const { assert!(!super::LOCAL_STANDIN) };
    }
}
