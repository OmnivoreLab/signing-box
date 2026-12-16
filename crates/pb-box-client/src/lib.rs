//! PB → box order API, PB's side (SPEC "Connections": PB → box is mutual TLS 1.3, X25519MLKEM768 only; FORMATS §9,
//! §14, §23, §27.3, §33, §40).
//!
//! A sidecar next to PB's backend. PB's Node process holds neither the TLS client key nor any pb-formats type
//! definitions: it hands this sidecar the canonical bytes of an order, a cancel or an amend over a unix socket and
//! gets back a classified answer ([`gateway::GatewayAnswer`]).
//!
//! - [`order`]: the order routes; checks PB's bytes (canonical, UUIDv7 `request_id`) and classifies the box's answer.
//! - [`attempts`]: which requests may have been handed over before.
//! - [`allow`]: the PCR0 allow-list file written by `caphub verify release --pcr0-allow-out` (FORMATS §31).
//! - [`pin`]: verifies the box's `/.well-known/attestation` and derives the SPKI pin (FORMATS §10, §27.3, §33).
//! - [`root`]: the attestation root, decided by the build (FORMATS §71.197): staging/prod builds the
//!   compiled AWS Nitro root only; a `dev-log` (capdev) build `PBBC_ATTESTATION_ROOT_PEM`, required.
//! - [`tls`]: TLS configs: the attestation fetch (possession only) and the order link (SPKI pin + OpenBao client cert).
//! - [`client`]: one HTTP/1.1 exchange per connection with the box.
//! - [`keys_hosts`]: the keys hosts the box serves (FORMATS §5 item 5), read over the order link.
//! - [`integrations`]: the exchanges a fund can be served at now, read over the order link.
//! - [`gateway`]: the unix-socket service PB calls.

#![forbid(unsafe_code)]

pub mod allow;
pub mod attempts;
pub mod challenge;
pub mod client;
pub mod enforced;
pub mod gateway;
pub mod integrations;
pub mod keys;
pub mod keys_hosts;
pub mod log_class;
pub mod order;
pub mod pin;
pub mod root;
pub mod tls;
