//! caphub-door: the door server (SPEC "The door", FORMATS §71.24). It holds no keys, has no shell path and only
//! relays encrypted bytes: inbound TCP to the enclave's vsock listeners, outbound through AWS's vsock-proxy to the
//! box's fixed list, and an installer that runs only activated box versions, swapping at 00:00 UTC.

#![forbid(unsafe_code)]

pub mod breakglass;
pub mod config;
pub mod connect;
pub mod credentials;
pub mod http;
pub mod installer;
pub mod nitro;
pub mod proxy;
pub mod relay;
pub mod runtime;
pub mod schedule;
pub mod store;
