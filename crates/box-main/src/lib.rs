//! box-main — the sealed box's binary. Wires box-transport's listeners to the box HTTP API
//! of pb-formats `api.rs` and to the box crates. Owner: caphub-box-transport.

pub mod acme_challenge;
pub mod adapters;
pub mod aws_http;
pub mod awsrules;
pub mod blocking_attester;
pub mod boot;
pub mod boot_ports;
pub mod bootstrap;
pub mod box_orders;
pub mod carry_over;
pub mod config;
pub mod entry;
pub mod flush;
pub mod heartbeat;
pub mod http;
pub mod http_client;
pub mod intake_start;
pub mod keys_cert;
pub mod ledger;
pub mod live;
mod order_queue;
pub mod orders;
pub mod pin;
pub mod ports;
pub mod ratelimit;
pub mod release_store;
pub mod replay_open;
pub mod roots;
pub mod routes;
pub mod s3list;
pub mod sealed;
pub mod session;
pub mod session_refresh;
pub mod settings_watch;
pub mod shared_exchange;
pub mod startup;
#[cfg(test)]
pub(crate) mod test_docs;
pub mod trust_root;
pub mod trusted_time;
