//! box-main — the sealed box's binary (SPEC "The sealed box"). Wires box-transport's listeners to the box HTTP API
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
pub mod config;
pub mod flush;
pub mod heartbeat;
pub mod http;
pub mod intake_start;
pub mod keys_cert;
pub mod ledger;
pub mod live;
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
pub mod shared_exchange;
pub mod startup;
pub mod trust_root;
pub mod trusted_time;

// One view of the stand-in flag: box-main's feature and box-transport's must agree, so a
// build can never be half stand-in. A dev-dependency must not switch it on either.
const _: () = assert!(
    box_transport::LOCAL_STANDIN == cfg!(feature = "local-standin"),
    "box-main and box-transport disagree on local-standin"
);

// The same view for box-attest-seal: its stand-in is on exactly when box-main's is.
const _: () = assert!(
    box_attest_seal::LOCAL_STANDIN_BUILD == cfg!(feature = "local-standin"),
    "box-main and box-attest-seal disagree on local-standin"
);
