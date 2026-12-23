//! box-freshness — the box's newest rules and off switches, read from the release log before
//! every order.
//!
//! - [`ReleaseLogFollower`] feeds pb-releaselog's `LogVerifier` from S3 through box-main's
//!   [`ObjectStore`] port and answers: fresh?, head seq (stop records' `log_seq`), `on_switch_after`
//!   (clearing stops by log position), off switches in force, whether a box-file signature still
//!   counts (switch history by visible time), the PCR0 allow-list, a version's activation. Every
//!   answer is "stopped" while the reader is not fresh.
//! - [`ReleaseLogFollower::check_order`] runs before every order: reads the release log to its end,
//!   after the order arrived, then applies off switches and the fast-lane rule
//!   before the order goes out. The tenant's next rule-book key is box-rulebook's check.
//!
//! No release-log validation lives here: that is pb-releaselog's, shared with `caphub verify` and
//! the watchers.

pub mod follower;
pub mod order;
pub mod store;

pub use follower::{
    latest_activation, DrainedAlarms, FollowerAlarm, FundIntegration, RefreshState,
    ReleaseLogFollower, MAX_PENDING_ALARMS, MAX_PENDING_HIGH_ALARMS,
};
pub use order::{covers, OrderScope, Refusal};
pub use store::{Bucket, Fetched, KeyListing, ObjectStore, StoreError, Version};
