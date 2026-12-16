//! Clients for services in the shared local stack (a local test network), used by stack-level tests.

pub use pb_test_client::stack::mock_exchange;
pub mod native;
pub mod s3;
