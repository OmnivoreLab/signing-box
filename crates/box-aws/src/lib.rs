//! The box's production AWS client (FORMATS §57.2).
//!
//! No I/O here: [`sigv4`] signs requests with the 1-hour Roles Anywhere session credentials, the
//! service modules build requests and parse replies strictly, and every request goes out through
//! the [`http::AwsHttp`] port that box-main implements over box-transport (which owns TLS
//! profiles, endpoints and the trusted clock).

pub mod client;
pub mod http;
pub mod imds;
pub mod kms;
pub mod ports;
pub mod reads;
pub mod s3;
pub mod session;
pub mod sigv4;
pub mod xml;

//
//

#[cfg(test)]
mod audit_fake;
