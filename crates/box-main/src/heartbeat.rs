//! Keeps trusted time current (FORMATS §47, §64.2).
//!
//! Trusted time is the running maximum of AWS `Date` headers received over TLS, so it only moves when the box hears
//! from AWS. While the box waits on the ledger at start, or serves with no AWS traffic, it would lag. A ledger or PB
//! certificate issued after the last reply would then look not yet valid, and a waiting start could never connect.
//! The mTLS clock's lead ([`crate::trusted_time::MTLS_TIME_LEAD`], 60 s) plus OpenBao's 30 s backdate cover about 90 s
//! of lag. A beat every [`EVERY`] keeps the lag well inside that.
//!
//! A beat is an unsigned `GET /` to the KMS endpoint through the box's AWS client ([`crate::aws_http::BoxAwsHttp`]),
//! over the KMS TLS profile (X25519MLKEM768 required). KMS refuses it (no credentials), and that refusal's `Date` is
//! still AWS time over TLS; the client feeds it to the clock like any other reply. Being unsigned, a beat needs no
//! credentials (it works before the box has unsealed anything) and reaches no key. The answer itself is ignored, and a
//! failed beat only leaves the clock where it was.
//!
//! The boot driver spawns [`run`] before the first ledger request. It never stops a start.

use std::time::Duration;

use box_aws::http::AwsHttp;
use box_aws::sigv4::SignedRequest;

/// Time between beats: well inside the ~90 s of lag the mTLS checks tolerate.
pub const EVERY: Duration = Duration::from_secs(10);

/// A refusal is small; anything longer is cut off (the `Date` arrives in the headers anyway).
const MAX_REPLY_BYTES: usize = 4 * 1024;

/// The beat request: unsigned `GET /` to the KMS host.
pub fn request(kms_host: &str) -> SignedRequest {
    SignedRequest {
        method: "GET",
        host: kms_host.into(),
        path_and_query: "/".into(),
        headers: vec![("host".into(), kms_host.into())],
        body: vec![],
        max_response_bytes: MAX_REPLY_BYTES,
    }
}

/// One beat. Its answer is ignored: only its `Date` matters, and the AWS client has already fed it to the clock.
pub async fn beat<H: AwsHttp>(http: &H, kms_host: &str) {
    let _ = http.send(request(kms_host)).await;
}

/// Beats forever: one beat, then `every`.
pub async fn run<H: AwsHttp>(http: &H, kms_host: &str, every: Duration) {
    loop {
        beat(http, kms_host).await;
        tokio::time::sleep(every).await;
    }
}
