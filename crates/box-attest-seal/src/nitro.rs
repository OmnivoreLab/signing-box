//! The real Nitro Secure Module (`nitro` feature: the enclave/EIF build).
//!
//! A minimal own NSM client (FORMATS §71.198: RUSTSEC-2021-0127 serde_cbor is fixed by replacing
//! aws-nitro-enclaves-nsm-api with our own code on a maintained CBOR crate, under the lean-box rule):
//! - `/dev/nsm` is opened read+write with `O_CLOEXEC` (std's `OpenOptions`, as nsm-api 0.4.0's `nsm_init` did) and
//!   closed on drop;
//! - one ioctl, `_IOWR(0x0A, 0, 32)` = [`NSM_IOCTL_REQUEST`], on `#[repr(C)] NsmMessage { request: iovec,
//!   response: iovec }`: a request of at most [`NSM_REQUEST_MAX_SIZE`] bytes, a [`NSM_RESPONSE_MAX_SIZE`]-byte
//!   response buffer, and the device sets `response.iov_len` to the length to decode;
//! - the CBOR is ciborium, in exactly nsm-api 0.4.0's serde_cbor wire shapes ([`NsmRequest`], [`NsmResponse`];
//!   golden vectors from nsm-api 0.4.0 itself in `tests/fixtures/nsm-0.4.0-golden.txt`).
//!
//! The document the module returns is signed by the NSM and chains to the AWS Nitro Enclaves root; this crate
//! never signs anything itself on this path.

use crate::attest::{AttestError, AttestRequest, Attester, PcrSet, RELEASE_PCRS};
use ciborium::value::{Integer, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd;

/// NSM limit for `user_data`, `nonce` and `public_key` (each).
pub const NSM_FIELD_MAX: usize = 512;

/// The device.
pub const NSM_DEV: &str = "/dev/nsm";
/// `NSM_IOCTL_MAGIC` (linux uapi `nsm.h` `NSM_MAGIC`).
pub const NSM_IOCTL_MAGIC: u8 = 0x0A;
/// Largest CBOR request the device takes.
pub const NSM_REQUEST_MAX_SIZE: usize = 0x1000;
/// The response buffer handed to the device.
pub const NSM_RESPONSE_MAX_SIZE: usize = 0x3000;

/// The ioctl argument, laid out as the driver reads it (32 bytes on 64-bit).
#[repr(C)]
struct NsmMessage {
    request: libc::iovec,
    response: libc::iovec,
}

/// Linux `_IOWR(ty, nr, size)` on x86_64/aarch64: dir READ|WRITE (3) << 30 | size << 16 | ty << 8 | nr.
const fn iowr(ty: u8, nr: u8, size: usize) -> u64 {
    (3u64 << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | nr as u64
}

/// The one NSM ioctl: `_IOWR(0x0A, 0, size_of::<NsmMessage>())`.
pub const NSM_IOCTL_REQUEST: u64 = iowr(NSM_IOCTL_MAGIC, 0, std::mem::size_of::<NsmMessage>());

#[cfg(target_pointer_width = "64")]
const _: () = assert!(NSM_IOCTL_REQUEST == 0xC020_0A00);

/// nsm-api 0.4.0 `api::ErrorCode`, carried as its variant name (a CBOR text string).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NsmErrorCode {
    Success,
    InvalidArgument,
    InvalidIndex,
    InvalidResponse,
    ReadOnlyIndex,
    InvalidOperation,
    BufferTooSmall,
    InputTooLarge,
    InternalError,
}

impl NsmErrorCode {
    const ALL: [NsmErrorCode; 9] = [
        NsmErrorCode::Success,
        NsmErrorCode::InvalidArgument,
        NsmErrorCode::InvalidIndex,
        NsmErrorCode::InvalidResponse,
        NsmErrorCode::ReadOnlyIndex,
        NsmErrorCode::InvalidOperation,
        NsmErrorCode::BufferTooSmall,
        NsmErrorCode::InputTooLarge,
        NsmErrorCode::InternalError,
    ];

    fn name(self) -> &'static str {
        match self {
            NsmErrorCode::Success => "Success",
            NsmErrorCode::InvalidArgument => "InvalidArgument",
            NsmErrorCode::InvalidIndex => "InvalidIndex",
            NsmErrorCode::InvalidResponse => "InvalidResponse",
            NsmErrorCode::ReadOnlyIndex => "ReadOnlyIndex",
            NsmErrorCode::InvalidOperation => "InvalidOperation",
            NsmErrorCode::BufferTooSmall => "BufferTooSmall",
            NsmErrorCode::InputTooLarge => "InputTooLarge",
            NsmErrorCode::InternalError => "InternalError",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == s)
    }
}

/// The two nsm-api 0.4.0 `api::Request` variants the box sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NsmRequest {
    /// `{"Attestation": {"user_data": bytes|null, "nonce": bytes|null, "public_key": bytes|null}}`
    Attestation {
        user_data: Option<Vec<u8>>,
        nonce: Option<Vec<u8>>,
        public_key: Option<Vec<u8>>,
    },
    /// `{"DescribePCR": {"index": uint}}`
    DescribePcr { index: u16 },
}

/// The nsm-api 0.4.0 `api::Response` variants the box accepts. Anything else is refused at decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NsmResponse {
    /// `{"Attestation": {"document": bytes}}`
    Attestation { document: Vec<u8> },
    /// `{"DescribePCR": {"lock": bool, "data": bytes}}`
    DescribePcr { lock: bool, data: Vec<u8> },
    /// `{"Error": "<ErrorCode name>"}`
    Error(NsmErrorCode),
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn opt_bytes(b: &Option<Vec<u8>>) -> Value {
    b.as_ref().map_or(Value::Null, |b| Value::Bytes(b.clone()))
}

impl NsmRequest {
    /// serde_cbor's encoding of the nsm-api type: an externally tagged map, struct fields in declaration order,
    /// byte strings as major type 2 (serde_bytes), `None` as null.
    pub(crate) fn to_cbor(&self) -> Result<Vec<u8>, AttestError> {
        let v = match self {
            NsmRequest::Attestation {
                user_data,
                nonce,
                public_key,
            } => Value::Map(vec![(
                text("Attestation"),
                Value::Map(vec![
                    (text("user_data"), opt_bytes(user_data)),
                    (text("nonce"), opt_bytes(nonce)),
                    (text("public_key"), opt_bytes(public_key)),
                ]),
            )]),
            NsmRequest::DescribePcr { index } => Value::Map(vec![(
                text("DescribePCR"),
                Value::Map(vec![(text("index"), Value::Integer(Integer::from(*index)))]),
            )]),
        };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&v, &mut out)
            .map_err(|e| AttestError::Module(format!("NSM request encoding: {e:?}")))?;
        Ok(out)
    }
}

fn bad(what: &str) -> AttestError {
    AttestError::Module(format!("malformed NSM response: {what}"))
}

/// The fields of a struct variant, by name. Duplicate keys and non-text keys are refused; unknown keys are
/// ignored, as serde's derive (which nsm-api 0.4.0 uses) ignores them.
fn fields<'a>(v: &'a Value, want: &[&str]) -> Result<Vec<&'a Value>, AttestError> {
    let m = v.as_map().ok_or_else(|| bad("body not a map"))?;
    let mut found: Vec<Option<&Value>> = vec![None; want.len()];
    let mut seen: Vec<&str> = Vec::new();
    for (k, val) in m {
        let k = k.as_text().ok_or_else(|| bad("non-text key"))?;
        if seen.contains(&k) {
            return Err(bad("duplicate key"));
        }
        seen.push(k);
        if let Some(i) = want.iter().position(|w| *w == k) {
            found[i] = Some(val);
        }
    }
    found
        .into_iter()
        .zip(want)
        .map(|(f, w)| f.ok_or_else(|| bad(&format!("missing {w}"))))
        .collect()
}

fn bytes_of(v: &Value, what: &str) -> Result<Vec<u8>, AttestError> {
    v.as_bytes()
        .cloned()
        .ok_or_else(|| bad(&format!("{what} is not a byte string")))
}

impl NsmResponse {
    /// Decode exactly one CBOR item in nsm-api 0.4.0's `api::Response` shape. Trailing bytes, other variants and
    /// unknown error codes are refused.
    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, AttestError> {
        let mut rest = bytes;
        let v: Result<Value, _> = ciborium::de::from_reader(&mut rest);
        let v = v.map_err(|_| bad("not CBOR"))?;
        if !rest.is_empty() {
            return Err(bad("trailing bytes"));
        }
        let m = v.as_map().ok_or_else(|| bad("not a map"))?;
        let [(tag, body)] = m.as_slice() else {
            return Err(bad("not a single-variant map"));
        };
        let tag = tag.as_text().ok_or_else(|| bad("variant not text"))?;
        match tag {
            "Attestation" => {
                let f = fields(body, &["document"])?;
                Ok(NsmResponse::Attestation {
                    document: bytes_of(f[0], "document")?,
                })
            }
            "DescribePCR" => {
                let f = fields(body, &["lock", "data"])?;
                Ok(NsmResponse::DescribePcr {
                    lock: f[0].as_bool().ok_or_else(|| bad("lock is not a bool"))?,
                    data: bytes_of(f[1], "data")?,
                })
            }
            "Error" => {
                let name = body.as_text().ok_or_else(|| bad("error code not text"))?;
                match NsmErrorCode::from_name(name) {
                    Some(code) => Ok(NsmResponse::Error(code)),
                    None => Err(bad("unknown error code")),
                }
            }
            other => Err(bad(&format!("unexpected variant {other:?}"))),
        }
    }
}

/// Open handle to `/dev/nsm`. Closed on drop (the `File`).
#[derive(Debug)]
pub struct NsmAttester {
    dev: File,
}

impl NsmAttester {
    /// Open the NSM device. Fails (never panics) outside an enclave.
    pub fn open() -> Result<Self, AttestError> {
        // std opens with O_CLOEXEC; read+write = O_RDWR.
        let dev = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(NSM_DEV)
            .map_err(|e| AttestError::Module(format!("cannot open {NSM_DEV}: {e}")))?;
        Ok(NsmAttester { dev })
    }

    /// One request/response round trip through the ioctl.
    fn process(&self, req: &NsmRequest) -> Result<NsmResponse, AttestError> {
        let request = req.to_cbor()?;
        let response = nsm_round_trip(&self.dev, &request)?;
        NsmResponse::from_cbor(&response)
    }
}

/// errno from the ioctl, as nsm-api 0.4.0 mapped it (EMSGSIZE = InputTooLarge, anything else = InternalError),
/// with the errno kept in the message.
fn errno_error(errno: i32) -> AttestError {
    let kind = if errno == libc::EMSGSIZE {
        "input too large"
    } else {
        "internal error"
    };
    AttestError::Module(format!(
        "NSM ioctl failed ({kind}): {}",
        std::io::Error::from_raw_os_error(errno)
    ))
}

/// One request/response round trip on the device, all safe code around the one unsafe item ([`nsm_ioctl`]).
/// Buffers are owned and zero-initialised: the request is the encoded CBOR (at most [`NSM_REQUEST_MAX_SIZE`]
/// bytes), the response a fixed [`NSM_RESPONSE_MAX_SIZE`]-byte Vec. A length the device reports above that
/// capacity is an error, never clamped; -1 is an error with errno.
fn nsm_round_trip(dev: &File, request: &[u8]) -> Result<Vec<u8>, AttestError> {
    if request.len() > NSM_REQUEST_MAX_SIZE {
        return Err(AttestError::Module("NSM request over 0x1000 bytes".into()));
    }
    let request: Vec<u8> = request.to_vec();
    let mut response: Vec<u8> = vec![0u8; NSM_RESPONSE_MAX_SIZE];
    let cap = response.len();
    let mut msg = NsmMessage {
        request: libc::iovec {
            iov_base: request.as_ptr() as *mut libc::c_void,
            iov_len: request.len(),
        },
        response: libc::iovec {
            iov_base: response.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: cap,
        },
    };
    let rc = nsm_ioctl(dev.as_raw_fd(), &mut msg);
    if rc == -1 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_error(errno));
    }
    if rc < 0 {
        return Err(errno_error(libc::EIO));
    }
    // The device only reads the request iovec (this also keeps the field read for dead-code analysis).
    debug_assert_eq!(msg.request.iov_len, request.len());
    let n = msg.response.iov_len;
    if n > cap {
        return Err(AttestError::Module(format!(
            "NSM response length {n} above the {cap}-byte buffer"
        )));
    }
    response.truncate(n);
    Ok(response)
}

/// The ONE unsafe item in the workspace (FORMATS §71.198): only the NSM ioctl. Allow-listed by
/// scripts/check-gated-constructors.sh by path, name and the sha256 of its text; any change fails the guard.
#[cfg(feature = "nitro")]
#[allow(unsafe_code)]
fn nsm_ioctl(fd: std::os::fd::RawFd, msg: &mut NsmMessage) -> libc::c_int {
    // SAFETY: `fd` is the open /dev/nsm of an owned File that outlives the call; `msg` is an exclusively borrowed,
    // fully initialised NsmMessage whose iovecs point into owned, zero-initialised Vecs that stay alive and
    // unmoved until the call returns; the device reads `request` and writes at most `response.iov_len` bytes.
    unsafe { libc::ioctl(fd, 0xC020_0A00, msg as *mut NsmMessage) }
}

/// Build the NSM request. Every field is checked against the NSM limit first.
pub(crate) fn attestation_request(req: &AttestRequest<'_>) -> Result<NsmRequest, AttestError> {
    if req.user_data.len() > NSM_FIELD_MAX
        || req.public_key.is_some_and(|k| k.len() > NSM_FIELD_MAX)
    {
        return Err(AttestError::Module(
            "attestation field larger than 512 bytes".into(),
        ));
    }
    Ok(NsmRequest::Attestation {
        user_data: Some(req.user_data.to_vec()),
        nonce: Some(req.nonce.to_vec()),
        public_key: req.public_key.map(|k| k.to_vec()),
    })
}

pub(crate) fn attestation_document(resp: NsmResponse) -> Result<Vec<u8>, AttestError> {
    match resp {
        NsmResponse::Attestation { document } if !document.is_empty() => Ok(document),
        NsmResponse::Attestation { .. } => {
            Err(AttestError::Module("NSM returned an empty document".into()))
        }
        NsmResponse::Error(e) => Err(AttestError::Module(format!("NSM attestation error: {e:?}"))),
        other => Err(AttestError::Module(format!(
            "unexpected NSM response: {other:?}"
        ))),
    }
}

/// A release PCR must be locked: an unlocked PCR0-2 could still be extended after boot.
pub(crate) fn pcr_value(index: u16, resp: NsmResponse) -> Result<Vec<u8>, AttestError> {
    match resp {
        NsmResponse::DescribePcr { lock: true, data } => Ok(data),
        NsmResponse::DescribePcr { lock: false, .. } => Err(AttestError::Module(format!(
            "PCR{index} is not locked; refusing"
        ))),
        NsmResponse::Error(e) => Err(AttestError::Module(format!(
            "NSM DescribePCR{index} error: {e:?}"
        ))),
        other => Err(AttestError::Module(format!(
            "unexpected NSM response for PCR{index}: {other:?}"
        ))),
    }
}

impl Attester for NsmAttester {
    fn attest(&self, req: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
        attestation_document(self.process(&attestation_request(req)?)?)
    }

    fn pcrs(&self) -> Result<PcrSet, AttestError> {
        let mut m = BTreeMap::new();
        for i in RELEASE_PCRS {
            m.insert(
                i,
                pcr_value(i, self.process(&NsmRequest::DescribePcr { index: i })?)?,
            );
        }
        Ok(PcrSet(m))
    }

    fn is_local_standin(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(ud: &'a [u8], pk: Option<&'a [u8]>) -> AttestRequest<'a> {
        AttestRequest {
            user_data: ud,
            nonce: [7; 32],
            public_key: pk,
        }
    }

    /// The golden vectors, generated from aws-nitro-enclaves-nsm-api 0.4.0 + serde_cbor themselves (FORMATS
    /// §71.198: never hand-derived). A placeholder fails every test that reads it.
    const GOLDEN: &str = include_str!("../tests/fixtures/nsm-0.4.0-golden.txt");

    fn golden(case: &str) -> Vec<u8> {
        let mut lines = GOLDEN.lines();
        assert!(
            lines
                .next()
                .is_some_and(|h| h.starts_with("# generated from aws-nitro-enclaves-nsm-api 0.4.0")),
            "fixture header"
        );
        let hits: Vec<&str> = lines
            .filter_map(|l| l.strip_prefix(case).and_then(|r| r.strip_prefix(' ')))
            .collect();
        assert_eq!(hits.len(), 1, "exactly one golden line for {case}");
        let h = hits[0].trim();
        assert!(
            is_lower_hex(h),
            "{case}: golden value is a placeholder or not lowercase hex: {h:?}"
        );
        hex::decode(h).unwrap()
    }

    fn is_lower_hex(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    const ERROR_CASES: [(&str, NsmErrorCode); 9] = [
        ("resp_error_success", NsmErrorCode::Success),
        ("resp_error_invalid_argument", NsmErrorCode::InvalidArgument),
        ("resp_error_invalid_index", NsmErrorCode::InvalidIndex),
        ("resp_error_invalid_response", NsmErrorCode::InvalidResponse),
        ("resp_error_readonly_index", NsmErrorCode::ReadOnlyIndex),
        (
            "resp_error_invalid_operation",
            NsmErrorCode::InvalidOperation,
        ),
        ("resp_error_buffer_too_small", NsmErrorCode::BufferTooSmall),
        ("resp_error_input_too_large", NsmErrorCode::InputTooLarge),
        ("resp_error_internal_error", NsmErrorCode::InternalError),
    ];

    #[test]
    fn requests_encode_to_nsm_api_golden_bytes() {
        let all = NsmRequest::Attestation {
            user_data: Some(vec![1, 2, 3]),
            nonce: Some(vec![4, 5]),
            public_key: Some(vec![6]),
        };
        assert_eq!(all.to_cbor().unwrap(), golden("req_attestation_all"));
        let none = NsmRequest::Attestation {
            user_data: None,
            nonce: None,
            public_key: None,
        };
        assert_eq!(none.to_cbor().unwrap(), golden("req_attestation_none"));
        for (i, case) in [(0u16, "req_describe_pcr_0"), (15, "req_describe_pcr_15")] {
            assert_eq!(
                NsmRequest::DescribePcr { index: i }.to_cbor().unwrap(),
                golden(case)
            );
        }
    }

    #[test]
    fn responses_decode_from_nsm_api_golden_bytes() {
        assert_eq!(
            NsmResponse::from_cbor(&golden("resp_attestation")).unwrap(),
            NsmResponse::Attestation {
                document: vec![0xAA, 0xBB]
            }
        );
        for (case, lock) in [
            ("resp_describe_pcr_locked", true),
            ("resp_describe_pcr_unlocked", false),
        ] {
            assert_eq!(
                NsmResponse::from_cbor(&golden(case)).unwrap(),
                NsmResponse::DescribePcr {
                    lock,
                    data: vec![0x11; 48]
                }
            );
        }
        for (case, code) in ERROR_CASES {
            assert_eq!(
                NsmResponse::from_cbor(&golden(case)).unwrap(),
                NsmResponse::Error(code),
                "{case}"
            );
        }
        // One CBOR item only: a golden response with a trailing byte is refused.
        let mut long = golden("resp_attestation");
        long.push(0);
        assert!(NsmResponse::from_cbor(&long).is_err());
    }

    // Hand-written frames that nsm-api 0.4.0 would also not turn into an accepted response.
    #[test]
    fn other_responses_refused() {
        let enc = |v: Value| {
            let mut out = Vec::new();
            ciborium::ser::into_writer(&v, &mut out).unwrap();
            out
        };
        let one = |tag: &str, body: Value| enc(Value::Map(vec![(text(tag), body)]));
        let refused = [
            // Another nsm-api variant (GetRandom) and an unknown one.
            one(
                "GetRandom",
                Value::Map(vec![(text("random"), Value::Bytes(vec![0]))]),
            ),
            one("Nope", Value::Map(vec![])),
            // Unknown error code; unit variant as a bare string.
            one("Error", text("NotACode")),
            enc(text("DescribeNSM")),
            // Byte strings must be major type 2, not arrays or text.
            one(
                "Attestation",
                Value::Map(vec![(
                    text("document"),
                    Value::Array(vec![Value::Integer(1.into())]),
                )]),
            ),
            one(
                "DescribePCR",
                Value::Map(vec![
                    (text("lock"), Value::Bool(true)),
                    (text("data"), text("x")),
                ]),
            ),
            // Missing field, duplicate field, two variants in one map.
            one(
                "DescribePCR",
                Value::Map(vec![(text("lock"), Value::Bool(true))]),
            ),
            one(
                "Attestation",
                Value::Map(vec![
                    (text("document"), Value::Bytes(vec![1])),
                    (text("document"), Value::Bytes(vec![2])),
                ]),
            ),
            enc(Value::Map(vec![
                (text("Error"), text("InternalError")),
                (text("Error"), text("InternalError")),
            ])),
            // Not CBOR at all.
            vec![0xff, 0xff],
            vec![],
        ];
        for r in refused {
            assert!(NsmResponse::from_cbor(&r).is_err(), "{}", hex::encode(&r));
        }
    }

    // FORMATS §10: user_data, nonce and public_key go to the NSM unchanged.
    #[test]
    fn request_carries_all_fields() {
        assert_eq!(
            attestation_request(&req(&[1; 64], Some(b"pk"))).unwrap(),
            NsmRequest::Attestation {
                user_data: Some(vec![1; 64]),
                nonce: Some(vec![7; 32]),
                public_key: Some(b"pk".to_vec()),
            }
        );
        match attestation_request(&req(b"", None)).unwrap() {
            NsmRequest::Attestation { public_key, .. } => assert!(public_key.is_none()),
            other => panic!("{other:?}"),
        }
        // The largest request the box can build stays under the device's request limit.
        let max = attestation_request(&req(&[0; 512], Some(&[0; 512]))).unwrap();
        assert!(max.to_cbor().unwrap().len() <= NSM_REQUEST_MAX_SIZE);
    }

    #[test]
    fn oversized_fields_refused() {
        assert!(attestation_request(&req(&[0; 513], None)).is_err());
        assert!(attestation_request(&req(b"", Some(&[0; 513]))).is_err());
        assert!(attestation_request(&req(&[0; 512], Some(&[0; 512]))).is_ok());
    }

    #[test]
    fn document_mapping() {
        assert_eq!(
            attestation_document(NsmResponse::Attestation { document: vec![9] }).unwrap(),
            vec![9]
        );
        assert!(attestation_document(NsmResponse::Attestation { document: vec![] }).is_err());
        assert!(attestation_document(NsmResponse::Error(NsmErrorCode::InternalError)).is_err());
        assert!(attestation_document(NsmResponse::DescribePcr {
            lock: true,
            data: vec![1]
        })
        .is_err());
    }

    // SPEC sealed box check 1: only locked release PCRs are trusted.
    #[test]
    fn pcr_mapping_requires_lock() {
        assert_eq!(
            pcr_value(
                0,
                NsmResponse::DescribePcr {
                    lock: true,
                    data: vec![5; 48]
                }
            )
            .unwrap(),
            vec![5; 48]
        );
        assert_eq!(
            pcr_value(
                0,
                NsmResponse::DescribePcr {
                    lock: false,
                    data: vec![5; 48]
                }
            ),
            Err(AttestError::Module("PCR0 is not locked; refusing".into()))
        );
        assert!(pcr_value(1, NsmResponse::Error(NsmErrorCode::InvalidIndex)).is_err());
        assert!(pcr_value(2, NsmResponse::Attestation { document: vec![1] }).is_err());
    }

    #[test]
    fn ioctl_constants_match_the_driver() {
        assert_eq!(std::mem::size_of::<NsmMessage>(), 32);
        assert_eq!(std::mem::offset_of!(NsmMessage, response), 16);
        assert_eq!(NSM_IOCTL_REQUEST, 0xC020_0A00);
        assert_eq!(
            errno_error(libc::EMSGSIZE),
            AttestError::Module(format!(
                "NSM ioctl failed (input too large): {}",
                std::io::Error::from_raw_os_error(libc::EMSGSIZE)
            ))
        );
    }

    // Outside an enclave the device is absent: a clean error, never a panic or a fallback.
    #[test]
    fn open_outside_enclave_fails_cleanly() {
        if std::path::Path::new(NSM_DEV).exists() {
            return;
        }
        assert!(NsmAttester::open().is_err());
    }
}
