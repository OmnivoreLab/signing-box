//! A live recovery code never reaches a log through `{:?}` (contracts-v0.8; FORMATS §20.4: it is
//! stored only once spent, inside its recovery proof).

use pb_formats::common::Hash32;
use pb_formats::identity::{RecoveryCode, RecoveryRequest};

const CODE: &str = "aaaaa-bbbbb-ccccc-ddddd-eeeee-f";

fn request() -> RecoveryRequest {
    serde_json::from_value(serde_json::json!({
        "v": 1, "identity": Hash32::of(b"o"), "recovery_code": CODE,
        "new_registration": {
            "v": 1, "keys_host": "keys.capcore.dev", "challenge": "AA",
            "credential_id": "AA", "attestation_object": "AA", "client_data_json": "AA",
            "recovery_code_hash": Hash32::of(b"r"), "recovers": Hash32::of(b"o"), "possession": null
        }
    }))
    .expect("recovery fixture")
}

#[test]
fn debug_of_a_recovery_request_never_contains_the_code() {
    let req = request();
    // The fixture really carries the code, or the negatives below prove nothing.
    assert_eq!(req.recovery_code.0, CODE);
    for shown in [
        format!("{req:?}"),
        format!("{req:#?}"),
        format!("{:?}", req.recovery_code),
        format!("{:?}", RecoveryCode(CODE.into())),
    ] {
        assert!(!shown.contains(CODE), "code in {shown}");
        assert!(!shown.contains("aaaaa"), "part of the code in {shown}");
    }
    assert_eq!(
        format!("{:?}", req.recovery_code),
        "RecoveryCode(<redacted>)"
    );
}
