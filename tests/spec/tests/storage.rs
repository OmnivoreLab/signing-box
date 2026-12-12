//! level: stack
//! The local S3 stand-in's guards on this session's locked bucket (S:Testing; F§3, F§18.5, F§24),
//! exercised over the real S3 API through aws-gate. Stack level: `spec-test.sh --stack`.

use pb_spec_tests::fixtures::unique;
use pb_spec_tests::stack::s3::S3;
use pb_spec_tests::sut::{pending, stack_enabled};

fn s3() -> (S3, String) {
    if !stack_enabled() {
        pending("local-stack", "stack tests run with spec-test.sh --stack");
    }
    let Some(s3) = S3::from_env() else {
        pending(
            "local-stack",
            "AWS_* not set: eval \"$(local/stack.sh env caphub-spec-tests)\"",
        )
    };
    let Ok(bucket) = std::env::var("PB_S3_SIGNING_BUCKET") else {
        pending("local-stack", "PB_S3_SIGNING_BUCKET not set")
    };
    (s3, bucket)
}

fn checksum_header(body: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
}

// covers: SPEC-TST-2, SPEC-RB-8
#[test]
#[ignore = "spec gate"]
fn the_locked_bucket_takes_only_new_names_and_refuses_deletes() {
    let (s3, bucket) = s3();
    let key = format!("spec-tests/{}/000000000001.json", unique("guard"));
    let body = br#"{"v":1}"#;
    let ck = checksum_header(body);
    let first = s3.put(
        &bucket,
        &key,
        body,
        &[("if-none-match", "*"), ("x-amz-checksum-sha256", &ck)],
    );
    assert_eq!(
        first.status,
        200,
        "a new name is accepted: {}",
        first.text()
    );
    let again = s3.put(&bucket, &key, b"other", &[("if-none-match", "*")]);
    assert_eq!(
        again.status,
        412,
        "an existing name is refused (If-None-Match): {}",
        again.text()
    );
    let plain = s3.put(&bucket, &format!("{key}.plain"), body, &[]);
    assert_eq!(
        plain.status,
        403,
        "a PUT without If-None-Match is denied by bucket policy: {}",
        plain.text()
    );
    let del = s3.delete(&bucket, &key);
    assert_eq!(del.status, 403, "deletes are denied: {}", del.text());
    let versions = s3.list_versions(&bucket, &key).text();
    assert_eq!(
        versions.matches("<Version>").count(),
        1,
        "exactly one version, no delete marker: {versions}"
    );
    assert!(!versions.contains("<DeleteMarker>"));
    let head = s3.head(&bucket, &key);
    assert!(
        head.header("x-amz-object-lock-mode").is_some(),
        "Object Lock applies to every object: {:?}",
        head.headers
    );
}
