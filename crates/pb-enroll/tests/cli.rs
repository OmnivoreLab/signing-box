use std::process::Command;

/// A complete argument list (files that do not exist) plus `extra`.
fn run(extra: &[&str]) -> std::process::Output {
    let root = "a".repeat(64);
    let mut a: Vec<&str> = vec![
        "plan",
        "--listing",
        "/nonexistent/l",
        "--trust-root",
        &root,
        "--cel-list",
        "/nonexistent/c",
        "--approle-list",
        "/nonexistent/a",
        "--pki-mount",
        "pki",
        "--approle-mount",
        "ar",
        "--sign-policy",
        "sp",
    ];
    a.extend_from_slice(extra);
    Command::new(env!("CARGO_BIN_EXE_pb-enroll"))
        .args(&a)
        .output()
        .unwrap()
}

#[test]
fn te_cli_refuses_typos_duplicates_and_out_of_range_values_before_reading_anything() {
    for (extra, want) in [
        (&["--max-tll", "60"][..], "unknown option --max-tll"),
        (&["--pki-mount", "x"][..], "--pki-mount given twice"),
        (&["--max-ttl", "7200"][..], "max_ttl_secs must be 61..=3600"),
        (&["--max-age", "0"][..], "--max-age must be 1..=86400"),
        (&["--dns-suffix"][..], "--dns-suffix needs a value"),
    ] {
        let o = run(extra);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{extra:?}: {err}");
        assert!(o.stdout.is_empty(), "{extra:?}");
        assert!(err.contains(want), "{extra:?}: {err}");
    }
    // Sanity: with valid options the failure is the missing listing file, i.e. the checks above ran first.
    let o = run(&[]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("/nonexistent/l"));
}
