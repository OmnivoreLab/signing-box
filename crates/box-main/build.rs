//! FORMATS §9, §16, §71.39: the release-log trust root is baked into the image. A `nitro` (enclave image) build must
//! name its release log (`CAPHUB_BOX_LOG=prod|dev`) and refuses to compile unless that log's committed trust root
//! (`release/trust-root.sha256` or `release/trust-root.dev.sha256`, written by the genesis ceremony) exists.
//! Other builds (tests, the local stand-in, plain host builds) use a test fixture instead (`src/trust_root.rs`).

fn main() {
    println!("cargo:rerun-if-env-changed=CAPHUB_BOX_LOG");
    if std::env::var_os("CARGO_FEATURE_NITRO").is_none() {
        return;
    }
    let log = std::env::var("CAPHUB_BOX_LOG")
        .expect("a nitro build needs CAPHUB_BOX_LOG=prod|dev (FORMATS §71.39)");
    let file = match log.as_str() {
        "prod" => "trust-root.sha256",
        "dev" => "trust-root.dev.sha256",
        other => panic!("CAPHUB_BOX_LOG must be prod or dev, not {other:?}"),
    };
    let path = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../release")
        .join(file);
    println!("cargo:rerun-if-changed={}", path.display());
    let root = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "{} is missing: the release-log trust root comes only from the genesis ceremony (FORMATS §16, §71.39)",
            path.display()
        )
    });
    let root = root.trim();
    assert!(
        root.len() == 64
            && root
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{} must hold 64 lowercase hex (the canonical hash of the log's entry 1)",
        path.display()
    );
    println!("cargo:rustc-env=CAPHUB_TRUST_ROOT={root}");
    println!("cargo:rustc-env=CAPHUB_BOX_LOG={log}");
}
