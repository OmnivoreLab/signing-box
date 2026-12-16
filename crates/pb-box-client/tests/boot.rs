//! FORMATS §71.197: the built sidecar binary's attestation-root step, end to end. Each case starts the
//! binary with an empty environment except the variables named, and reads its exit status and stderr. The root step
//! runs first in `main`, before any socket, file or network use; a case that passes it stops at the next missing
//! setting (`PBBC_SOCKET`). No network.
//!
//! - default (staging/prod) build: `PBBC_ATTESTATION_ROOT_PEM` set refuses to start; unset, the AWS Nitro root;
//! - `dev-log` (capdev) build: only the root whose DER SHA-256 the build baked in
//!   (`CAPHUB_PBBC_CAPDEV_ATTESTATION_ROOT`) boots; two other self-signed roots, a two-certificate PEM and no PEM are
//!   refused. CI runs it with the committed release/ values baked in.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_pb-box-client");
const ENV_ROOT_PEM: &str = "PBBC_ATTESTATION_ROOT_PEM";
const PASSED: &str = "attestation root sha256 ";

#[cfg(feature = "dev-log")]
fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

/// Writes `pem` under the test's own temp dir and returns the path.
fn pem_file(name: &str, pem: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pbbc-boot-{name}.pem"));
    std::fs::write(&p, pem).unwrap();
    p
}

/// Runs the binary with only `vars` set; returns (exit success, stderr).
fn boot(vars: &[(&str, &Path)]) -> (bool, String) {
    let mut c = Command::new(BIN);
    c.env_clear();
    for (k, v) in vars {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The capdev attestation root as committed in box-main's capdev box config fixture (one PEM certificate).
#[cfg(feature = "dev-log")]
fn capdev_root_pem() -> String {
    let cfg = std::fs::read_to_string(
        repo().join("crates/box-main/tests/fixtures/box-config.capdev.json"),
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&cfg).unwrap();
    v["attestation"]["root_pem"].as_str().unwrap().to_string()
}

#[cfg(feature = "dev-log")]
fn pinned() -> &'static str {
    let Some(pin) = option_env!("CAPHUB_PBBC_CAPDEV_ATTESTATION_ROOT") else {
        panic!("build the dev-log tests with CAPHUB_PBBC_CAPDEV_ATTESTATION_ROOT=$(cat release/standin-attestation-root.capdev.sha256)")
    };
    pin
}

/// A refusal: non-zero exit, `want` in stderr, and the root step never passed.
fn assert_refused(case: &str, (ok, err): (bool, String), want: &str) {
    assert!(!ok, "{case}: booted past the root step\n{err}");
    assert!(err.contains(want), "{case}: expected {want:?}\n{err}");
    assert!(!err.contains(PASSED), "{case}: the root step passed\n{err}");
}

// The baked pin is the committed release input, and the committed capdev root hashes to it.
#[cfg(feature = "dev-log")]
#[test]
fn formats_71_197_dev_log_pin_is_the_committed_capdev_root() {
    let file =
        std::fs::read_to_string(repo().join("release/standin-attestation-root.capdev.sha256"))
            .unwrap();
    assert_eq!(file, format!("{}\n", pinned()));
    let root = pb_box_client::root::AttestationRoot::from_pem(&capdev_root_pem()).unwrap();
    assert_eq!(root.sha256.0, pinned());
}

// Positive: the pinned root passes the root step and prints its DER sha256; the run then stops at PBBC_SOCKET.
#[cfg(feature = "dev-log")]
#[test]
fn formats_71_197_dev_log_boot_with_the_pinned_root() {
    let p = pem_file("right", &capdev_root_pem());
    let (ok, err) = boot(&[(ENV_ROOT_PEM, &p)]);
    assert!(!ok, "{err}");
    assert!(err.contains(&format!("{PASSED}{}", pinned())), "{err}");
    assert!(err.contains("PBBC_SOCKET is not set"), "{err}");
}

// Negatives: two other self-signed roots (DER sha256 73d2d062…, 999d278e…), the pinned root followed by another
// certificate, and no PEM at all.
#[cfg(feature = "dev-log")]
#[test]
fn formats_71_197_dev_log_boot_refuses_any_other_root() {
    for (name, sha) in [("wrong-root-a", "73d2d062"), ("wrong-root-b", "999d278e")] {
        let p = pem_file(name, &fixture(&format!("{name}.pem")));
        let r = boot(&[(ENV_ROOT_PEM, &p)]);
        assert_refused(
            name,
            r.clone(),
            "is not the capdev attestation root this build pins",
        );
        assert!(
            r.1.contains(&format!("DER sha256 {sha}")),
            "{name}: {}",
            r.1
        );
    }
    let two = pem_file(
        "two",
        &format!("{}{}", capdev_root_pem(), fixture("wrong-root-a.pem")),
    );
    assert_refused(
        "two certificates",
        boot(&[(ENV_ROOT_PEM, &two)]),
        ENV_ROOT_PEM,
    );
    assert_refused(
        "no PEM",
        boot(&[]),
        "is required in a dev-log (capdev) build",
    );
}

// Default (staging/prod) build: the env set (even to the capdev root) refuses to start; unset, the AWS Nitro root.
#[cfg(not(feature = "dev-log"))]
#[test]
fn formats_71_197_release_build_boot_refuses_the_env() {
    let p = pem_file("release-env", &fixture("wrong-root-a.pem"));
    if option_env!("CAPHUB_PBBC_TRUST_ROOT").is_none() {
        // `cargo test --workspace` bakes no release-log trust root: the binary refuses before the root step.
        assert_refused(
            "no trust root",
            boot(&[(ENV_ROOT_PEM, &p)]),
            "built without CAPHUB_PBBC_TRUST_ROOT",
        );
        return;
    }
    assert_refused(
        "release build + env",
        boot(&[(ENV_ROOT_PEM, &p)]),
        "this is a staging/prod sidecar build",
    );
    let (ok, err) = boot(&[]);
    assert!(
        !ok && err.contains(PASSED) && err.contains("PBBC_SOCKET is not set"),
        "{err}"
    );
}

/// Everything a build needs to serve: a self-signed client certificate, an allow-list bound to `root`, closed box ports.
fn served_env(dir: &Path, allow: &[u8]) -> Vec<(&'static str, String)> {
    std::fs::create_dir_all(dir).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.example.test".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let put = |n: &str, b: &[u8]| {
        let p = dir.join(n);
        std::fs::write(&p, b).unwrap();
        p.to_str().unwrap().to_string()
    };
    #[allow(unused_mut)] // pushed to in a `dev-log` build only
    let mut env = vec![
        ("PBBC_CLIENT_CERT", put("tls.crt", cert.pem().as_bytes())),
        (
            "PBBC_CLIENT_KEY",
            put("tls.key", key.serialize_pem().as_bytes()),
        ),
        ("PBBC_PCR0_ALLOW", put("allow.json", allow)),
        ("PBBC_SOCKET", dir.join("s").to_str().unwrap().to_string()),
        ("PBBC_ORDERS_ADDR", "127.0.0.1:1".into()),
        ("PBBC_ORDERS_NAME", "box.example.test".into()),
        ("PBBC_KEYS_ADDR", "127.0.0.1:1".into()),
        ("PBBC_KEYS_HOST", "keys.example.test".into()),
    ];
    #[cfg(feature = "dev-log")]
    env.push((ENV_ROOT_PEM, put("root.pem", capdev_root_pem().as_bytes())));
    env
}

/// The attestation root this build accepts.
fn accepted_root() -> pb_formats::Hash32 {
    #[cfg(feature = "dev-log")]
    return pb_formats::Hash32(pinned().to_string());
    #[cfg(not(feature = "dev-log"))]
    return pb_box_client::root::AttestationRoot::aws().sha256;
}

fn allow_v2(root: pb_formats::Hash32) -> Vec<u8> {
    use pb_formats::releaselog::{Pcr0AllowListV2, Pcr0Allowed};
    pb_formats::canonical::canonical_bytes(&Pcr0AllowListV2 {
        v: 2,
        log_id: pb_formats::Hash32::of(b"log"),
        log_seq: 30,
        log_head_hash: pb_formats::Hash32::of(b"head"),
        attestation_root_sha256: root,
        entries: vec![Pcr0Allowed {
            pcr0: "a".repeat(96),
            activation_seq: 29,
        }],
    })
    .unwrap()
}

fn short_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("pbbc-{}-{name}", std::process::id()))
}

/// Starts the binary and returns `GET /v1/health`'s body.
fn health(env: &[(&'static str, String)]) -> serde_json::Value {
    use std::io::{Read, Write};
    let socket = &env.iter().find(|(k, _)| *k == "PBBC_SOCKET").unwrap().1;
    let mut child = Command::new(BIN)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (*k, v)))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut answer = String::new();
    for _ in 0..200 {
        if let Ok(mut s) = std::os::unix::net::UnixStream::connect(socket) {
            s.write_all(b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .unwrap();
            s.read_to_string(&mut answer).unwrap();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
    serde_json::from_str(answer.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

// `log_class` is the baked build constant: no environment variable changes it.
#[test]
fn health_reports_the_baked_log_class_whatever_the_environment_says() {
    let (Some(class), Some(_)) = (
        option_env!("CAPHUB_PBBC_LOG_CLASS"),
        option_env!("CAPHUB_PBBC_TRUST_ROOT"),
    ) else {
        // Nothing baked (`cargo test --workspace`): the binary refuses to start, as the other cases show.
        let (ok, err) = boot(&[]);
        assert!(!ok && err.contains("built without CAPHUB_PBBC_"), "{err}");
        return;
    };
    let dir = short_dir("health");
    let mut env = served_env(&dir, &allow_v2(accepted_root()));
    let h = health(&env);
    assert_eq!(h["log_class"], class);
    assert_eq!(h["attestation_root_sha256"], accepted_root().0);
    for other in ["prod", "staging", "capdev"] {
        env.truncate(served_env(&dir, &allow_v2(accepted_root())).len());
        for name in [
            "CAPHUB_PBBC_LOG_CLASS",
            "PBBC_LOG_CLASS",
            "LOG_CLASS",
            "LOG",
        ] {
            env.push((name, other.to_string()));
        }
        assert_eq!(health(&env)["log_class"], class, "environment said {other}");
    }
}

/// Runs the binary for at most 10 s: (its exit success, or None if it was still serving and had to be killed; stderr).
fn run_bounded(env: &[(&'static str, String)]) -> (Option<bool>, String) {
    use std::io::Read;
    let mut child = Command::new(BIN)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (*k, v)))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut exited = None;
    for _ in 0..200 {
        exited = child.try_wait().unwrap().map(|s| s.success());
        if exited.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if exited.is_none() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    (exited, err)
}

// The built binary does not start on a v1 list, a list for another root, or one that names no root.
#[test]
fn boot_refuses_an_allow_list_not_bound_to_this_builds_root() {
    if option_env!("CAPHUB_PBBC_LOG_CLASS").is_none()
        || option_env!("CAPHUB_PBBC_TRUST_ROOT").is_none()
    {
        return;
    }
    let good = String::from_utf8(allow_v2(accepted_root())).unwrap();
    let field = format!("\"attestation_root_sha256\":\"{}\",", accepted_root().0);
    let v1 = good.replace(&field, "").replace("\"v\":2", "\"v\":1");
    let cases = [
        ("v1", v1.into_bytes(), "the list is v 1; only v 2"),
        (
            "other",
            allow_v2(pb_formats::Hash32::of(b"another root")),
            "but this build accepts only",
        ),
        (
            "none",
            good.replace(&field, "").into_bytes(),
            "attestation_root_sha256",
        ),
    ];
    for (name, bytes, want) in cases {
        let env = served_env(&short_dir(name), &bytes);
        let (exited, err) = run_bounded(&env);
        assert!(
            exited == Some(false),
            "{name}: started or exited 0: {exited:?}\n{err}"
        );
        assert!(
            err.contains("PCR0 allow-list: ") && err.contains(want),
            "{name}: {err}"
        );
        assert!(!err.contains("listening on"), "{name}: {err}");
    }
}
