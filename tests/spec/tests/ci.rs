//! level: ci
//! CI and build rules (S:Release flow, S:Testing; F§13.8, F§16) checked against the repository's own
//! files. Spec gate only: these files belong to ci-repro and pb-cli-release.

use pb_spec_tests::sut::pending;
use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every file under `dir` (recursive), skipping build output and VCS metadata.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if !matches!(name.as_str(), "target" | ".git" | "out" | "node_modules") {
                out.extend(files(&p));
            }
        } else {
            out.push(p);
        }
    }
    out
}

fn workflows() -> Vec<(PathBuf, String)> {
    let ws: Vec<(PathBuf, String)> = files(&repo().join(".github/workflows"))
        .into_iter()
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .map(|p| {
            let s = std::fs::read_to_string(&p).unwrap_or_default();
            (p, s)
        })
        .collect();
    if ws.is_empty() {
        pending(
            "ci-repro",
            "no GitHub Actions workflow in the repository yet",
        );
    }
    ws
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// covers: SPEC-REL-5, SPEC-REL-4
#[test]
#[ignore = "spec gate"]
fn ci_holds_no_secrets_and_pins_every_action_and_image() {
    for (p, s) in workflows() {
        let name = p.display();
        assert!(!s.contains("secrets."), "{name}: CI must hold no secrets");
        assert!(
            !s.contains("pull_request_target"),
            "{name}: pull_request_target would expose a write token to forks"
        );
        assert!(
            s.contains("contents: read"),
            "{name}: token must be read-only"
        );
        for line in s.lines().map(str::trim) {
            if let Some(u) = line
                .strip_prefix("- uses:")
                .or_else(|| line.strip_prefix("uses:"))
            {
                let u = u.split('#').next().unwrap_or("").trim();
                if u.starts_with("./") {
                    continue; // a local action in this repository: pinned by the commit itself
                }
                let sha = u.rsplit_once('@').map(|(_, r)| r).unwrap_or("");
                assert!(
                    is_hex(sha, 40),
                    "{name}: action `{u}` must be pinned by commit"
                );
            }
            if let Some(img) = line.strip_prefix("image:") {
                let img = img.trim();
                let digest = img.rsplit_once("@sha256:").map(|(_, d)| d).unwrap_or("");
                assert!(
                    is_hex(digest, 64),
                    "{name}: image `{img}` must be pinned by digest"
                );
            }
        }
        if s.contains("actions/checkout@") {
            assert!(
                s.contains("persist-credentials: false"),
                "{name}: checkout must not persist the token"
            );
        }
    }
}

// covers: SPEC-REL-5, SPEC-TST-3, SPEC-REL-23
#[test]
#[ignore = "spec gate"]
fn ci_runs_tests_advisories_and_the_standin_guard() {
    let all: String = workflows()
        .into_iter()
        .map(|(_, s)| s)
        .collect::<Vec<_>>()
        .join("\n");
    // box-transport's TCP code is behind its test-only `loopback-tests` feature: the workspace
    // test enables it explicitly, so the integration tests that need it can never be skipped
    // silently.
    assert!(
        all.lines().any(|l| l.trim()
            == "- run: cargo test --workspace --locked --exclude pb-spec-tests --features box-transport/loopback-tests"),
        "workspace tests, with box-transport's loopback-tests"
    );
    assert!(
        all.contains("cargo deny") && all.contains("advisories"),
        "advisories are checked in CI (cargo deny)"
    );
    assert!(
        all.contains("scripts/check-no-standin.sh"),
        "the stand-in release guard runs in CI"
    );
    let read =
        |p: &str| std::fs::read_to_string(repo().join(p)).unwrap_or_else(|e| panic!("{p}: {e}"));
    let guard = read("scripts/check-no-standin.sh");
    // F§71.192: no stand-in feature or module in any component, and box-main's release set has no test-only
    // feature (box-transport loopback-tests among them).
    assert!(
        guard.contains("standin") && guard.contains("box-transport:loopback-tests"),
        "the guard refuses stand-in features and box-transport's loopback-tests in a release set"
    );
    // F§71.192: the staging/prod configs are AWS-only (Nitro root, Amazon Root CA 1-4, *.amazonaws.com, vsock).
    let configs = read("scripts/check-release-configs.sh");
    assert!(
        configs.contains("roots_pem") && configs.contains("amazonaws") && configs.contains("vsock"),
        "the release-config check pins the attestation root, the AWS roots, the hosts and the listeners"
    );
    // Negative tests, each run in CI: the guards' own cases, and one named step per
    // run-time config guard in box-main.
    for script in [
        "scripts/test-standin-guard.sh",
        "scripts/test-release-configs.sh",
        "scripts/check-release-configs.sh",
        "scripts/test-check-binary-no-standin.sh",
        "scripts/test-check-rootfs-libs.sh",
        "scripts/test-check-eif-so-manifest.sh",
    ] {
        assert!(all.contains(script), "CI runs {script}");
    }
    for group in [
        "attestation",
        "tcp",
        "aws-hosts",
        "aws-roots",
        "reasons",
        "trust-71-197",
    ] {
        assert!(
            all.contains(&format!("scripts/test-config-guards.sh {group}")),
            "CI runs the config guard tests `{group}` as a named step"
        );
    }
    // Fail-closed: a named test that no longer exists fails the step instead of running zero tests.
    let named = read("scripts/test-config-guards.sh");
    assert!(
        named.contains("--exact") && named.contains("1 passed"),
        "each guard test runs by exact name and must pass exactly once"
    );
}

// covers: SPEC-REL-5, SPEC-REL-3
#[test]
#[ignore = "spec gate"]
fn the_dev_image_builds_the_eif_binary() {
    // F§71.192: one box-main binary. The capdev box image repeats the EIF's cargo build (same features, --locked,
    // same determinism flags, same binary scan) and bakes its committed config byte for byte at the same path.
    const EIF: &str = "ci/images/box-eif/Dockerfile";
    const DEV: &str = "ci/images/box-dev/Dockerfile";
    let read = |p: &str| std::fs::read_to_string(repo().join(p));
    let Ok(dev) = read(DEV) else {
        pending("ci-repro", "the dev box image is not committed yet");
    };
    let eif = read(EIF).expect("EIF Dockerfile");
    // The lines that decide the binary: the build image, the build environment, the release checks and the build.
    let decisive = |s: &str| -> Vec<String> {
        const ENV_KEYS: [&str; 4] = ["CARGO_", "RUSTFLAGS=", "CFLAGS=", "CXXFLAGS="];
        s.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter(|l| {
                l.contains("cargo build")
                    || l.contains("check-no-standin.sh")
                    || l.contains("check-binary-no-standin.sh")
                    || l.starts_with("ENV ")
                    || l.starts_with("FROM rust:")
                    || ENV_KEYS.iter().any(|k| l.starts_with(k))
            })
            .map(str::to_string)
            .collect()
    };
    let (e, d) = (decisive(&eif), decisive(&dev));
    let build = "cargo build --release --locked -p box-main --features nitro";
    assert!(
        e.iter().any(|l| l.contains(build)),
        "the EIF runs `{build}`: {e:?}"
    );
    assert!(
        e.iter()
            .any(|l| l.contains("scripts/check-binary-no-standin.sh")),
        "the EIF scans its binary for stand-in material: {e:?}"
    );
    assert_eq!(e, d, "the dev image builds box-main as the EIF");
    for (name, s) in [(EIF, &eif), (DEV, &dev)] {
        // Instructions only: a comment may name what is refused (LD_PRELOAD), the image build never runs it.
        let code: String = s
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !s.contains("CAPHUB_BOX_LOG"),
            "{name}: the binary does not depend on the log"
        );
        assert!(
            s.contains("scripts/check-rootfs-libs.sh /rootfs"),
            "{name}: the image adds no shared object (no LD_PRELOAD test shim)"
        );
        assert!(
            !code.contains("LD_PRELOAD")
                && !code.contains("dev-shim/target")
                && !code.contains("libdev_shim"),
            "{name}: no LD_PRELOAD test shim in the image"
        );
    }
    assert!(
        dev.contains("COPY --from=capdev-config box-config.json /in/box-config.json")
            && !dev.contains("release/box-config.capdev.json")
            && dev.contains("cmp \"$cfg\" /out/config.json")
            && dev.contains("/rootfs/etc/caphub-box/config.json")
            && dev.contains("USER 65532:65532"),
        "the dev image bakes the capdev-config build context's config byte for byte (none from the tree) and runs unprivileged"
    );
}

// covers: SPEC-REL-5
#[test]
#[ignore = "spec gate"]
fn ci_rejects_shared_objects_in_image_files() {
    // The rootfs check knows exactly glibc's libraries; it is not a no-op.
    let s = std::fs::read_to_string(repo().join("scripts/check-rootfs-libs.sh"))
        .expect("check-rootfs-libs.sh");
    for lib in [
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "ld-linux",
        "ld.so.preload",
    ] {
        assert!(s.contains(lib), "check-rootfs-libs.sh names {lib}");
    }
    // The EIF's full .so set equals the committed base manifest; no preload file, no LD_PRELOAD.
    let eif = std::fs::read_to_string(repo().join("ci/images/box-eif/Dockerfile"))
        .expect("EIF Dockerfile");
    // Per arch (the EIF is built for linux/amd64 and linux/arm64): the manifest is picked by TARGETARCH.
    assert!(
        eif.contains("ARG TARGETARCH")
            && eif.contains(
                "SO_ARCH=\"$TARGETARCH\" scripts/check-eif-so-manifest.sh /eifroot \
                 \"ci/images/box-eif/base-so.$TARGETARCH.manifest\""
            ),
        "the EIF build compares its full .so set with ci/images/box-eif/base-so.$TARGETARCH.manifest"
    );
    for arch in ["amd64", "arm64"] {
        let m = format!("ci/images/box-eif/base-so.{arch}.manifest");
        let text = std::fs::read_to_string(repo().join(&m)).unwrap_or_else(|e| panic!("{m}: {e}"));
        assert!(
            text.lines().any(|l| l == format!("# arch: {arch}")),
            "{m} says it is for {arch}"
        );
    }
    assert!(
        repo()
            .join("ci/images/box-eif/gen-base-so-manifest.sh")
            .exists(),
        "the base .so manifest generator is committed"
    );
}

// covers: SPEC-REL-4
#[test]
#[ignore = "spec gate"]
fn every_dockerfile_pins_its_base_image_by_digest() {
    let dockerfiles: Vec<PathBuf> = files(&repo())
        .into_iter()
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("Dockerfile"))
        })
        .collect();
    if dockerfiles.is_empty() {
        pending("ci-repro", "no Dockerfile in the repository yet");
    }
    for p in dockerfiles {
        let s = std::fs::read_to_string(&p).unwrap_or_default();
        for line in s
            .lines()
            .map(str::trim)
            .filter(|l| l.to_ascii_uppercase().starts_with("FROM "))
        {
            let image = line.split_whitespace().nth(1).unwrap_or("");
            if image == "scratch"
                || !image.contains(['/', ':', '@'])
                    && !image.contains('.')
                    && s.contains(&format!(" AS {image}"))
            {
                continue;
            }
            let digest = image.rsplit_once("@sha256:").map(|(_, d)| d).unwrap_or("");
            assert!(
                is_hex(digest, 64),
                "{}: `{line}` must pin its base image by digest",
                p.display()
            );
        }
    }
}

// covers: SPEC-TST-3
#[test]
#[ignore = "spec gate"]
fn no_private_key_is_ever_committed() {
    // F§13.8: the stand-in root (and any other private key) is created per machine, never in git.
    let mut found = Vec::new();
    // The working tree, minus what .gitignore keeps out of git (*.pem, *.key, .env, build output):
    // such files are never committed (the per-machine stand-in root lives outside the repo anyway).
    // Limitation: history is not scanned (the cargo container has no .git); CI's checkout could.
    let ignored = |p: &Path| {
        let n = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        n.ends_with(".pem") || n.ends_with(".key") || n == ".env"
    };
    for p in files(&repo()).into_iter().filter(|p| !ignored(p)) {
        let Ok(s) = std::fs::read_to_string(&p) else {
            continue;
        };
        if s.contains("PRIVATE KEY")
            && holds_a_private_key(&s)
            && !p.to_string_lossy().contains("tests/spec/tests/ci.rs")
        {
            found.push(p.display().to_string());
        }
    }
    assert!(
        found.is_empty(),
        "private keys in the repository: {found:?}"
    );
    let gi = std::fs::read_to_string(repo().join(".gitignore")).unwrap_or_default();
    assert!(
        gi.lines().any(|l| l.trim() == "*.pem") && gi.lines().any(|l| l.trim() == "*.key"),
        ".gitignore keeps *.pem and *.key out"
    );
}

// covers: SPEC-REL-28
#[test]
#[ignore = "spec gate"]
fn trust_root_files_are_one_lowercase_sha256_line() {
    if !repo().join("release/trust-root.sha256").exists() {
        pending(
            "pb-cli-release",
            "release/trust-root.sha256 (staging and production) is not committed",
        );
    }
    let mut seen = 0;
    for name in [
        "release/trust-root.sha256",
        "release/trust-root.dev.sha256",
        "release/trust-root.capdev.sha256",
    ] {
        let p = repo().join(name);
        let Ok(s) = std::fs::read_to_string(&p) else {
            continue;
        };
        seen += 1;
        let line = s
            .strip_suffix('\n')
            .unwrap_or_else(|| panic!("{name}: must end with one newline"));
        assert!(
            is_hex(line, 64),
            "{name}: must hold exactly 64 lowercase hex characters, got {line:?}"
        );
    }
    if seen == 0 {
        pending(
            "pb-cli-release",
            "release/trust-root.sha256 is not committed yet (needs the genesis entry)",
        );
    }
}

// covers: SPEC-REL-3
#[test]
#[ignore = "spec gate"]
fn ci_builds_the_enclave_image_reproducibly() {
    // A workflow that builds the enclave image (EIF) twice from clean and compares PCR0–2.
    let eif: Vec<String> = workflows()
        .into_iter()
        .map(|(_, s)| s.to_lowercase())
        .filter(|s| s.contains("build-enclave") || s.contains("box-eif") || s.contains("nitro-cli"))
        .collect();
    if eif.is_empty() {
        pending(
            "release-pipeline",
            "the reproducible EIF build runs in the release pipeline, not public CI",
        );
    }
    assert!(
        eif.iter().any(|s| s.contains("pcr0")
            && s.contains("pcr1")
            && s.contains("pcr2")
            && (s.contains("twice") || s.contains("reproducib"))),
        "an EIF workflow builds twice and compares PCR0–2"
    );
}

// covers: SPEC-REL-41, SPEC-REL-40
#[test]
#[ignore = "spec gate"]
fn the_committed_build_manifest_fixture_is_a_build_manifest() {
    // ci-repro's reproducible-build manifest (F§46.3) is read as outside JSON (F§1: from_slice_checked)
    // into the one shared type, pb_formats::releaselog::BuildManifest. If it doesn't parse into that
    // type, that is a finding for ci-repro and pb-formats, never a reason to read it as another type.
    // The fixture sits outside ci/images/box-eif on purpose: that directory feeds the image fingerprint.
    const FIXTURE: &str = "ci/testdata/box-eif-build-prod.json";
    let Ok(bytes) = std::fs::read(repo().join(FIXTURE)) else {
        pending(
            "ci-repro",
            "ci/testdata/box-eif-build-prod.json lands with ci-repro's CI merge request (after contracts-v0.28)",
        );
    };
    let m: pb_formats::releaselog::BuildManifest =
        pb_formats::canonical::from_slice_checked(&bytes).unwrap_or_else(|e| {
            panic!("{FIXTURE} is not a pb_formats::releaselog::BuildManifest (F§46.3): {e}")
        });
    // The field set, exactly (the type refuses unknown and missing fields; this names any difference).
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    let keys = |x: &serde_json::Value| -> Vec<String> {
        let mut k: Vec<String> = x
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        k.sort();
        k
    };
    let want = |ks: &[&str]| -> Vec<String> {
        let mut k: Vec<String> = ks.iter().map(|s| s.to_string()).collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&v),
        want(&[
            "v",
            "image",
            "log",
            "commit",
            "trust_root_sha256",
            "input_fingerprint",
            "docker_image_id",
            "pcrs",
            "tools",
            "box_config_sha256",
            "rulebook_mode_a_kms_arns"
        ]),
        "{FIXTURE}: BuildManifest's fields (F§46.3, §71.17–71.18)"
    );
    assert_eq!(
        keys(&v["pcrs"]),
        want(&["pcr0", "pcr1", "pcr2"]),
        "{FIXTURE}: pcrs"
    );
    let tools = v["tools"].as_array().expect("tools is a list");
    assert!(!tools.is_empty(), "{FIXTURE}: the build tools are listed");
    for t in tools {
        assert_eq!(
            keys(t),
            want(&["name", "version", "sha256"]),
            "{FIXTURE}: each tool is {{name, version, sha256}}"
        );
    }
    // The values in the shapes the contract fixes.
    assert_eq!(m.v, 1, "{FIXTURE}: v");
    assert_eq!(
        (m.image.as_str(), m.log.as_str()),
        ("box-eif", "prod"),
        "{FIXTURE}: the image and log its name says (<image>-build-<log>.json)"
    );
    assert!(
        is_hex(&m.commit, 40),
        "{FIXTURE}: commit is 40 lowercase hex"
    );
    for (name, h) in [
        ("trust_root_sha256", &m.trust_root_sha256),
        ("input_fingerprint", &m.input_fingerprint),
        ("box_config_sha256", &m.box_config_sha256),
    ]
    .into_iter()
    .chain(m.tools.iter().map(|t| ("a tool's sha256", &t.sha256)))
    {
        assert!(
            is_hex(&h.0, 64),
            "{FIXTURE}: {name} is SHA-256 as 64 lowercase hex (F§1), got {}",
            h.0
        );
    }
    assert!(
        m.docker_image_id
            .strip_prefix("sha256:")
            .is_some_and(|h| is_hex(h, 64)),
        "{FIXTURE}: docker_image_id is sha256:<64 lowercase hex> (F§46.4), got {}",
        m.docker_image_id
    );
    for (name, pcr) in [
        ("pcr0", &m.pcrs.pcr0),
        ("pcr1", &m.pcrs.pcr1),
        ("pcr2", &m.pcrs.pcr2),
    ] {
        assert!(
            is_hex(pcr, 96),
            "{FIXTURE}: {name} is SHA-384 as 96 lowercase hex (F§1)"
        );
    }
    // F§71.17–71.18: the mode A rule-book key list (oldest first, the last encrypts): non-empty, key
    // ARNs only (never aliases), no duplicates. The fixture comes from ci-repro's fake build
    // (scripts/test-image-inputs.sh, placeholder inputs), so it is checked for shape and validity only:
    // box_config_sha256 = SHA-256 of release/box-config.<log>.json is enforced where real manifests are
    // made (build.sh at HEAD, test-image-inputs.sh, CI's double build), not here.
    assert_eq!(
        pb_formats::releaselog::check_mode_a_kms_arns(&m.rulebook_mode_a_kms_arns, None),
        Ok(()),
        "{FIXTURE}: rulebook_mode_a_kms_arns {:?}",
        m.rulebook_mode_a_kms_arns
    );
    let names: Vec<&str> = m.tools.iter().map(|t| t.name.as_str()).collect();
    assert!(
        names.windows(2).all(|w| w[0] < w[1]),
        "{FIXTURE}: tools sorted by name, each once: {names:?}"
    );
}

// covers: SPEC-REL-5
#[test]
#[ignore = "spec gate"]
fn ci_writes_a_sigstore_slsa_build_record() {
    let all: String = workflows()
        .into_iter()
        .map(|(_, s)| s.to_lowercase())
        .collect::<Vec<_>>()
        .join("\n");
    if !(all.contains("sigstore")
        || all.contains("slsa")
        || all.contains("attest-build-provenance"))
    {
        pending("ci-repro", "no Sigstore / SLSA 3 build record in CI yet");
    }
    assert!(
        all.contains("id-token: write"),
        "keyless Sigstore signing needs an OIDC token, not a stored secret"
    );
}

// covers: SPEC-BOX-28
#[test]
#[ignore = "spec gate"]
fn the_committed_aws_nitro_root_matches_the_published_fingerprint() {
    // F§28.5: AWS_NitroEnclaves_Root-G1, SHA-256 of the DER certificate.
    const PIN: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
    let candidates: Vec<PathBuf> = files(&repo())
        .into_iter()
        .filter(|p| {
            let n = p
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            n.contains("nitro") && n.contains("root") && !n.ends_with(".rs") && !n.ends_with(".md")
        })
        .collect();
    if candidates.is_empty() {
        pending(
            "box-attestation-seal",
            "the AWS Nitro Enclaves root pin is not committed",
        );
    }
    for p in candidates {
        let bytes = std::fs::read(&p).expect("read pin");
        // The pin may be committed as DER, as PEM, or as its hex fingerprint.
        let text = String::from_utf8_lossy(&bytes);
        let der = if text.contains("-----BEGIN CERTIFICATE-----") {
            let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .expect("PEM body")
        } else {
            bytes.clone()
        };
        let fingerprint = pb_formats::Hash32::of(&der).0;
        assert!(
            fingerprint == PIN || text.trim() == PIN,
            "{}: AWS root pin must be {PIN}, got {fingerprint}",
            p.display()
        );
    }
}

// covers: SPEC-TST-7
#[test]
#[ignore = "spec gate"]
fn committed_vectors_hold_public_values_only() {
    // F§61.8: no vector file holds a private key, seed or secret, not even a test one; test keys are
    // derived at test time from a fixed label. Scans every JSON key in pb-formats' vectors.
    fn secret_shaped(v: &serde_json::Value, path: &str, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    let lk = k.to_ascii_lowercase();
                    // A label that test values are derived from (TST-7), e.g. "padding_secret_label":
                    // "padding-secret", is not a secret: a string under 43 characters can't hold the
                    // 32 bytes of any real key or seed.
                    let label = lk.ends_with("_label") && x.as_str().is_some_and(|s| s.len() < 43);
                    if !label
                        && ["seed", "secret", "private_key", "privkey", "signing_key"]
                            .iter()
                            .any(|w| lk.contains(w))
                    {
                        out.push(format!("{path}.{k}"));
                    }
                    secret_shaped(x, &format!("{path}.{k}"), out);
                }
            }
            serde_json::Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    secret_shaped(x, &format!("{path}[{i}]"), out);
                }
            }
            _ => {}
        }
    }
    // Every crate's vectors/ folder (pb-formats, box-records, ...).
    let vector_dirs: Vec<PathBuf> = std::fs::read_dir(repo().join("crates"))
        .unwrap()
        .flatten()
        .map(|e| e.path().join("vectors"))
        .filter(|p| p.is_dir())
        .collect();
    assert!(!vector_dirs.is_empty(), "no vectors folders found");
    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    for p in vector_dirs
        .iter()
        .flat_map(|d| files(d))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
    {
        let text = std::fs::read_to_string(&p).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("{}: not JSON, so it can't be checked: {e}", p.display()));
        let mut out = Vec::new();
        secret_shaped(&v, "", &mut out);
        if !out.is_empty() {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            found.push((name, out));
        }
    }
    assert!(
        found.is_empty(),
        "secret-shaped fields in committed vectors: {found:?}"
    );
}

/// Whether `text` may hold a PEM private key. Each `-----BEGIN ` header is judged on its own (a stray
/// or truncated header never hides a later block). With its END marker later in the file, a private-key
/// block's body runs to the next `-----`: anything but bare base64 (a `{placeholder}`, a constant between
/// string pieces, `Proc-Type` headers, base64url) counts as a possible key, and bare base64 counts from
/// 32 decoded bytes (no real private key is shorter), so a placeholder such as `AQID` is not a key.
/// Without an END marker, a header counts as truncated armour unless it is a string literal closing
/// right on the header with no 43+ base64 run after it (a parser's negative case such as
/// b"-----BEGIN PRIVATE KEY-----"). Source strings may use `\n` / `\r` escapes.
///
/// Blind spot: a
/// header-only literal whose body follows only in separately built strings (`String::from(..) + ..`,
/// raw strings, different YAML keys, a constant) with no END for that label anywhere in the file; like
/// every scanner, it also misses bare base64 or armour assembled from variables. `*.pem` / `*.key` are
/// gitignored.
fn holds_a_private_key(text: &str) -> bool {
    use base64::Engine;
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        rest = after;
        let Some(label_end) = after.find("-----") else {
            return false; // no dashes left, so no later header either
        };
        let label = &after[..label_end];
        if !label.contains("PRIVATE KEY")
            || !label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
        {
            continue;
        }
        let body_and_more = &after[label_end + 5..];
        // Without its own END marker anywhere after it, a header counts as truncated key armour, with
        // one exception: a string literal that closes right on the header (a parser's negative case
        // such as b"-----BEGIN PRIVATE KEY-----") with no key-sized base64 run (43+ characters, 32+
        // bytes) after it. Everything else (a body on the next lines, indented or wrapped short, inside
        // a string literal, in literal pieces, with Proc-Type / Version headers, base64url, JSON escapes)
        // is flagged.
        if !body_and_more.contains(&format!("-----END {label}-----")) {
            let after_literal: String = body_and_more
                .get(1..)
                .unwrap_or("")
                .replace("\\r", "")
                .replace("\\n", "")
                .chars()
                .skip_while(|c| {
                    c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | '+' | '\\')
                })
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                .collect();
            if body_and_more.starts_with(['"', '\'']) && after_literal.len() < 43 {
                continue;
            }
            return true;
        }
        let Some(body_end) = body_and_more.find("-----") else {
            return true;
        };
        let body: String = body_and_more[..body_end]
            .replace("\\r", "")
            .replace("\\n", "")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        {
            return true; // not a bare base64 literal: may be a key
        }
        let len = base64::engine::general_purpose::STANDARD
            .decode(&body)
            .map(|b| b.len())
            .unwrap_or(body.len() * 3 / 4);
        if len >= 32 {
            return true;
        }
        rest = &body_and_more[body_end..];
    }
    false
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn private_key_detection_ignores_placeholders_and_misses_nothing() {
    // A PKCS#8 Ed25519 key is 48 bytes of DER (64 base64 characters). Built here from the fixed DER prefix and an
    // all-zero seed, so no key literal sits in source; the detector gets the same bytes.
    let k = {
        use base64::Engine;
        let mut der = hex::decode("302e020100300506032b657004220420").expect("DER prefix");
        der.extend([0u8; 32]);
        base64::engine::general_purpose::STANDARD.encode(der)
    };
    assert_eq!(k.len(), 64);
    let real = format!("-----BEGIN PRIVATE KEY-----\n{k}\n-----END PRIVATE KEY-----\n");
    let placeholder = "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----";
    let escaped = |s: &str| format!("\"{}\"", s.replace('\n', "\\n"));
    let cases: Vec<(&str, String, bool)> = vec![
        ("placeholder (box-aws reads.rs)", escaped(placeholder), false),
        ("certificate only", "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----".into(), false),
        ("real Ed25519 PKCS#8", real.clone(), true),
        ("real, \\n escapes", escaped(&real), true),
        ("real, CRLF", real.replace('\n', "\r\n"), true),
        ("real, \\r\\n escapes", format!("\"{}\"", real.replace('\n', "\\r\\n")), true),
        ("placeholder then real", format!("{placeholder}\n{real}"), true),
        (
            "concat! of literal lines",
            format!(
                "concat!(\"-----BEGIN PRIVATE KEY-----\\n\",\n    \"{}\\n\",\n    \"{}\\n\",\n    \"-----END PRIVATE KEY-----\\n\")",
                &k[..32],
                &k[32..]
            ),
            true,
        ),
        (
            "encrypted RSA with Proc-Type",
            format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,3F17F5316E2BAC89\n\n{k}\n-----END RSA PRIVATE KEY-----\n"),
            true,
        ),
        (
            "a bare \"-----BEGIN \" string, then a real key",
            format!("first.strip_prefix(\"-----BEGIN \")\nconst KEY: &str = {};", escaped(&real)),
            true,
        ),
        (
            "a truncated certificate, then a real key, then a valid certificate",
            format!("pem(\"-----BEGIN CERTIFICATE-----\\nAQID\\n\");\n{real}\npem(\"-----BEGIN CERTIFICATE-----\\nAQID\\n-----END CERTIFICATE-----\");"),
            true,
        ),
        (
            "format! armour around a constant body",
            "let pem = format!(\"-----BEGIN PRIVATE KEY-----\\n{KEY_B64}\\n-----END PRIVATE KEY-----\\n\");".into(),
            true,
        ),
        (
            "concat! armour around a constant body",
            "concat!(\"-----BEGIN PRIVATE KEY-----\\n\", KEY_B64, \"\\n-----END PRIVATE KEY-----\")".into(),
            true,
        ),
        (
            "PGP private key block",
            format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{k}{k}\n-----END PGP PRIVATE KEY BLOCK-----\n"),
            true,
        ),
        (
            "raw 32-byte seed in base64url",
            "-----BEGIN PRIVATE KEY-----\n_-_-_-_-_-_-_-_-_-_-AAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----".into(),
            true,
        ),
        (
            "a real PRIVATE KEY with header and base64 but no END",
            format!("-----BEGIN PRIVATE KEY-----\n{k}\n"),
            true,
        ),
        (
            "format! armour whose END line is built from a label",
            "let pem = format!(\"-----BEGIN PRIVATE KEY-----\\n{KEY_B64}\\n-----END {label}-----\");".into(),
            true,
        ),
        (
            "a truncated key (no END marker)",
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{k}\n"),
            true,
        ),
        // Required for the relaxation: a real key with no END, a key split across
        // indented lines, header + base64 inside a Rust string literal (flag); header-only junk (pass).
        (
            "a key split across indented lines, no END",
            format!("-----BEGIN PRIVATE KEY-----\n    {}\n    {}\n", &k[..32], &k[32..]),
            true,
        ),
        (
            "a key split across indented lines, with END",
            format!("    -----BEGIN PRIVATE KEY-----\n    {}\n    {}\n    -----END PRIVATE KEY-----\n", &k[..32], &k[32..]),
            true,
        ),
        (
            "header + base64 inside a Rust string literal, no END",
            format!("const K: &str = \"-----BEGIN PRIVATE KEY-----\\n{k}\\n\";"),
            true,
        ),
        (
            "header + base64 split over string-literal pieces, no END",
            format!("concat!(\"-----BEGIN PRIVATE KEY-----\\n\",\n    \"{}\\n\",\n    \"{}\\n\")", &k[..32], &k[32..]),
            true,
        ),
        (
            "the header as its own literal, body in the next one, no END",
            format!("concat!(\"-----BEGIN PRIVATE KEY-----\", \"\\n{k}\\n\")"),
            true,
        ),
        // Shapes qa-lead found a looser rule missing (all without END).
        (
            "a Rust string with \\n\\ line continuation, no END",
            format!("\"-----BEGIN PRIVATE KEY-----\\n\\\n    {}\\n\\\n    {}\\n\"", &k[..32], &k[32..]),
            true,
        ),
        (
            "Proc-Type encrypted RSA, no END",
            format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,3F17F5316E2BAC89\n\n{k}\n"),
            true,
        ),
        (
            "PGP with a Version header, no END",
            format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n{k}{k}\n"),
            true,
        ),
        (
            "short wrapped lines, no END",
            format!("-----BEGIN PRIVATE KEY-----\n{}\n{}\n{}\n", &k[..20], &k[20..40], &k[40..]),
            true,
        ),
        (
            "base64url body, no END",
            "-----BEGIN PRIVATE KEY-----\n_-_-_-_-_-_-_-_-_-_-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n".into(),
            true,
        ),
        (
            "JSON with \\/ escapes, no END",
            format!("{{\"key\": \"-----BEGIN PRIVATE KEY-----\\n{}\\/{}\\n\"}}", &k[..32], &k[32..]),
            true,
        ),
        (
            "a header-only string followed by ordinary words",
            "\"-----BEGIN PRIVATE KEY-----\" is only a header and nothing else follows it here".into(),
            false,
        ),
        (
            "a single-quoted header-only shell check (tests/enroll/renew-chain.sh)",
            "head -1 \"$T/tls.key\" | grep -qx -- '-----BEGIN PRIVATE KEY-----' \\\n  && echo ok".into(),
            false,
        ),
        (
            "a single-quoted header followed by a key, no END",
            format!("echo '-----BEGIN PRIVATE KEY-----\n{k}\n'"),
            true,
        ),
        (
            "a header-only negative case (box-ex-core ports.rs)",
            "let junk = b\"-----BEGIN PRIVATE KEY-----\".to_vec();".into(),
            false,
        ),
        (
            "a header-only negative case, then a real key",
            format!("let junk = b\"-----BEGIN PRIVATE KEY-----\".to_vec();\n{real}"),
            true,
        ),
    ];
    for (name, text, want) in cases {
        let got = text.contains("PRIVATE KEY") && holds_a_private_key(&text);
        assert_eq!(got, want, "{name}");
    }
}
