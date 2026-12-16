//! A live recovery code never reaches a log line or an alarm: no print/panic/log macro, alarm or
//! `log_unavailable` call in the box or the door names the code, a recovery request, or a serde
//! serialisation (`RecoveryCode`'s serde form is the raw code; its Debug is redacted, and it has
//! no Display). Source scan over every crate on the /v1/recovery path.

use std::path::{Path, PathBuf};

const SINKS: &[&str] = &[
    "println!(",
    "eprintln!(",
    "print!(",
    "eprint!(",
    "panic!(",
    "unreachable!(",
    "todo!(",
    "tracing::",
    "log::",
    ".alarm(",
    "log_unavailable(",
];

/// What a sink's arguments must never contain.
fn leaks(args: &str) -> Option<&'static str> {
    let args = args.replace("recovery_code_hash", "");
    [
        "recovery_code",
        "RecoveryCode",
        "RecoveryRequest",
        "serde_json::to_",
    ]
    .into_iter()
    .find(|bad| args.contains(bad))
}

/// The text of `s` (which starts just after an opening parenthesis) up to its matching close.
fn balanced(s: &str) -> &str {
    let mut depth = 1usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &s[..i];
                }
            }
            _ => {}
        }
    }
    s
}

/// Every sink call in `src` whose arguments leak: (line, sink, what).
fn findings(src: &str) -> Vec<(usize, &'static str, &'static str)> {
    let mut out = Vec::new();
    for sink in SINKS {
        for (at, _) in src.match_indices(sink) {
            let rest = &src[at + sink.len()..];
            // `tracing::` / `log::` sinks: arguments start at the macro's own parenthesis.
            let rest = match rest.find('(') {
                Some(p) if !sink.ends_with('(') => &rest[p + 1..],
                _ => rest,
            };
            if let Some(what) = leaks(balanced(rest)) {
                out.push((src[..at].lines().count(), *sink, what));
            }
        }
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn the_scanner_finds_a_leak() {
    // Negatives that must be caught, or the real scan below proves nothing.
    for bad in [
        "eprintln!(\"{:?}\", req.recovery_code.0);",
        "self.alarms.alarm(\"x\", &format!(\"{}\", serde_json::to_string(&req).unwrap()));",
        "tracing::warn!(code = %req.recovery_code.0, \"x\");",
        "log_unavailable(\"x\", &RecoveryCode(s));",
    ] {
        assert!(!findings(bad).is_empty(), "missed: {bad}");
    }
    assert!(findings("eprintln!(\"{}\", rec.recovery_code_hash);").is_empty());
}

#[test]
fn no_log_or_alarm_line_names_the_recovery_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for d in [
        "crates/box-main/src",
        "crates/keys-passkeys/src",
        "crates/box-rulebook/src",
        "crates/box-records/src",
        "crates/pb-formats/src",
        "door/src",
    ] {
        rust_files(&root.join(d), &mut files);
    }
    assert!(files.len() > 20, "scanned only {} files", files.len());
    let mut bad = Vec::new();
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        for (line, sink, what) in findings(&src) {
            bad.push(format!("{}:{line} {sink} names {what}", f.display()));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn recovery_code_has_no_display() {
    let src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../pb-formats/src/identity.rs"),
    )
    .unwrap();
    assert!(!src.contains("Display for RecoveryCode"));
    assert!(src.contains("f.write_str(\"RecoveryCode(<redacted>)\")"));
}
