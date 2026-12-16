//! FORMATS l.538: `release/ledger-root-key.<env>.json` holds the canonical bytes of `LedgerRootKeyPin` followed by
//! exactly one `\n`. Readers strip exactly one `\n` and require the rest to equal the canonical bytes; a missing
//! newline, two newlines, CRLF, extra spaces or reordered keys are refused. This test holds every committed pin to
//! that rule, so a non-canonical pin can't be committed, and proves the rule refuses each of those forms.
//! `release/ledger-anchor.<env>.json` (`LedgerAnchorPin`, FORMATS l.544, §71.25) follows the same file rule, and
//! names the same ledger log as that environment's root-key pin.

use std::path::PathBuf;

use pb_formats::canonical::canonical_bytes;
use pb_formats::ledger::{LedgerAnchorPin, LedgerRootKeyPin};
use serde::{de::DeserializeOwned, Serialize};

/// The rule, as every reader applies it.
fn pin_file_ok(bytes: &[u8]) -> Result<LedgerRootKeyPin, String> {
    pin_bytes_ok(bytes)
}

/// The same rule for any pin type.
fn pin_bytes_ok<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, String> {
    let body = bytes.strip_suffix(b"\n").ok_or("no trailing newline")?;
    if body.ends_with(b"\n") || body.ends_with(b"\r") {
        return Err("more than one trailing newline, or CRLF".into());
    }
    let pin: T = serde_json::from_slice(body).map_err(|e| format!("not the pin type: {e}"))?;
    let canon = canonical_bytes(&pin).map_err(|e| format!("not canonicalisable: {e:?}"))?;
    if canon != body {
        return Err("bytes are not the canonical form".into());
    }
    Ok(pin)
}

fn pin_files() -> Vec<PathBuf> {
    files_with_prefix("ledger-root-key.")
}

fn files_with_prefix(prefix: &str) -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../release");
    let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("release/")
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with(prefix) && n.ends_with(".json")
        })
        .collect();
    v.sort();
    v
}

#[test]
fn every_committed_ledger_root_key_pin_is_canonical_with_exactly_one_newline() {
    let files = pin_files();
    let names: Vec<String> = files
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    // The pins in use today; a new environment adds its file and is checked the same way.
    for want in ["ledger-root-key.dev.json", "ledger-root-key.staging.json"] {
        assert!(
            names.iter().any(|n| n == want),
            "{want} missing from release/: {names:?}"
        );
    }
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        if let Err(e) = pin_file_ok(&bytes) {
            panic!("{}: {e}", f.display());
        }
    }
}

#[test]
fn non_canonical_pin_bytes_are_refused() {
    let real = std::fs::read(&pin_files()[0]).unwrap();
    let body = real.strip_suffix(b"\n").unwrap().to_vec();
    pin_file_ok(&real).expect("anchor: the real pin passes");

    let mut two = real.clone();
    two.push(b'\n');
    let mut crlf = body.clone();
    crlf.extend_from_slice(b"\r\n");
    let mut spaced = b"{ ".to_vec();
    spaced.extend_from_slice(&body[1..]);
    spaced.push(b'\n');
    // The same object with its top-level keys in reverse order.
    let v: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&body).unwrap();
    let mut keys: Vec<&String> = v.keys().collect();
    keys.sort();
    keys.reverse();
    let fields: Vec<String> = keys
        .iter()
        .map(|k| {
            format!(
                "{}:{}",
                serde_json::to_string(k).unwrap(),
                serde_json::to_string(&v[*k]).unwrap()
            )
        })
        .collect();
    let reordered = format!("{{{}}}\n", fields.join(","));
    assert!(
        reordered.as_bytes() != real.as_slice(),
        "the reorder must change the bytes"
    );

    for (name, bytes) in [
        ("no newline", body.clone()),
        ("two newlines", two),
        ("CRLF", crlf),
        ("extra space", spaced),
        ("reordered keys", reordered.into_bytes()),
    ] {
        assert!(pin_file_ok(&bytes).is_err(), "{name} must be refused");
    }
}

#[test]
fn every_committed_ledger_anchor_pin_is_canonical_and_names_its_roots_log() {
    let files = files_with_prefix("ledger-anchor.");
    let names: Vec<String> = files
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n == "ledger-anchor.staging.json"),
        "ledger-anchor.staging.json missing from release/: {names:?}"
    );
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        let pin: LedgerAnchorPin =
            pin_bytes_ok(&bytes).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        // §71.25: the first deployment starts at epoch 1, from_epoch strictly increases, no contract twice.
        assert_eq!(
            pin.deployments.first().map(|d| d.from_epoch),
            Some(1),
            "{}",
            f.display()
        );
        for w in pin.deployments.windows(2) {
            assert!(
                w[1].from_epoch > w[0].from_epoch,
                "{}: from_epoch must increase",
                f.display()
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        assert!(
            pin.deployments
                .iter()
                .all(|d| seen.insert(d.contract.clone())),
            "{}: a contract twice",
            f.display()
        );
        // ledger.rs AnchorDeployment: chain_id is one of the documented chains, contract is 0x + EIP-55.
        for d in &pin.deployments {
            assert!(
                [31337, 80002, 137].contains(&d.chain_id),
                "{}: chain_id {} is not 31337, 80002 or 137",
                f.display(),
                d.chain_id
            );
            assert_eq!(
                eip55(&d.contract).as_deref(),
                Some(d.contract.as_str()),
                "{}: {} is not a 0x-prefixed EIP-55 address",
                f.display(),
                d.contract
            );
        }
        // The same ledger log as the environment's root-key pin.
        let env = f
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace("ledger-anchor.", "")
            .replace(".json", "");
        let root_file = f.with_file_name(format!("ledger-root-key.{env}.json"));
        let root: LedgerRootKeyPin = pin_bytes_ok(&std::fs::read(&root_file).unwrap()).unwrap();
        assert_eq!(
            pin.log_id,
            root.log_id,
            "{}: log_id differs from {}",
            f.display(),
            root_file.display()
        );
    }
}

#[test]
fn non_canonical_anchor_pin_bytes_are_refused() {
    let real = std::fs::read(&files_with_prefix("ledger-anchor.")[0]).unwrap();
    let body = real.strip_suffix(b"\n").unwrap().to_vec();
    pin_bytes_ok::<LedgerAnchorPin>(&real).expect("anchor: the real pin passes");
    let mut two = real.clone();
    two.push(b'\n');
    let mut crlf = body.clone();
    crlf.extend_from_slice(b"\r\n");
    let mut spaced = b"{ ".to_vec();
    spaced.extend_from_slice(&body[1..]);
    spaced.push(b'\n');
    let extra = String::from_utf8(real.clone())
        .unwrap()
        .replace("\"v\":1", "\"v\":1,\"extra\":0");
    for (name, bytes) in [
        ("no newline", body.clone()),
        ("two newlines", two),
        ("CRLF", crlf),
        ("extra space", spaced),
        ("unknown field", extra.into_bytes()),
    ] {
        assert!(
            pin_bytes_ok::<LedgerAnchorPin>(&bytes).is_err(),
            "{name} must be refused"
        );
    }
}

/// Keccak-256 (the pre-SHA-3 padding Ethereum uses), in the test so no hash crate joins the lock file.
fn keccak256(msg: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808A,
        0x8000000080008000,
        0x000000000000808B,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008A,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000A,
        0x000000008000808B,
        0x800000000000008B,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800A,
        0x800000008000000A,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    fn f1600(a: &mut [u64; 25]) {
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[x + 5 * y] ^= d;
                }
            }
            let mut t = a[1];
            for i in 0..24 {
                let j = PI[i];
                let next = a[j];
                a[j] = t.rotate_left(RHO[i]);
                t = next;
            }
            for y in 0..5 {
                let row = [
                    a[5 * y],
                    a[5 * y + 1],
                    a[5 * y + 2],
                    a[5 * y + 3],
                    a[5 * y + 4],
                ];
                for x in 0..5 {
                    a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            a[0] ^= rc;
        }
    }
    const RATE: usize = 136;
    let mut padded = msg.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    *padded.last_mut().unwrap() |= 0x80;
    let mut st = [0u64; 25];
    for block in padded.chunks(RATE) {
        for (i, lane) in block.chunks(8).enumerate() {
            st[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
        }
        f1600(&mut st);
    }
    let mut out = [0u8; 32];
    for (i, lane) in st.iter().take(4).enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// The EIP-55 form of a 0x + 40-hex address, or None if it isn't one.
fn eip55(addr: &str) -> Option<String> {
    let hex = addr.strip_prefix("0x")?;
    if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    let h = keccak256(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = (h[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
        out.push(if ch.is_ascii_alphabetic() && nibble >= 8 {
            ch.to_ascii_uppercase()
        } else {
            ch
        });
    }
    Some(out)
}

#[test]
fn keccak256_and_eip55_match_their_published_vectors() {
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex(keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    // EIP-55's own examples.
    for a in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ] {
        assert_eq!(eip55(a).as_deref(), Some(a), "{a}");
    }
    // One letter's case flipped, all lower case, too short, not hex: none is a valid EIP-55 address.
    assert_ne!(
        eip55("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed").as_deref(),
        Some("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    );
    assert_ne!(
        eip55("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").as_deref(),
        Some("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
    );
    assert_eq!(eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeA"), None);
    assert_eq!(eip55("0xZaAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), None);
}
