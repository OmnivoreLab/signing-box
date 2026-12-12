//! TEST ONLY: writes a release-log listing (the form `pb-enroll plan --listing` reads) signed with the
//! spec suite's fixed TEST keys, for tests/enroll/run.sh. Never for any real log.
//!
//! testlog <label> <op>...   op = enroll:<server_id>:<ip>:<spki_b64u> | revoke:<server_id>
//! Prints {"trust_root": "<hex>", "objects": [...]} on stdout. The same label gives the same log key
//! set, so a later call with more ops extends the same log.

use pb_formats::common::B64u;
use pb_formats::releaselog::EntryBody;
use pb_releaselog::entry_key;
use pb_spec_tests::fixtures::releaselog::{Checksum, KeyRing, LogBuilder};
use pb_spec_tests::fixtures::T0;
use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((label, ops)) = args.split_first() else {
        eprintln!("usage: testlog <label> enroll:<id>:<ip>:<spki_b64u>|revoke:<id> ...");
        std::process::exit(2);
    };
    let mut b = LogBuilder::new(KeyRing::standard(label));
    for (i, op) in ops.iter().enumerate() {
        let at = T0 + 1_000 * (i as i64 + 1);
        // An IPv6 address holds ':', so the key is split off the end.
        if let Some(rest) = op.strip_prefix("enroll:") {
            let (head, key) = rest.rsplit_once(':').expect("enroll:<id>:<ip>:<key>");
            let (id, ip) = head.split_once(':').expect("enroll:<id>:<ip>:<key>");
            b.push(
                EntryBody::ServerEnroll {
                    server_id: id.into(),
                    ip: ip.into(),
                    public_key: B64u(key.into()),
                },
                &["engineer-1", "engineer-2"],
                at,
            );
        } else if let Some(id) = op.strip_prefix("revoke:") {
            b.push(
                EntryBody::ServerRevoke {
                    server_id: id.into(),
                },
                &["engineer-1"],
                at,
            );
        } else {
            eprintln!("unknown op {op}");
            std::process::exit(2);
        }
    }
    let objects: Vec<_> = b
        .objects
        .iter()
        .map(|o| {
            json!({
                "key": entry_key(o.key),
                "s3_stored_at": o.stored_at,
                "versions_b64u": o.versions.iter().map(|v| B64u::encode(v).0).collect::<Vec<_>>(),
                "delete_marker": o.delete_marker,
                "checksum": match o.checksum { Checksum::Ok => "ok", Checksum::Missing => "missing", Checksum::Mismatch => "mismatch" },
                "fetchable": o.fetchable,
            })
        })
        .collect();
    println!(
        "{}",
        json!({"trust_root": b.trust_root().0, "fetched_at": now_ms(), "objects": objects})
    );
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
