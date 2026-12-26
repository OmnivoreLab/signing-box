//! SPEC-PK-26, SPEC-PK-2: a live recovery code is never stored. The box's identity writes (box-rulebook `Env`, the
//! store and ledger path box-main wires) run over the in-memory S3 stand-in and ledger; then EVERY object the store
//! holds and EVERY ledger record is read back and searched for the code, as typed and normalised
//! (`keys_passkeys::normalize_recovery_code`). The live harness cannot read the box's signing bucket (spec-tests' S3
//! credentials reach only their own guard bucket), so this is where the "stored" half of those rules is proven; the
//! spec suite's `passkeys::live_recovery_code_is_never_stored` keeps the over-the-API half.
//!
//! A registration carries only `recovery_code_hash`, so after it the code appears nowhere. A recovery sends the old
//! code once; it is then spent and, by SPEC-PK-26, stored only inside that transition's proof
//! (`proof.request.recovery_code` of the new seq), while the NEW code (only its hash was sent) appears nowhere.

use box_rulebook::envelope::EnvelopeCipher;
use box_rulebook::records::head_of;
use box_rulebook::testing::*;
use box_rulebook::{Env, RuleBooks};
use keys_passkeys::normalize_recovery_code;
use pb_formats::canonical::canonical_hash;
use pb_formats::identity::{IdentityProof, IdentityRecordFile, RecoveryCode, RecoveryRequest};
use pb_formats::time::TrustedNow;
use std::collections::BTreeSet;

const HOST: &str = "keys.example.org";
const NOW: i64 = 1_796_600_000_000;
/// Codes in the format the keys page shows (26 Crockford base32 characters in groups of 5), typed in upper case
/// with spaces the way a user may enter them; the box compares the normalised form.
const CODE: &str = "7K2M9-Q4X8V C3T6N-P1W5R-H0JZB-E";
const NEW_CODE: &str = "aaaaa-bbbbb-ccccc-ddddd-eeeee-f";

// Test code may construct trusted time (allowed on this helper only).
#[allow(clippy::disallowed_methods)]
fn tn(ms: i64) -> TrustedNow {
    TrustedNow::from_trusted_clock(u64::try_from(ms).unwrap())
}

/// The forms of `code` that must not appear: as typed, lower-cased, and normalised (no spaces or `-`).
fn needles(code: &str) -> Vec<String> {
    let n = normalize_recovery_code(code);
    assert_eq!(n.len(), 26, "a 26-character code");
    vec![code.to_lowercase(), n]
}

/// Every stored object (key, lower-cased text) and every ledger record (as JSON, lower-cased).
fn everything_written(store: &MemStore<'_>, ledger: &MemLedger<'_>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for key in store.keys() {
        let bytes = store.read(&key).unwrap_or_default();
        out.push((key, String::from_utf8_lossy(&bytes).to_lowercase()));
    }
    for (n, (_, _, body, _)) in ledger.written.lock().unwrap().iter().enumerate() {
        out.push((
            format!("ledger record {n}"),
            serde_json::to_string(body).unwrap().to_lowercase(),
        ));
    }
    out
}

fn holding<'a>(written: &'a [(String, String)], code: &str) -> Vec<&'a str> {
    let needles = needles(code);
    written
        .iter()
        .filter(|(_, text)| needles.iter().any(|n| text.contains(n.as_str())))
        .map(|(where_, _)| where_.as_str())
        .collect()
}

#[test]
fn live_recovery_code_is_never_stored() {
    let clock = Clock::new(NOW);
    let store = MemStore::new(&clock);
    let kms = FakeKms::default();
    let verifier = FakeVerifier::new(BTreeSet::from([HOST.to_string()]));
    let ledger = MemLedger::new(&clock);
    let switches = FakeSwitches::new(&clock);
    let box_keys = FakeBoxKeys::default();
    let rb = RuleBooks::new(
        Env::new(
            &store,
            EnvelopeCipher::new(&kms),
            &verifier,
            &box_keys,
            &ledger,
            &ledger,
            &switches,
            BTreeSet::from([HOST.to_string()]),
        )
        .unwrap(),
    );

    // A registration with a recovery code: the box gets only the code's hash.
    let cred = passkey(1);
    let first = first_identity(&cred, HOST, CODE, clock.now());
    let identity = first.record.identity.clone();
    let accepted = accepted_for(
        first.record.cause.clone(),
        identity.clone(),
        "registration",
        head_of(&first),
    );
    block_on(rb.env().create_identity(
        &FakeIdentityWrite {
            file: first.clone(),
            accepted,
        },
        tn(NOW),
    ))
    .expect("registration written");
    let written = everything_written(&store, &ledger);
    let seq1 = format!("identities/{}/000000000001.json", identity.0);
    assert!(
        written.iter().any(|(k, _)| *k == seq1),
        "the identity record was stored and read back: {:?}",
        written.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    assert!(
        written.iter().any(|(k, _)| k.starts_with("ledger record")),
        "the audit record was written and read back"
    );
    assert!(
        written
            .iter()
            .all(|(_, t)| !t.contains("recovery_code\":\"")),
        "no stored object carries a recovery_code field after a registration"
    );
    assert_eq!(
        holding(&written, CODE),
        Vec::<&str>::new(),
        "the live recovery code (as typed or normalised) is in no stored object or audit record"
    );

    // A recovery with that code: it is spent, and stored only in the new record's proof; the new code is nowhere.
    let newc = passkey(9);
    let reg = fake_registration(
        &newc,
        HOST,
        recovery_code_hash(NEW_CODE),
        Some(identity.clone()),
    );
    let req = RecoveryRequest {
        v: 1,
        identity: identity.clone(),
        recovery_code: RecoveryCode(CODE.into()),
        new_registration: reg.clone(),
    };
    let mut spent = req.clone();
    spent.recovery_code = RecoveryCode(String::new());
    let mut rec = first.record.clone();
    rec.seq = 2;
    rec.prev_hash = Some(canonical_hash(&first.record).unwrap());
    rec.credentials = vec![newc.clone()];
    rec.cause = canonical_hash(&spent).unwrap();
    rec.recovery_code_hash = reg.recovery_code_hash.clone();
    rec.at = clock.now();
    let second = IdentityRecordFile {
        box_signature: None,
        record: rec,
        proof: IdentityProof::Recovery { request: req },
    };
    let accepted = accepted_for(
        second.record.cause.clone(),
        identity.clone(),
        "identity",
        head_of(&second),
    );
    block_on(rb.env().append_identity(
        &FakeIdentityWrite {
            file: second,
            accepted,
        },
        tn(NOW),
    ))
    .expect("recovery written");
    let written = everything_written(&store, &ledger);
    assert_eq!(
        holding(&written, NEW_CODE),
        Vec::<&str>::new(),
        "the new live code is in no stored object or audit record"
    );
    let seq2 = format!("identities/{}/000000000002.json", identity.0);
    assert_eq!(
        holding(&written, CODE),
        vec![seq2.as_str()],
        "the spent code is stored only in the recovery transition's own record file"
    );
    // ... and inside that file only as the proof's request code (the scanner sees it there: it is not blind).
    let mut file: serde_json::Value = serde_json::from_slice(&store.read(&seq2).unwrap()).unwrap();
    assert_eq!(file["proof"]["request"]["recovery_code"], CODE);
    file["proof"]["request"]["recovery_code"] = "".into();
    let rest = serde_json::to_string(&file).unwrap().to_lowercase();
    for n in needles(CODE) {
        assert!(
            !rest.contains(&n),
            "the spent code outside the proof's request"
        );
    }
    // The audit records never name a code at all.
    for body in ledger.bodies() {
        let text = serde_json::to_string(&body).unwrap();
        assert!(!text.contains("recovery_code\""), "{text}");
    }
}
