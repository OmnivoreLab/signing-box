//! FORMATS 41: pb-ledger refuses records with a field name that looks like a secret (its
//! `SecretName` filter, pb-ledger event/event.go). Every field name in every record kind the box
//! writes must pass it, or the ledger could never store that record (and the action would fail).
//! The word lists below are copied from event.go; keep them in sync.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::keys::KeyVerification;
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{Decision, KmsOp, RecordHead, StopReason};
use pb_formats::{Decimal, Exchange, Hash32, FORMAT_VERSION};
use std::collections::BTreeSet;
use std::sync::Arc;

/// A rule-book KMS key ARN (FORMATS 71.14).
const RB_ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const SECRET_WORDS: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "passphrases",
    "passcode",
    "passcodes",
    "secret",
    "secrets",
    "token",
    "tokens",
    "otp",
    "totp",
    "mnemonic",
    "mnemonics",
    "seed",
    "seeds",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "authorization",
    "pin",
    "apikey",
    "apikeys",
    "privkey",
    "privkeys",
    "privatekey",
    "privatekeys",
    "jwt",
    "jwts",
    "bearer",
];

const SECRET_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("private", "key"),
    ("priv", "key"),
    ("secret", "key"),
    ("access", "key"),
    ("signing", "key"),
    ("master", "key"),
    ("encryption", "key"),
    ("auth", "code"),
    ("verification", "code"),
    ("recovery", "code"),
    ("reset", "code"),
    ("login", "code"),
    ("one", "time"),
    ("client", "secret"),
    ("session", "id"),
    ("api", "keys"),
    ("private", "keys"),
    ("secret", "keys"),
    ("access", "keys"),
    ("signing", "keys"),
    ("master", "keys"),
    ("encryption", "keys"),
    ("auth", "codes"),
    ("verification", "codes"),
    ("recovery", "codes"),
    ("reset", "codes"),
    ("login", "codes"),
    ("client", "secrets"),
    ("session", "ids"),
];

/// Port of event.go `splitWords`: split on `_ - . space` and on case changes, lower-cased.
fn split_words(s: &str) -> Vec<String> {
    let rs: Vec<char> = s.chars().collect();
    let mut words = Vec::new();
    let mut cur: Vec<char> = Vec::new();
    let flush = |cur: &mut Vec<char>, words: &mut Vec<String>| {
        if !cur.is_empty() {
            words.push(cur.iter().collect::<String>().to_lowercase());
            cur.clear();
        }
    };
    for (i, &r) in rs.iter().enumerate() {
        if matches!(r, '_' | '-' | '.' | ' ') {
            flush(&mut cur, &mut words);
        } else if r.is_uppercase()
            && !cur.is_empty()
            && (cur.last().is_some_and(|c| c.is_lowercase())
                || rs.get(i + 1).is_some_and(|c| c.is_lowercase()))
        {
            flush(&mut cur, &mut words);
            cur.push(r);
        } else {
            cur.push(r);
        }
    }
    flush(&mut cur, &mut words);
    words
}

/// Port of event.go `SecretName`.
fn secret_name(name: &str) -> bool {
    let words = split_words(name);
    words.iter().enumerate().any(|(i, w)| {
        SECRET_WORDS.contains(&w.as_str())
            || (i > 0 && SECRET_PAIRS.contains(&(words[i - 1].as_str(), w.as_str())))
    })
}

fn collect_keys(v: &serde_json::Value, out: &mut BTreeSet<String>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, child) in map {
                out.insert(k.clone());
                collect_keys(child, out);
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|i| collect_keys(i, out)),
        _ => {}
    }
}

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

#[test]
fn the_ported_filter_matches_pb_ledger_examples() {
    // From event.go's doc comment and the FORMATS 41 case.
    assert!(secret_name("apiKey") && secret_name("api_key") && secret_name("API-KEY"));
    assert!(secret_name("api_key_id"));
    assert!(!secret_name("key_id") && !secret_name("footprint"));
    assert!(!secret_name("exchange_key_id"));
}

#[test]
fn formats_41_no_box_record_field_name_trips_the_ledger_secret_filter() {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&[7u8; 32]).unwrap(),
        "a".repeat(96),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    let order = OrderRequest {
        v: FORMAT_VERSION,
        request_id: "pb-1".into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 1,
        exchange: Exchange::Okx,
        symbol: "BTC-USDT".into(),
        side: Side::Buy,
        order_type: OrderType::Limit,
        qty: Decimal("1".into()),
        price: Some(Decimal("1".into())),
        leverage: Some(Decimal("1".into())),
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: None,
    };
    let kv = KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: vec!["203.0.113.7".into()],
        checked_at: 1,
    };
    let head = RecordHead {
        chain: "key".into(),
        id: h("k"),
        seq: 1,
    };
    // One record of every kind, with every optional field set.
    block_on(r.startup(1, Some((B64u::encode(&[1u8; 16]), 3)), true)).unwrap();
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        "11111111-2222-3333-4444-555555555555",
        "00112233445566778899aabbccddeeff",
        Some("pb-1"),
        Some(h("tenant")),
        Some(h("id")),
    ))
    .unwrap();
    for d in [
        Decision::Approved {
            notional_usd: Decimal("1".into()),
        },
        Decision::Sent {
            exchange_order_id: "e".into(),
        },
        Decision::Refused {
            refusal: RefusalReason::ExchangeRejected { code: "1".into() },
        },
        Decision::Refused {
            refusal: RefusalReason::Malformed { detail: "x".into() },
        },
    ] {
        block_on(r.order_decision(&order, Some(h("id")), 1, d)).unwrap();
    }
    block_on(r.balance(h("key"), "USDT", Decimal("1".into()), Some(h("tenant")))).unwrap();
    block_on(r.key_check(h("key"), kv, "XBAPIKEY-A", 1, Some(h("id")))).unwrap();
    block_on(r.statement_accepted(
        h("s"),
        h("id"),
        "connect_key",
        Some(h("tenant")),
        Some(head.clone()),
    ))
    .unwrap();
    block_on(r.statement_backfilled(h("s2"), h("id"), "connect_key", None, head.clone())).unwrap();
    block_on(r.enforcing_version(h("tenant"), 1, h("rb"), RB_ARN.into())).unwrap();
    block_on(r.tenant_stopped(h("tenant"), StopReason::Gap, 1, LogSeq(1))).unwrap();
    let claim = block_on(r.intake_started(h("st3"), h("id"))).unwrap();
    block_on(r.intake_create_key(
        Some("arn:aws:kms:eu-central-1:111122223333:key/EXAMPLE"),
        "11111111-2222-3333-4444-555555555555",
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
    block_on(r.chain_stopped(head, StopReason::Rollback, LogSeq(1), Some(h("id")))).unwrap();

    let mut names = BTreeSet::new();
    for (record, _) in ledger.records() {
        collect_keys(&serde_json::to_value(&record).unwrap(), &mut names);
    }
    assert!(
        names.contains("exchange_key_id")
            && names.contains("prev_verified")
            && names.contains("log_seq")
    );
    assert!(names.contains("statement_hash") && names.contains("symbol"));
    assert!(names.contains("kms_key_arn"), "v0.26 field");
    let flagged: Vec<&String> = names.iter().filter(|n| secret_name(n)).collect();
    assert!(
        flagged.is_empty(),
        "field names the ledger would refuse: {flagged:?}"
    );
}
