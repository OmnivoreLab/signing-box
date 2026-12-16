//! An entry one key signed and this build cannot read: the box stops new orders until an entry two keys
//! signed applies. Driven through the follower, over a signed log.

mod common;

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use box_freshness::*;
use common::{Obj, VectorStore};
use pb_formats::canonical::canonical_bytes;
use pb_formats::order::RefusalReason;
use pb_formats::releaselog::*;
use pb_formats::{B64u, Exchange, Hash32};
use std::collections::BTreeMap;

const T0: i64 = 1_796_600_000_000;
const DAY: i64 = 86_400_000;
const KEYS: [(&str, Role); 5] = [
    ("engineer-1", Role::Engineer),
    ("engineer-2", Role::Engineer),
    ("manager-1", Role::Manager),
    ("manager-2", Role::Manager),
    ("staging-runner", Role::StagingRunner),
];

struct Log {
    keys: Vec<PqdsaKeyPair>,
    store: VectorStore,
    root: Hash32,
    seq: u64,
    prev: Option<Hash32>,
}

impl Log {
    /// A key set, then a box release activated after 14 days.
    fn new(pcr0: &str) -> Self {
        let keys: Vec<PqdsaKeyPair> = KEYS
            .iter()
            .map(|_| PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap())
            .collect();
        let members: Vec<KeySetMember> = KEYS
            .iter()
            .zip(&keys)
            .map(|((id, role), k)| KeySetMember {
                id: (*id).into(),
                role: *role,
                alg: SigAlg::MlDsa65,
                public_key: B64u::encode(k.public_key().as_ref()),
            })
            .collect();
        let mut l = Log {
            keys,
            store: VectorStore {
                now: Some(T0 + 40 * DAY),
                objects: BTreeMap::new(),
            },
            root: Hash32::of(b""),
            seq: 0,
            prev: None,
        };
        let managers = ["manager-1", "manager-2"];
        l.put(
            serde_json::json!({"kind": "key_set", "set_version": 1, "members": members}),
            &managers,
            T0,
            true,
        );
        l.root = l.prev.clone().unwrap();
        let h = Hash32::of(b"x");
        l.put(
            serde_json::json!({"kind": "release", "component": "box", "version": "1",
                "commit": "1".repeat(40), "source_sha256": h,
                "images": [{"name": "box", "digest": format!("sha256:{}", h.0), "inputs_sha256": h}],
                "pcrs": {"pcr0": pcr0, "pcr1": pcr0, "pcr2": pcr0}, "build_record": null,
                "box_config_sha256": h,
                "box_main": {"sha256": h, "arch": "aarch64-unknown-linux-gnu", "inputs_sha256": h,
                    "features": ["nitro"]}}),
            &["engineer-1", "engineer-2"],
            T0,
            true,
        );
        l.put(
            serde_json::json!({"kind": "staging_passed", "release_seq": 2, "report_sha256": h}),
            &["staging-runner"],
            T0 + DAY,
            true,
        );
        l.put(
            serde_json::json!({"kind": "activation", "release_seq": 2, "pcr0": pcr0, "fast_lane": false,
                "reason": null}),
            &managers,
            T0 + 15 * DAY,
            true,
        );
        l
    }

    /// Stores the next entry at the next key. `counts`: this build reads it, so the next one chains onto it.
    fn put(&mut self, body: serde_json::Value, signers: &[&str], at: i64, counts: bool) -> Hash32 {
        let mut e = serde_json::json!({"v": 1, "log_id": Hash32::of(b"unsettled"), "seq": self.seq + 1,
            "prev_hash": self.prev, "created_at": at, "body": body, "signatures": []});
        let msg = canonical_bytes(&e).unwrap();
        let sigs: Vec<EntrySignature> = signers
            .iter()
            .map(|id| {
                let k = &self.keys[KEYS.iter().position(|(k, _)| k == id).unwrap()];
                let mut b = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
                let n = k.sign(&msg, &mut b).unwrap();
                EntrySignature {
                    signer: (*id).into(),
                    alg: SigAlg::MlDsa65,
                    sig: B64u::encode(&b[..n]),
                }
            })
            .collect();
        e["signatures"] = serde_json::to_value(sigs).unwrap();
        let bytes = canonical_bytes(&e).unwrap();
        let hash = Hash32::of(&bytes);
        if counts {
            self.seq += 1;
            self.prev = Some(hash.clone());
        }
        let k = self.store.objects.len() + 1;
        self.store.objects.insert(
            format!("entries/{k:012}.json"),
            Obj {
                versions: vec![bytes],
                delete_marker: false,
                fetchable: true,
                checksum: "ok".into(),
                stored_at: at,
            },
        );
        hash
    }
}

fn unreadable() -> serde_json::Value {
    serde_json::json!({"kind": "off_switch", "scope": {"kind": "all"}, "reason_code": "x", "a_later_field": 1})
}

fn revoke(id: &str) -> serde_json::Value {
    serde_json::json!({"kind": "server_revoke", "server_id": id})
}

fn void(stored: Hash32) -> serde_json::Value {
    serde_json::json!({"kind": "void_entry", "stored_sha256": stored, "reason": "a stolen key"})
}

#[tokio::test]
async fn an_unreadable_entry_of_one_key_stops_orders_until_two_keys_void_it() {
    let pcr0 = "5a".repeat(48);
    let mut log = Log::new(&pcr0);
    let (t, k, o) = (Hash32::of(b"t"), Hash32::of(b"k"), Hash32::of(b"o"));
    let order = OrderScope {
        tenant: &t,
        accept_fast_lane: false,
        exchange: Exchange::Bybit,
        key_ref: &k,
        owner_identity: &o,
        own_pcr0: &pcr0,
    };
    let f = ReleaseLogFollower::new(log.root.clone());
    let refused = |r: Result<(), Refusal>, when: &str| {
        let e = r.expect_err(when);
        assert_eq!(e.reason(), RefusalReason::S3Unavailable, "{when}");
    };
    assert_eq!(f.check_order(&log.store, &order).await, Ok(()));

    // Unsigned junk stops nothing.
    log.put(unreadable(), &[], T0 + 20 * DAY, false);
    assert_eq!(f.check_order(&log.store, &order).await, Ok(()));

    // One key: new orders stop, the follower is not fresh, and nothing that needs a fresh view answers.
    let bad = log.put(unreadable(), &["engineer-1"], T0 + 20 * DAY, false);
    refused(f.check_order(&log.store, &order).await, "one key");
    assert!(!f.is_fresh());
    assert_eq!(f.refresh_now(&log.store).await, None);
    assert!(f.pcr0_allow_list().is_none());
    // A box that starts now does not start as fresh either.
    let boot = ReleaseLogFollower::new(log.root.clone());
    assert!(matches!(
        boot.refresh(&log.store).await,
        RefreshState::Paused(_)
    ));
    // Reading again changes nothing.
    refused(f.check_order(&log.store, &order).await, "read again");

    // The same key cannot clear it, even with an entry that applies.
    log.put(revoke("a"), &["engineer-1"], T0 + 21 * DAY, true);
    refused(
        f.check_order(&log.store, &order).await,
        "a readable entry of one key",
    );

    // Two keys can, but only by naming it.
    log.put(
        revoke("b"),
        &["engineer-1", "engineer-2"],
        T0 + 22 * DAY,
        true,
    );
    refused(
        f.check_order(&log.store, &order).await,
        "two keys, about something else",
    );
    log.put(
        void(bad),
        &["engineer-1", "engineer-2"],
        T0 + 22 * DAY,
        true,
    );
    assert_eq!(f.check_order(&log.store, &order).await, Ok(()));
    assert!(f.is_fresh());
    let boot = ReleaseLogFollower::new(log.root.clone());
    assert_eq!(
        boot.refresh(&log.store).await,
        RefreshState::Fresh { head_seq: 7 }
    );
}
