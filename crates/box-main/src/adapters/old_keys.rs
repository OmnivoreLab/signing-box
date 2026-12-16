//! Keys connected before connect statements named an exchange server. Nothing is written for them: at each use, the
//! server comes from the measured config (`old_keys`) and from what the key's signed chain proves, under the conditions in
//! `box_ex_core::host`. Nothing is taken from a request.

use std::sync::Arc;

use box_ex_core::host::{server_of_old_key, OldKeyServer, OldKeys};
use box_freshness::follower::ReleaseLogFollower;
use box_rulebook::records::Stored;
use pb_formats::keys::KeyRecord;
use pb_formats::{TenantId, UnixMillis};
use pb_releaselog::Activation;

use super::intake::{KeyRecords, StoreError};

/// What the release log says, as last read. `None` while it is not read to its end.
pub trait OldBoxes: Send + Sync {
    /// Whether the box version `pcr0` was the one in force at `at`: activated, not switched off, and no other version
    /// activated since.
    fn in_force(&self, pcr0: &str, at: UnixMillis) -> Option<bool>;
}

impl OldBoxes for ReleaseLogFollower {
    fn in_force(&self, pcr0: &str, at: UnixMillis) -> Option<bool> {
        let log = self.report()?;
        Some(log.box_file_counts(pcr0, at) && newest_at(&log.activations, at) == Some(pcr0))
    }
}

/// The version of the last activation stored by `at`. An older version that was never switched off stops counting here
/// as soon as a newer one is activated.
fn newest_at(activations: &[Activation], at: UnixMillis) -> Option<&str> {
    activations
        .iter()
        .filter(|a| a.stored_at <= at)
        .max_by_key(|a| (a.stored_at, a.seq))
        .map(|a| a.pcr0.as_str())
}

/// The pinned block with the release log.
pub struct OldKeyRule {
    pinned: Option<OldKeys>,
    log: Arc<dyn OldBoxes>,
}

impl OldKeyRule {
    pub fn new(pinned: Option<OldKeys>, log: Arc<dyn OldBoxes>) -> Self {
        OldKeyRule { pinned, log }
    }

    pub fn from_deps(deps: &super::BoxDeps) -> Self {
        Self::new(deps.config.old_keys.clone(), deps.release_log.clone())
    }

    /// The server an older version used `key` at for `tenant`. `key` is its newest verified record, read before this
    /// call: a statement that lands in between is newer than every pinned version's time and gives `None`.
    pub async fn server<N: KeyRecords>(
        &self,
        records: &N,
        key: &KeyRecord,
        tenant: &TenantId,
    ) -> Result<Option<OldKeyServer>, StoreError> {
        let Some(old) = &self.pinned else {
            return Ok(None);
        };
        // A key that names its server is never read twice.
        if key.exchange_host.is_some() || key.host_tenant.is_some() {
            return Ok(None);
        }
        let Some(at) = records.last_statement_at(&key.key_ref).await? else {
            return Ok(None);
        };
        Ok(server_of_old_key(key, tenant, old, |pcr0| {
            self.log.in_force(pcr0, at) == Some(true)
        }))
    }
}

/// S3's time of the newest record in a verified key chain that a signed statement caused. Only a box check brings a new
/// verification; every statement clears it or carries it unchanged (box-rulebook's `check_key_transition`).
pub(crate) fn last_statement_at(chain: &[Stored<KeyRecord>]) -> Option<UnixMillis> {
    let mut previous: Option<&KeyRecord> = None;
    let mut at: Option<UnixMillis> = None;
    for s in chain {
        let checked = previous.is_some_and(|p| {
            s.record.verification.is_some() && s.record.verification != p.verification
        });
        if !checked {
            at = at.max(Some(s.last_modified));
        }
        previous = Some(&s.record);
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_ex_core::host::OldServer;
    use pb_formats::keys::KeyVerification;
    use pb_formats::{Exchange, Hash32, KeyRef};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The older version ran from 100 until 200.
    struct Log(bool);
    impl OldBoxes for Log {
        fn in_force(&self, pcr0: &str, at: UnixMillis) -> Option<bool> {
            self.0
                .then_some(pcr0 == "a".repeat(96) && (100..200).contains(&at))
        }
    }

    struct Chain(Result<Option<UnixMillis>, StoreError>, AtomicUsize);
    impl KeyRecords for Chain {
        async fn newest(&self, _: &KeyRef) -> Result<Option<KeyRecord>, StoreError> {
            Ok(None)
        }
        async fn last_statement_at(&self, _: &KeyRef) -> Result<Option<UnixMillis>, StoreError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.clone()
        }
    }

    fn record() -> KeyRecord {
        serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/key-record.without-host.json"
        ))
        .unwrap()
    }

    fn pinned(pcr0: &str) -> Option<OldKeys> {
        Some(OldKeys {
            boxes: vec![pcr0.repeat(96)],
            servers: vec![OldServer {
                exchange: Exchange::Bybit,
                host: "api.bybit.example".into(),
            }],
        })
    }

    #[tokio::test]
    async fn only_a_statement_stored_under_a_pinned_version_counts() {
        let key = record();
        let fund = key.tenant.clone().unwrap();
        for (why, block, log, at, ok) in [
            ("under it", pinned("a"), true, Some(100), true),
            ("before it", pinned("a"), true, Some(99), false),
            ("after it", pinned("a"), true, Some(200), false),
            ("another version", pinned("b"), true, Some(100), false),
            ("time not known", pinned("a"), true, None, false),
            ("log not read", pinned("a"), false, Some(100), false),
            ("nothing pinned", None, true, Some(100), false),
        ] {
            let rule = OldKeyRule::new(block, Arc::new(Log(log)));
            let chain = Chain(Ok(at), AtomicUsize::new(0));
            let got = rule.server(&chain, &key, &fund).await.unwrap();
            assert_eq!(got.is_some(), ok, "{why}");
            // Through the shared handle too: it must not fall back to the trait's default.
            let got = rule.server(&Arc::new(chain), &key, &fund).await.unwrap();
            assert_eq!(got.is_some(), ok, "{why}, shared");
        }
        let rule = OldKeyRule::new(pinned("a"), Arc::new(Log(true)));
        let down = Chain(
            Err(StoreError::Unavailable("down".into())),
            AtomicUsize::new(0),
        );
        assert!(rule.server(&down, &key, &fund).await.is_err());
    }

    #[tokio::test]
    async fn a_key_that_names_its_server_is_never_an_old_key() {
        let mut key = record();
        let fund = key.tenant.clone().unwrap();
        key.exchange_host = Some("api.bybit.example".into());
        key.host_tenant = Some(Hash32::of(b"other"));
        let rule = OldKeyRule::new(pinned("a"), Arc::new(Log(true)));
        let chain = Chain(Ok(Some(100)), AtomicUsize::new(0));
        assert_eq!(rule.server(&chain, &key, &fund).await.unwrap(), None);
        assert_eq!(chain.1.load(Ordering::SeqCst), 0, "no second read");
    }

    /// The older version is never switched off, yet stops counting at the newer one's activation.
    #[test]
    fn only_the_newest_activation_is_in_force() {
        let activation = |seq, pcr0: &str, stored_at| Activation {
            seq,
            release_seq: seq - 3,
            pcr0: pcr0.into(),
            pcrs: pb_formats::releaselog::Pcrs {
                pcr0: pcr0.into(),
                pcr1: "1".into(),
                pcr2: "2".into(),
            },
            fast_lane: false,
            stored_at,
        };
        let log = [
            activation(16, "old", 100),
            activation(24, "old", 150),
            activation(28, "new", 200),
            activation(32, "same time", 200),
        ];
        for (at, want) in [
            (99, None),
            (100, Some("old")),
            (199, Some("old")),
            (200, Some("same time")),
            (9_999, Some("same time")),
        ] {
            assert_eq!(newest_at(&log, at), want, "{at}");
        }
        assert_eq!(newest_at(&[], 100), None);
    }

    #[test]
    fn a_box_check_is_not_a_statement_and_a_later_attach_is() {
        let at = |checked: Option<i64>, last_modified| {
            let mut record = record();
            record.verification = checked.map(|checked_at| KeyVerification {
                trade_only: true,
                withdrawals_disabled: true,
                ip_restricted: Some(true),
                ip_locked_to: vec![],
                checked_at,
                source_ip_refused: false,
            });
            Stored {
                record,
                last_modified,
            }
        };
        // Connected, checked, attached (the check is carried), checked again, attached elsewhere.
        let mut chain = vec![at(None, 10)];
        assert_eq!(last_statement_at(&chain), Some(10));
        chain.push(at(Some(1), 20));
        assert_eq!(last_statement_at(&chain), Some(10));
        chain.push(at(Some(1), 30));
        assert_eq!(last_statement_at(&chain), Some(30));
        chain.push(at(Some(2), 40));
        assert_eq!(last_statement_at(&chain), Some(30));
        chain.push(at(Some(2), 50));
        assert_eq!(last_statement_at(&chain), Some(50));
        // A replacement clears the check.
        chain.push(at(None, 60));
        assert_eq!(last_statement_at(&chain), Some(60));
        assert_eq!(last_statement_at(&[]), None);
    }
}
