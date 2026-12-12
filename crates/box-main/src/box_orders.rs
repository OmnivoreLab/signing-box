//! The ledger half of box-limits' index rebuild (FORMATS §40.3–40.4, §56.2, §64.6, §68.3, §71.7): every page of
//! `POST /v1/box-orders/query` for one account, as box-limits' `rebuild` takes them.
//!
//! - Each request is its own mTLS connection to the ledger ([`crate::startup::LedgerClient`]).
//! - A page is parsed with `from_slice_checked` (§1, §62.1). Its records keep their `arrived_day_ms` untouched, so
//!   box-records' `verify_page` and box-limits see each row exactly as the ledger sent it (§71.7).
//! - No cap on progress (§68.3): pages with records are followed however many there are. An empty or short page
//!   may still name a next cursor (§71.56). A cursor this load already followed fails the load, and so do
//!   more than [`MAX_EMPTY_PAGES`] empty pages in a row (the same rule as keys-intake's pager), so a ledger
//!   can't loop the box on fresh empty cursors.
//! - Any failure ends the list with one `Err`, and box-limits refuses to count from it (never a partial index).

use std::collections::HashSet;

use pb_formats::api::{BoxOrdersQuery, BoxOrdersResponse, HeadOwner};
use pb_formats::{KeyRef, TenantId, UnixMillis, FORMAT_VERSION};

use crate::startup::LedgerClient;

pub const BOX_ORDERS_QUERY: &str = "/v1/box-orders/query";

/// More than this many empty pages in a row fail the load (§71.56); keys-intake's pager uses the same rule.
pub const MAX_EMPTY_PAGES: usize = 32;

/// One account's pages from `since_ms` on (the window start minus 5 minutes, §64.6), in ledger order. All `Ok`, or
/// `Ok`s followed by exactly one `Err` where the load failed.
pub async fn fetch_box_orders<L: LedgerClient>(
    ledger: &L,
    tenant: &TenantId,
    key_ref: &KeyRef,
    since_ms: UnixMillis,
) -> Vec<Result<BoxOrdersResponse, String>> {
    let mut pages = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor = None;
    let mut empty_run = 0usize;
    loop {
        let query = BoxOrdersQuery {
            v: FORMAT_VERSION,
            owner: HeadOwner::Tenant(tenant.clone()),
            key_ref: key_ref.clone(),
            since_ms,
            cursor: cursor.take(),
        };
        let page = match page(ledger, &query).await {
            Ok(p) => p,
            Err(e) => {
                pages.push(Err(e));
                return pages;
            }
        };
        let next = page.next_cursor.clone();
        empty_run = if page.records.is_empty() {
            empty_run + 1
        } else {
            0
        };
        pages.push(Ok(page));
        match next {
            None => return pages,
            // §71.56: empty pages may carry a cursor, but not without end.
            Some(_) if empty_run > MAX_EMPTY_PAGES => {
                pages.push(Err(format!(
                    "more than {MAX_EMPTY_PAGES} empty pages in a row (§71.56)"
                )));
                return pages;
            }
            Some(c) if !seen.insert(c.clone()) => {
                pages.push(Err("the ledger repeated a cursor (§68.3)".into()));
                return pages;
            }
            Some(c) => cursor = Some(c),
        }
    }
}

async fn page<L: LedgerClient>(
    ledger: &L,
    query: &BoxOrdersQuery,
) -> Result<BoxOrdersResponse, String> {
    let body = serde_json::to_vec(query).map_err(|e| format!("encode: {e}"))?;
    match ledger.post(BOX_ORDERS_QUERY, &body).await? {
        (200, bytes) => pb_formats::canonical::from_slice_checked::<BoxOrdersResponse>(&bytes)
            .map_err(|e| format!("malformed box-orders page: {e}")),
        (status, _) => Err(format!("box-orders query answered HTTP {status}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_records::testing::{FixedClock, MemoryLedger};
    use box_records::{RecordKey, Recorder};
    use pb_formats::api::OrderRecord;
    use pb_formats::record::KmsOp;
    use pb_formats::Hash32;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    type Reply = Result<(u16, Vec<u8>), String>;

    /// Scripted ledger: answers in order, and keeps every query it got.
    struct Script {
        replies: Mutex<VecDeque<Reply>>,
        queries: Mutex<Vec<BoxOrdersQuery>>,
    }

    impl Script {
        fn new(replies: Vec<Reply>) -> Self {
            Script {
                replies: Mutex::new(replies.into()),
                queries: Mutex::new(vec![]),
            }
        }
    }

    impl LedgerClient for Script {
        async fn get(&self, _: &str) -> Result<(u16, Vec<u8>), String> {
            panic!("the pager only posts")
        }
        async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
            assert_eq!(path, BOX_ORDERS_QUERY);
            let q: BoxOrdersQuery = serde_json::from_slice(body).unwrap();
            self.queries.lock().unwrap().push(q);
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("no more scripted pages")
        }
    }

    /// Two signed records (the pager doesn't verify; box-records does, later).
    async fn records() -> Vec<OrderRecord> {
        let ledger = Arc::new(MemoryLedger::new());
        let key = RecordKey::from_seed(&[7; 32]).unwrap();
        let rec = Recorder::with_clock(
            key,
            hex::encode([1u8; 48]),
            ledger.clone(),
            FixedClock::at(1_796_671_172_000),
        )
        .unwrap();
        for _ in 0..2 {
            let nonce = box_records::new_client_nonce().unwrap();
            rec.kms_call(
                KmsOp::Decrypt,
                None,
                "aaaaaaaa-2222-3333-4444-555555555555",
                &nonce,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        ledger
            .records()
            .into_iter()
            .map(|(record, _)| OrderRecord {
                record,
                arrived_day_ms: 1_796_601_600_000,
            })
            .collect()
    }

    fn page(records: &[OrderRecord], next: Option<&str>) -> Reply {
        let p = BoxOrdersResponse {
            v: FORMAT_VERSION,
            signers: vec![],
            records: records.to_vec(),
            next_cursor: next.map(Into::into),
        };
        Ok((200, serde_json::to_vec(&p).unwrap()))
    }

    fn ids() -> (TenantId, KeyRef) {
        (Hash32::of(b"tenant"), Hash32::of(b"key"))
    }

    // §40.4 + §71.7: every page, in order, following the cursor; each query names the tenant as owner, the account's
    // key and the window start, and the rows (with their arrival days) come through unchanged.
    #[tokio::test]
    async fn every_page_is_fetched_in_order() {
        let r = records().await;
        let s = Script::new(vec![page(&r[..1], Some("c1")), page(&r[1..], None)]);
        let (t, k) = ids();
        let pages = fetch_box_orders(&s, &t, &k, 1_796_500_000_000).await;
        let got: Vec<OrderRecord> = pages
            .iter()
            .flat_map(|p| p.as_ref().unwrap().records.clone())
            .collect();
        assert_eq!(got, r);
        let q = s.queries.lock().unwrap().clone();
        assert_eq!(q.len(), 2);
        assert_eq!(q[0].cursor, None);
        assert_eq!(q[1].cursor.as_deref(), Some("c1"));
        for q in &q {
            assert_eq!(q.owner, HeadOwner::Tenant(t.clone()));
            assert_eq!(
                (q.key_ref.clone(), q.since_ms),
                (k.clone(), 1_796_500_000_000)
            );
        }
    }

    // §68.3 + §71.56: a repeated cursor (also a loop over several pages), or more than MAX_EMPTY_PAGES empty pages in a row
    // that keep naming fresh cursors, fails the load with one trailing Err; nothing is fetched after it.
    #[tokio::test]
    async fn pages_must_progress() {
        let r = records().await;
        let (t, k) = ids();
        let cases = vec![
            (
                "loop",
                vec![
                    page(&r[..1], Some("a")),
                    page(&r[1..], Some("b")),
                    page(&r[..1], Some("a")),
                ],
            ),
            (
                "endless empty pages",
                (0..=MAX_EMPTY_PAGES)
                    .map(|i| page(&[], Some(&format!("e{i}"))))
                    .collect(),
            ),
        ];
        for (case, replies) in cases {
            let n = replies.len();
            let s = Script::new(replies);
            let pages = fetch_box_orders(&s, &t, &k, 0).await;
            assert_eq!(pages.len(), n + 1, "{case}");
            assert!(pages[..n].iter().all(|p| p.is_ok()), "{case}");
            let e = pages[n].as_ref().unwrap_err();
            assert!(e.contains("§68.3") || e.contains("§71.56"), "{case}");
            assert_eq!(s.queries.lock().unwrap().len(), n, "{case}");
        }
    }

    // §71.56: empty and short pages may name a next cursor; up to MAX_EMPTY_PAGES in a row, then records, then
    // the end: every page is kept and the load succeeds. A page with records resets the empty count.
    #[tokio::test]
    async fn empty_pages_with_a_cursor_are_followed() {
        let r = records().await;
        let (t, k) = ids();
        let mut replies: Vec<Reply> = (0..MAX_EMPTY_PAGES)
            .map(|i| page(&[], Some(&format!("e{i}"))))
            .collect();
        replies.push(page(&r[..1], Some("r")));
        replies.extend((0..MAX_EMPTY_PAGES).map(|i| page(&[], Some(&format!("f{i}")))));
        replies.push(page(&r[1..], None));
        let n = replies.len();
        let s = Script::new(replies);
        let pages = fetch_box_orders(&s, &t, &k, 0).await;
        assert_eq!(pages.len(), n);
        assert!(pages.iter().all(|p| p.is_ok()));
    }

    // §1 / §62.1: a refusal, a transport error or a malformed page ends the list with one Err (box-limits then
    // refuses to count), after the pages that came before it.
    #[tokio::test]
    async fn failures_end_the_list() {
        let r = records().await;
        let (t, k) = ids();
        let mut huge = serde_json::to_value(BoxOrdersResponse {
            v: FORMAT_VERSION,
            signers: vec![],
            records: r.clone(),
            next_cursor: None,
        })
        .unwrap();
        huge["records"][0]["arrived_day_ms"] = serde_json::json!(1u64 << 53);
        for (case, bad) in [
            ("503", Ok((503, vec![]))),
            ("reset", Err("reset".to_string())),
            ("not json", Ok((200, b"{".to_vec()))),
            (
                "out of range",
                Ok((200, serde_json::to_vec(&huge).unwrap())),
            ),
        ] {
            let s = Script::new(vec![page(&r[..1], Some("c1")), bad]);
            let pages = fetch_box_orders(&s, &t, &k, 0).await;
            assert_eq!(pages.len(), 2, "{case}");
            assert!(pages[0].is_ok() && pages[1].is_err(), "{case}: {pages:?}");
        }
    }
}
