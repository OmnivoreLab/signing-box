//! Order limits (S:Rule books; F§13.12, §14.7, §35.5, §40, §52.8–52.9, §56, §61.4–61.9; box-limits).
//! In-process port wired to the box-limits crate (`check`, `rebuild`, `AccountIndex`, `band`,
//! `PageVerifier`, `Switches`): a thin translation of the test's types, so the limit rules are checked against the
//! real crate before the whole box runs in the stack.

use pb_formats::api::BoxOrdersResponse;
use pb_formats::order::{OrderRequest, RefusalReason};
use pb_formats::record::{BoxRecord, Decision};
use pb_formats::rulebook::RuleBook;
use pb_formats::{Decimal, Hash32, KeyRef, TenantId, UnixMillis};
use std::collections::BTreeMap;

pub struct Input<'a> {
    pub rulebook: &'a RuleBook,
    pub order: &'a OrderRequest,
    /// The adapter's single reference price (F§56.6): mark for derivatives, last trade for spot.
    pub reference_price: &'a Decimal,
    /// The adapter's USD notional for the order at the counted price: qty × the **upper** band edge
    /// for both sides (F§61.5) on linear instruments, the contract's USD amount on inverse ones.
    pub notional_usd: &'a Decimal,
    /// Turnover already counted today (UTC day) for the order's account, in USD. box-limits reads
    /// turnover only from the account's rebuilt index (F§40.4, §71.5), so the port rebuilds the order's
    /// account from one empty last page and records this amount as one approval decided at `now`
    /// (`AccountIndex::apply`, what box-main does after each approval). Zero adds nothing.
    pub turnover_today_usd: &'a Decimal,
    /// Trusted now, taken after the request arrived (F§47).
    pub now: UnixMillis,
}

/// box-limits' decision for one order: Ok = may be approved with `notional_usd`. Switch state has no history here
/// (`box_limits::NoHistory`: `off_at` is always false, so F§71.7 never applies through this port). Exact decimals:
/// anything that would need rounding is `Malformed` (F§56.1); the turnover check is
/// `notional <= cap - turnover` (F§61.6); `leverage = None` is 1× (F§56.3); reduce-only orders are
/// exempt from the daily-turnover cap only (F§56.4); supported-category symbols only (F§61.7). The band
/// is box-limits' own `band_for` (the adapter prices the notional on it); nothing is switched off.
#[track_caller]
pub fn check(input: &Input) -> Result<(), RefusalReason> {
    let o = input.order;
    let account = Account {
        tenant: o.tenant.clone(),
        key_ref: o.key_ref.clone(),
    };
    let mut index = rebuild_as_verified(&account, &[], &[], input.now)?;
    let turnover = box_limits::exact::parse("turnover_today_usd", input.turnover_today_usd)?;
    if turnover.is_sign_negative() && !turnover.is_zero() {
        // No index can hold a negative turnover; the old API refused one as Malformed, so does the port.
        return Err(RefusalReason::Malformed {
            detail: "turnover below zero".into(),
        });
    }
    if !turnover.is_zero() {
        index.apply(
            &crate::fixtures::uuid_v7(input.now, "turnover so far"),
            box_limits::IndexEntry {
                decision: Decision::Approved {
                    notional_usd: input.turnover_today_usd.clone(),
                },
                order_hash: Hash32::of(b"turnover so far"),
                rulebook_version: input.rulebook.version,
                symbol: o.symbol.clone(),
            },
            "turnover so far",
            input.now,
        )?;
    }
    let band = box_limits::band_for(input.rulebook, o, input.reference_price)?;
    box_limits::check(&box_limits::Input {
        rulebook: input.rulebook,
        order: o,
        reference_price: input.reference_price,
        band: &band,
        notional_usd: input.notional_usd,
        index: &index,
        switches: Some(&box_limits::NoHistory(|_: &str| false)),
        now: input.now,
    })
    .map(|_approved_notional| ())
}

/// One account: a tenant's attached key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub tenant: TenantId,
    pub key_ref: KeyRef,
}

/// Today's turnover (UTC 00:00–24:00 at `now`) for `account` from the box's own `order_decision`
/// records (F§14.7, §13.12): `approved` notional minus requests later recorded as `refused`, each
/// `request_id` counted once. The records count as verified, each signed by its own `box_pcr0`, and
/// nothing is switched off.
#[track_caller]
pub fn turnover_today(records: &[BoxRecord], account: &Account, now: UnixMillis) -> Decimal {
    let sum = rebuild_as_verified(account, records, &[], now)
        .and_then(|idx| idx.turnover_today(now, &box_limits::NoHistory(|_: &str| false)))
        .unwrap_or_else(|r| panic!("box-limits refused the records: {r:?}"));
    box_limits::exact::render(sum)
}

/// box-limits' real `rebuild` (what box-main calls) over records the caller already verified: one
/// last page, a verifier that hands the page's records back as they are with each record's own
/// `box_pcr0` as its signer, and no exchange orders. Not box-limits' `harness` feature: nothing
/// harness-only is compiled into a workspace build.
fn rebuild_as_verified(
    account: &Account,
    records: &[BoxRecord],
    switched_off: &[String],
    now: UnixMillis,
) -> Result<box_limits::AccountIndex, RefusalReason> {
    struct AsVerified;
    impl box_limits::PageVerifier for AsVerified {
        type Verified = Box<BoxRecord>;
        type Snapshot = ();
        fn snapshot(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn verify(
            &mut self,
            _: &(),
            page: &BoxOrdersResponse,
        ) -> Result<Vec<Box<BoxRecord>>, String> {
            Ok(page
                .records
                .iter()
                .map(|o| Box::new(o.record.clone()))
                .collect())
        }
        fn unchanged(&self, _: &()) -> bool {
            true
        }
        fn signer_pcr0(&self, record: &Box<BoxRecord>) -> String {
            record.box_pcr0.clone()
        }
    }
    let page = BoxOrdersResponse {
        v: 1,
        signers: vec![],
        // Each record arrives on its own UTC day (F§71.7: the ledger keeps arrival only to the day).
        records: records
            .iter()
            .map(|r| pb_formats::api::OrderRecord {
                record: r.clone(),
                arrived_day_ms: r.at - r.at.rem_euclid(86_400_000),
            })
            .collect(),
        next_cursor: None,
    };
    box_limits::rebuild(
        &mut AsVerified,
        &to_account(account),
        &[Ok(page)],
        &[],
        &box_limits::NoHistory(|pcr0: &str| switched_off.iter().any(|p| p == pcr0)),
        now,
    )
}

fn to_account(a: &Account) -> box_limits::Account {
    box_limits::Account {
        tenant: a.tenant.clone(),
        key_ref: a.key_ref.clone(),
    }
}

/// One page of `POST /v1/box-orders/query` as box-limits receives it through box-records' ledger port:
/// the ledger's response, or why it could not be read.
pub type Page = Result<BoxOrdersResponse, String>;

/// box-limits' verification port (F§56.2, §61.9, §67.12), as box-limits defines it. box-main wires
/// box-records' verifier into it (`sut::ledger_port`); box-limits itself does no cryptography and no
/// I/O. Snapshots are opaque numbers here.
pub trait PageVerifier {
    /// One freshness snapshot, taken before the first page and held across every page of the read
    /// (F§61.9). Err = the release log isn't fresh.
    fn snapshot(&mut self) -> Result<u64, String>;
    /// Every record of `page`, verified under `snapshot`, in order; any failure fails the page.
    fn verify(&mut self, snapshot: u64, page: &BoxOrdersResponse)
        -> Result<Vec<BoxRecord>, String>;
    /// After the last page: the snapshot is still current. If not, the read starts over.
    fn unchanged(&self, snapshot: u64) -> bool;
    /// PCR0 of the box version whose verified key signed `record`: what switched-off status is asked
    /// about, at each use (F§67.12).
    fn signer_pcr0(&self, record: &BoxRecord) -> String;
}

/// An order the exchange reports for the account (its own history), by client order id.
#[derive(Clone, Debug)]
pub struct ExchangeOrder {
    pub client_order_id: String,
}

/// One `request_id` in the rebuilt index (F§40.3): the decision a repeat is answered with, with the
/// order hash a retry must match (409 `RequestIdConflict` otherwise, F§40.1) and the rule-book version.
#[derive(Clone, Debug, PartialEq)]
pub struct IndexEntry {
    pub decision: Decision,
    pub order_hash: Hash32,
    pub rulebook_version: u64,
    /// The instrument, for `order_status` on approved-but-unresolved entries (F§52.6).
    pub symbol: String,
}

/// What box-limits rebuilt for an account before its first order in a boot (F§40.3), read with the
/// box versions switched off at the time of the rebuild. `index` is box-limits' own index, for
/// questions asked later under another switch state (F§67.12).
#[derive(Clone, Debug, PartialEq)]
pub struct AccountIndex {
    pub turnover_today_usd: Decimal,
    /// Every request_id in the window (00:00 UTC yesterday onwards, F§40.2), today's and yesterday's.
    pub requests: BTreeMap<String, IndexEntry>,
    pub index: box_limits::AccountIndex,
}

impl AccountIndex {
    /// Today's turnover at `now` with the versions in `switched_off` (PCR0s) switched off now.
    pub fn turnover_at(
        &self,
        now: UnixMillis,
        switched_off: &[String],
    ) -> Result<Decimal, RefusalReason> {
        let off = box_limits::NoHistory(|pcr0: &str| switched_off.iter().any(|p| p == pcr0));
        Ok(box_limits::exact::render(
            self.index.turnover_today(now, &off)?,
        ))
    }
}

/// Rebuilds `account`'s index from every page of the ledger query, verified through `verifier`
/// under one snapshot, and cross-checks the exchange's box-tagged orders (F§13.12, §40.3–40.4,
/// §61.4, §61.9), with the box versions whose PCR0 is in `switched_off` switched off now (F§67.12).
/// A missing or failed page, a page the verifier refuses, a snapshot that changed during the read,
/// or a box-tagged exchange order without a record → `TurnoverNotYetCounted`.
#[track_caller]
pub fn rebuild_account(
    verifier: &mut dyn PageVerifier,
    account: &Account,
    pages: &[Page],
    exchange_orders: &[ExchangeOrder],
    switched_off: &[String],
    now: UnixMillis,
) -> Result<AccountIndex, RefusalReason> {
    /// box-limits' verifier port, delegating to the test's own.
    struct Port<'a>(&'a mut dyn PageVerifier);
    impl box_limits::PageVerifier for Port<'_> {
        type Verified = Box<BoxRecord>;
        type Snapshot = u64;
        fn snapshot(&mut self) -> Result<u64, String> {
            self.0.snapshot()
        }
        fn verify(
            &mut self,
            snapshot: &u64,
            page: &BoxOrdersResponse,
        ) -> Result<Vec<Box<BoxRecord>>, String> {
            Ok(self
                .0
                .verify(*snapshot, page)?
                .into_iter()
                .map(Box::new)
                .collect())
        }
        fn unchanged(&self, snapshot: &u64) -> bool {
            self.0.unchanged(*snapshot)
        }
        fn signer_pcr0(&self, record: &Box<BoxRecord>) -> String {
            self.0.signer_pcr0(record)
        }
    }
    let orders: Vec<box_limits::ExchangeOrder> = exchange_orders
        .iter()
        .map(|o| box_limits::ExchangeOrder {
            client_order_id: o.client_order_id.clone(),
        })
        .collect();
    let off = box_limits::NoHistory(|pcr0: &str| switched_off.iter().any(|p| p == pcr0));
    let index = box_limits::rebuild(
        &mut Port(verifier),
        &to_account(account),
        pages,
        &orders,
        &off,
        now,
    )?;
    let requests = index
        .request_ids()
        .filter_map(|id| {
            index.get(id, &off).map(|e| {
                (
                    id.clone(),
                    IndexEntry {
                        decision: e.decision,
                        order_hash: e.order_hash,
                        rulebook_version: e.rulebook_version,
                        symbol: e.symbol,
                    },
                )
            })
        })
        .collect();
    Ok(AccountIndex {
        turnover_today_usd: box_limits::exact::render(index.turnover_today(now, &off)?),
        requests,
        index,
    })
}

/// The band around the adapter's reference (F§35.5, §56.6), exact and inclusive.
#[derive(Clone, Debug, PartialEq)]
pub struct Band {
    pub lower: Decimal,
    pub upper: Decimal,
}

/// box-limits' band for `reference` and `price_band_bps`: reference × (1 ∓ bps/10 000), exact; a
/// non-positive reference or one that would need rounding is `Malformed` (F§56.1).
#[track_caller]
pub fn band(reference: &Decimal, price_band_bps: u32) -> Result<Band, RefusalReason> {
    let b = box_limits::band(
        box_limits::exact::parse("reference", reference)?,
        price_band_bps,
    )?;
    Ok(Band {
        lower: box_limits::exact::render(b.lower),
        upper: box_limits::exact::render(b.upper),
    })
}

fn to_band(b: &Band) -> Result<box_limits::Band, RefusalReason> {
    Ok(box_limits::Band {
        lower: box_limits::exact::parse("band.lower", &b.lower)?,
        upper: box_limits::exact::parse("band.upper", &b.upper)?,
    })
}

/// The limit a market order is sent with (F§57.5): its side's band edge rounded to `tick` inside the
/// band (buy: the upper edge down; sell: the lower edge up). A band narrower than a tick is `Malformed`.
#[track_caller]
pub fn market_limit_price(
    band: &Band,
    side: pb_formats::order::Side,
    tick: &Decimal,
) -> Result<Decimal, RefusalReason> {
    let t = box_limits::exact::parse("tick", tick)?;
    Ok(box_limits::exact::render(
        to_band(band)?.market_limit_price(side, t)?,
    ))
}

/// The price the adapter computes the counted notional at, for every order whichever side (F§61.5):
/// the upper edge rounded to `tick` away from the reference (up), an upper bound on any fill.
#[track_caller]
pub fn counted_price(band: &Band, tick: &Decimal) -> Result<Decimal, RefusalReason> {
    let t = box_limits::exact::parse("tick", tick)?;
    Ok(box_limits::exact::render(to_band(band)?.counted_price(t)?))
}
