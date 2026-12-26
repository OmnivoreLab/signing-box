//! The box's HTTP API (contracts-v0.2). Keys host (browsers; TLS 1.3, X25519MLKEM768 only):
//!   GET  /                                   static keys page
//!   GET  /.well-known/attestation?nonce=…    → AttestationResponse
//!   GET  /.well-known/webauthn                → WellKnownWebauthn
//!   POST /v1/registration/challenge          RegistrationChallengeRequest → RegistrationChallenge
//!   POST /v1/registration                    IdentityRegistration → RegistrationOutcome
//!   POST /v1/statements                      SubmitStatement → StatementOutcome
//!   POST /v1/rulebooks                       RuleBookFile → RuleBookOutcome
//!   POST /v1/recovery                        RecoveryRequest → RegistrationOutcome
//!   GET  /v1/keys/{key_ref}                  → the visit's own key (owner among the identities PB announced with its
//!                                              ticket): {key_ref, owner, tenant, exchange, exchange_key_id,
//!                                              status{state}}; for an approver of the key's fund in the rule book the
//!                                              box enforces now: {key_ref, exchange, exchange_key_id_start (4 chars)};
//!                                              any other: exactly the answer of a key that doesn't exist (404)
//!   GET  /v1/visit/account                   → {v, account} (the account name PB gave with this visit's ticket)
//!   POST /v1/visit/fragment                  {v, sha256} → {ok} (the hand-over fragment PB announced; once)
//!   The enforced rule book is not a keys-host route (404 like any unknown /v1 path).
//! PB (mutual TLS, enrolled PB servers only):
//!   POST /v1/orders                          OrderRequest → OrderResponse
//!   GET  /v1/keys-hosts                      → KeysHostsResponse
//!   GET  /v1/integrations?tenant=…           → IntegrationsResponse
//!   POST /v1/page-entry                      PageEntryRequest → PageEntry
//!   GET  /v1/keys/{key_ref}                  → KeyRecord (newest)
//!   GET  /v1/tenants/{tenant}/enforced       → BoxRecord (kind enforcing_version, signed)
//! There is no identity-record route (`/v1/identities/{id}`) on either listener: 404 like any unknown path.
//! PB's sign-out sends the browser through `https://<keys_host>/leave?return_to=<a configured link callback>`.
//! On the keys host, only /enter, /leave and /.well-known/{attestation,
//! attestation/login-authority, aws-settings, keys-csr, keys-cert, acme-challenge, webauthn, keys-page} are served
//! without a visit (a page entry PB asked for): a browser is redirected to PB, any other request gets an empty 403.
//! Status codes: 200 for every decided outcome (accepted or refused, see the outcome body);
//! 400 + ApiError for malformed input; 503 + ApiError while starting or when S3 / ledger / KMS are unreachable.

use crate::common::*;
use crate::integration::MAX_INTEGRATION_HOSTS;
use crate::rulebook::EnforcedVersion;
use crate::statement::SignedStatement;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrationChallengeRequest {
    pub v: u16,
    pub keys_host: String,
    /// PB's opaque, stable user reference (1..=64 of [A-Za-z0-9_-], never an email), taken by PB from its
    /// verified session, never from client input. The box allows one in-flight challenge per (pb_user, kind):
    /// a second gets 409 RegistrationInFlight (contracts-v0.49).
    pub pb_user: String,
}

/// 32 random bytes; single use; expires 5 minutes after issue.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrationChallenge {
    pub v: u16,
    pub challenge: B64u,
    pub expires_at: UnixMillis,
}

/// POST /v1/page-entry (PB mTLS listener only): lets one browser of a user registered in PB load the keys page. PB asks
/// only for its own signed-in user. It may name that user's account (display only); the answer is worth nothing but
/// loading the page.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageEntryRequest {
    pub v: u16,
    pub keys_host: String,
    /// The `browser` parameter the box put in its redirect to PB, unchanged: SHA-256 of that browser's entry cookie.
    pub browser: B64u,
    /// Optional: the signed-in user's account name (their email), display only. The box keeps it in memory for the
    /// visit this ticket opens and shows it only to that visit's browser; never in a log, record, statement or alarm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Optional: SHA-256 of the exact hand-over fragment (`rulebook=…`, `sign=…`, `link?…`, the text after "#") that
    /// PB's own server made for this signed-in user, as 64 lowercase hex characters. The page acts on such a fragment
    /// only if it was announced here for exactly this entry, once. Kept in memory with the ticket and then the visit;
    /// never in a log, record, statement or alarm. Anything but 64 lowercase hex refuses the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment_sha256: Option<String>,
    /// Optional: the signed-in user's own identities, as the box has confirmed them linked to this user (never one from
    /// a browser field or a pending link), read fresh for this request; at most 8, each 64 lowercase hex. On the keys
    /// host the visit this ticket opens reads key records only of these owners (and the small approver view). Kept in
    /// memory with the ticket and the visit; never in a log, record, statement or alarm. Anything else refuses the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities: Option<Vec<String>>,
}

/// PB sends the browser to `https://<keys_host>/enter#ticket=<ticket>[&theme=light|dark][&then=<fragment>]`: in the
/// fragment, never the query. Single use, from that browser only. `theme`: the look the user has in PB, display only;
/// `then`: the fragment of PB's own link, encoded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageEntry {
    pub v: u16,
    pub ticket: B64u,
    pub expires_in_s: u32,
}

/// An exchange-made secret pasted on the keys page. Travels only inside TLS to the box, is imported
/// into KMS, then wiped from memory. Never logged, never recorded, never part of a statement.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PastedSecret {
    pub secret: String,
    /// Exchange passphrase (e.g. OKX); encrypted to the box-only key, held in box memory while trading.
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for PastedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PastedSecret(<redacted>)")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubmitStatement {
    pub v: u16,
    pub signed: SignedStatement,
    /// Only with ConnectKey / ReplaceKey / ConnectKeyNewTenant whose intake is `pasted`.
    pub pasted: Option<PastedSecret>,
    /// Required for AddPasskey, refused for every other kind: the NEW credential's assertion over the
    /// same statement challenge (contracts-v0.8), proving the new passkey is held.
    pub co_signature: Option<crate::statement::WebAuthnAssertion>,
    /// Required for ConnectKeyNewTenant, refused (Malformed) for every other kind: the genesis rule-book v1
    /// whose canonical hash must equal the statement's `rulebook_hash` (contracts-v0.52).
    /// Omitted when None, so every existing body encodes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulebook: Option<crate::rulebook::RuleBook>,
}

/// Why the box refused a registration, statement, recovery or rule book.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "reason", rename_all = "snake_case", deny_unknown_fields)]
pub enum StatementRefusal {
    UnknownIdentity,
    UnknownCredential,
    KeysHostMismatch,
    BadClientData,
    ChallengeMismatch,
    ChallengeExpired,
    OriginMismatch,
    RpIdMismatch,
    UserNotPresentOrVerified,
    UnsupportedAlgorithm,
    BadSignature,
    StatementExpired,
    NonceReused,
    NotAllowedForIdentity,
    RegistrationExists,
    BadRecoveryCode,
    RuleBookVersionMismatch,
    RuleBookPrevHashMismatch,
    RuleBookTenantMismatch,
    ApprovalThresholdNotMet,
    ApproverNotAuthorized,
    KeyCheckFailed {
        detail: String,
    },
    ExchangeRejected {
        code: String,
    },
    TenantStopped,
    /// The identity or key chain this statement touches is stopped until a release-log on_switch clears it.
    ChainStopped,
    /// The identity already has an unverified bring-your-own key; only one may be pending at a time.
    KeyPending,
    /// SetExchangeKeyId was sent for a key that is not an `AwaitingKeyId` bring-your-own key.
    KeyNotAwaitingId,
    Malformed {
        detail: String,
    },
    Internal,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum StatementOutcome {
    /// `record_hash` = canonical hash of the StatementAccepted box record.
    Accepted {
        statement_hash: Hash32,
        record_hash: Hash32,
        key_ref: Option<KeyRef>,
        /// For a bring-your-own connect or replace, the KMS public key (SubjectPublicKeyInfo DER)
        /// the keys page shows for registration at the exchange. Omitted when None.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_key: Option<B64u>,
    },
    Refused {
        refusal: StatementRefusal,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistrationOutcome {
    Accepted {
        identity: IdentityId,
        record_hash: Hash32,
        /// For a PB-issued challenge only: 32 random bytes for the return redirect, so PB can tell the completing browser.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        completion: Option<B64u>,
    },
    Refused {
        refusal: StatementRefusal,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleBookOutcome {
    Accepted { enforced: EnforcedVersion },
    Refused { refusal: StatementRefusal },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WellKnownWebauthn {
    /// Related origins allowed to use this keys host's passkeys, e.g. `https://docs.example.com`.
    pub origins: Vec<String>,
}

/// `GET /v1/keys-hosts` is served on the PB mTLS listener only. It answers
/// `api::KeysHostsResponse { keys_hosts: [string] }`, exactly `BoxConfig.keys_hosts` in config order, with no other
/// field (unknown fields are refused, as everywhere). The same path on the keys-host surface answers 404, any other
/// method 405, and a non-PB client certificate is refused by the listener. There is no write route.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeysHostsResponse {
    pub keys_hosts: Vec<String>,
}

/// GET /v1/integrations?tenant=…, PB mTLS listener only: the exchanges a fund can be served at now, from the release
/// log read for this answer. `tenant` may be left out. Whether the fund accepts the fast lane is the box's own
/// knowledge, from the fund's enforced rule book; without one it does not.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntegrationsResponse {
    pub v: u16,
    /// Strictly ascending by the exchange's name. An exchange with nothing in force for the fund is left out.
    pub integrations: Vec<IntegrationNow>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntegrationNow {
    pub exchange: Exchange,
    /// The `api` hosts, strictly ascending, never empty.
    pub hosts: Vec<String>,
}

impl IntegrationNow {
    /// The exchange's name as it is written in JSON.
    fn name(&self) -> String {
        serde_json::to_value(self.exchange)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    }
}

impl IntegrationsResponse {
    pub fn new(mut integrations: Vec<IntegrationNow>) -> Self {
        integrations.sort_by_key(IntegrationNow::name);
        IntegrationsResponse {
            v: crate::FORMAT_VERSION,
            integrations,
        }
    }

    /// What every reader checks beyond the type. `Err` names the rule broken.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.v != crate::FORMAT_VERSION {
            return Err("unsupported v");
        }
        let names: Vec<String> = self.integrations.iter().map(IntegrationNow::name).collect();
        if !names.windows(2).all(|w| w[0] < w[1]) {
            return Err("integrations repeated or out of order");
        }
        for i in &self.integrations {
            if !(1..=MAX_INTEGRATION_HOSTS).contains(&i.hosts.len()) {
                return Err("an integration has no hosts, or too many");
            }
            if !i.hosts.iter().all(|h| is_exchange_host(h)) {
                return Err("a host is not a bare host name");
            }
            if !i.hosts.windows(2).all(|w| w[0] < w[1]) {
                return Err("hosts repeated or out of order");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    Malformed,
    UnsupportedVersion,
    Starting,
    S3Unavailable,
    LedgerUnavailable,
    KmsUnavailable,
    NotFound,
    /// The order may be live at the exchange; retry with the SAME request_id, never a new one, since the exchange client order id is derived from it.
    OutcomeUnknown,
    /// HTTP 409: (tenant, key_ref, request_id) was already used with a different order body; nothing was done
    /// (contracts-v0.22).
    RequestIdConflict,
    /// HTTP 503: the exchange could not be reached during a key check or a pasted-secret check.
    ExchangeUnavailable,
    /// HTTP 409: a recovery is already in flight for this identity.
    RecoveryInFlight,
    /// HTTP 409: a registration or link challenge is already in flight for this PB user.
    RegistrationInFlight,
    /// HTTP 503: the box is still loading what this request needs (e.g. an identity's key state after a restart); retry.
    Busy,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    pub v: u16,
    pub code: ApiErrorCode,
    pub detail: String,
    /// Orders only, and only where the box is certain: nothing of this request id was ever signed or sent, and this
    /// request sends nothing either. Absent: not known, so the order may be live.
    #[serde(default, skip_serializing_if = "is_false")]
    pub never_sent: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

// ---- pb-ledger read API for the box (contracts-v0.8) ----

/// Whose stream a head lives in. The ledger looks heads up by HMAC(owner's stream tag key, chain || id),
/// so it never stores tenant or identity ids in plaintext.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HeadOwner {
    Identity(IdentityId),
    Tenant(TenantId),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeadQuery {
    /// `identity`, `key` or `rulebook`.
    pub chain: String,
    pub id: Hash32,
    /// identity chain: the identity itself; rulebook chain: the tenant; key chain: the owning identity.
    pub owner: HeadOwner,
}

/// POST /v1/box-heads/query (box mTLS only), at most 256 entries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxHeadsQuery {
    pub v: u16,
    pub heads: Vec<HeadQuery>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeadResult {
    pub chain: String,
    pub id: Hash32,
    /// The newest head (StatementAccepted or EnforcingVersion), if any (contracts-v0.22).
    pub head: Option<SignedEntry>,
    /// The newest TenantStopped / ChainStopped for this id, if any. A result may carry only a stop.
    pub stop: Option<SignedEntry>,
    /// For chain `rulebook`: the newest EnforcingVersion that carries `rulebook_kms_key_arn`, even when `head`
    /// is a newer StatementAccepted (contracts-v0.35). Omitted when None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcing: Option<SignedEntry>,
}

/// A box record plus the key that signed it, which may belong to a different box version than other
/// records in the same result (contracts-v0.22).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedEntry {
    /// For heads: the head's seq (rule-book version, identity or key seq). For stops: the stopped version/seq.
    pub seq: u64,
    pub record: crate::record::BoxRecord,
    pub pinned: crate::record::PinnedRecordKey,
    pub attestation_document: B64u,
}

/// Same order as the query; null = no head, or a missing/wrong owner (indistinguishable on purpose).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxHeadsResponse {
    pub v: u16,
    pub results: Vec<Option<HeadResult>>,
}

/// GET /v1/box-boots/latest (box mTLS only). "Latest" is by the ledger's arrival order, not the box clock.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxBootLatest {
    pub v: u16,
    pub boot_id: B64u,
    pub highest_contiguous_seq: u64,
    /// That boot's Startup record (contracts-v0.22); it lives in the `box` stream.
    pub record: crate::record::BoxRecord,
    pub pinned: crate::record::PinnedRecordKey,
    pub attestation_document: B64u,
}

/// POST /v1/box-orders/query (box mTLS only; contracts-v0.22): the box's own order
/// records for one account, used to rebuild turnover and the request_id index after a restart. Paged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxOrdersQuery {
    pub v: u16,
    /// Always the tenant (its stream holds the records).
    pub owner: HeadOwner,
    pub key_ref: KeyRef,
    /// Records with `at` >= this (the box's dedup window start, 00:00 UTC yesterday).
    pub since_ms: UnixMillis,
    /// None for the first page; then the previous response's `next_cursor`.
    pub cursor: Option<String>,
}

/// A record key with the attestation it was pinned from, listed once per response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordSigner {
    pub pinned: crate::record::PinnedRecordKey,
    pub attestation_document: B64u,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxOrdersResponse {
    pub v: u16,
    /// Every signer of a record in `records`, once each.
    pub signers: Vec<RecordSigner>,
    /// OrderDecision records in ledger order (each names its record_key_id and its own seq), each with the day it
    /// reached the ledger (contracts-v0.29).
    pub records: Vec<OrderRecord>,
    /// Some = more pages follow; None = this was the last page.
    pub next_cursor: Option<String>,
}

/// One record in a `BoxOrdersResponse` page (contracts-v0.29).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrderRecord {
    pub record: crate::record::BoxRecord,
    /// UTC midnight (ms) of the day the record reached the ledger. pb-ledger keeps arrival only to the day.
    pub arrived_day_ms: UnixMillis,
}

/// POST /v1/box-keys/query (box mTLS only; contracts-v0.25): the newest head record of each key an
/// identity owns, so box-main can rebuild its unverified-key state after a restart. Paged like BoxOrdersQuery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxKeysQuery {
    pub v: u16,
    /// Always the identity (its stream holds the key records).
    pub owner: HeadOwner,
    pub cursor: Option<String>,
}

/// Same shape as BoxOrdersResponse: each signer once, records in ledger order, `next_cursor` None on the last page.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxKeysResponse {
    pub v: u16,
    pub signers: Vec<RecordSigner>,
    pub records: Vec<crate::record::BoxRecord>,
    pub next_cursor: Option<String>,
}

/// GET /v1/watch/streams (pb-ledger main mTLS API, role LEDGER_API_BOX_WATCHERS only; contracts-v0.31).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchStreamsResponse {
    pub v: u16,
    /// Every stream with at least one box.record.
    pub streams: Vec<WatchStream>,
    /// No record with arrival below this can still appear.
    pub settled_below: u64,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchStream {
    /// Pseudonymous stream id (64 lowercase hex); never the stream name.
    pub stream_ref: String,
    pub latest_seq: u64,
    /// Arrival of the newest box.record.
    pub latest_arrival: u64,
}

/// GET /v1/watch/streams/{stream_ref}/records: one page of a stream's records, for watchers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchRecordsResponse {
    pub v: u16,
    /// Contiguous by seq: every seq in the page is present, as a box record or an `other` placeholder.
    pub records: Vec<WatchRecord>,
    pub settled_below: u64,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum WatchRecord {
    BoxRecord(WatchBoxRecord),
    Other(WatchOther),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchBoxRecord {
    pub seq: u64,
    /// ledger_records.ingest_order: global and increasing; gaps are normal.
    pub arrival: u64,
    /// The box.record event, canonical JSON, base64url.
    pub event_jcs_b64u: B64u,
    /// "0x" + 64 hex, as in the read API; with leaf, epoch and idx it proves inclusion in a signed epoch root.
    pub tag: String,
    pub leaf: String,
    pub epoch: u64,
    pub idx: u64,
}

/// A record of another type at this seq; present only so contiguity can be proven. `other` is always true.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchOther {
    pub seq: u64,
    pub arrival: u64,
    pub other: bool,
}

/// POST /v1/box-pins/query (box mTLS only; contracts-v0.34): the pinned record keys of earlier
/// box boots, so chain files signed by an older version can be checked against the key that signed them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxPinsQuery {
    pub v: u16,
    /// At most 256, no duplicates.
    pub record_key_ids: Vec<Hash32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxPinsResponse {
    pub v: u16,
    /// Same order and length as the query; None = the ledger knows no such pin.
    pub signers: Vec<Option<RecordSigner>>,
}

/// POST /v1/registration/challenge/status (PB mTLS listener only; contracts-v0.37): which
/// identity, if any, consumed a PB-issued registration challenge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrationChallengeStatusQuery {
    pub v: u16,
    pub challenge: B64u,
    /// The completion code the box minted when the challenge was consumed. It reaches PB only
    /// through the keys page return redirect in the completing browser. The box answers consumed only on a match.
    pub completion: B64u,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrationChallengeStatus {
    pub v: u16,
    /// None = not (yet) consumed, expired, or not issued on the PB listener.
    pub consumed_by: Option<IdentityId>,
    /// The credential that registered (or, for a link challenge, signed): set together with consumed_by
    /// (contracts-v0.39). PB stores these for its docs access gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<B64u>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cose_public_key: Option<B64u>,
}

/// POST /v1/link (keys host; contracts-v0.38): an existing passkey proves itself against a
/// PB-issued link challenge (from POST /v1/link/challenge on the PB mTLS listener). Nothing is stored in S3 or the
/// ledger; the box only records which identity consumed the challenge, for RegistrationChallengeStatus.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkAssertion {
    pub v: u16,
    pub identity: IdentityId,
    pub challenge: B64u,
    pub assertion: crate::statement::WebAuthnAssertion,
}

/// Answer to POST /v1/link (contracts-v0.40).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkAccepted {
    pub v: u16,
    pub identity: IdentityId,
    /// 32 random bytes; the keys page puts it in the return redirect to PB.
    pub completion: B64u,
}

/// POST /v1/recovery/challenge (PB mTLS listener only; contracts-v0.42).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoveryChallengeRequest {
    pub v: u16,
    pub keys_host: String,
    /// The identity being recovered: the requesting PB user's linked identity. One recovery in flight per
    /// identity (else 409 RecoveryInFlight).
    pub identity: IdentityId,
}

/// POST /v1/box-intake/query (box mTLS only; contracts-v0.44): the box's own key-intake records
/// (IntakeStarted, KmsCall CreateKey, KmsCall ScheduleKeyDeletion) from every identity stream, so box-main can
/// seed its one-key-per-statement guard and the deletion re-drive after a restart. Paged like BoxOrdersQuery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxIntakeQuery {
    pub v: u16,
    /// Records whose record time or ledger arrival day is at or after this, so back-dated records are still returned.
    pub since_ms: UnixMillis,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxIntakeResponse {
    pub v: u16,
    /// Every signer of a record in `records`, once each.
    pub signers: Vec<RecordSigner>,
    /// Only IntakeStarted and KmsCall{CreateKey | ScheduleKeyDeletion} records, in ledger order.
    pub records: Vec<crate::record::BoxRecord>,
    /// Streams in this page's range that were skipped because they are being or have been shredded
    /// (their data was erased). Never silent: 0 means none were skipped.
    pub skipped_streams: u32,
    /// A page may be short and still have a cursor; only None ends the listing.
    pub next_cursor: Option<String>,
}

/// Page → box `POST /v1/my-events/challenge` answer. 32 random bytes, single use, 5 minutes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MyEventsChallenge {
    pub challenge: B64u,
}

/// Page → box `POST /v1/my-events`: a passkey-signed `read_my_events` statement.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MyEventsRequest {
    pub v: u16,
    pub signed: SignedStatement,
}

/// HPKE (RFC 9180 base, X25519/HKDF-SHA256/AES-256-GCM) seal of the bundle to the grant's
/// `reader_pub`; info `"caphub-ledger-my-events-v1"`, aad = the grant nonce. The box never opens it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedBundle {
    pub v: u16,
    pub enc: B64u,
    pub ct: B64u,
}

/// Box → page answer to `POST /v1/my-events`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MyEventsResponse {
    pub v: u16,
    pub nonce: B64u,
    pub streams: Vec<String>,
    pub sealed: SealedBundle,
}

/// Box → ledger `POST /v1/my-events` body. 200 [`SealedBundle`]; 404 any grant failure; 409 a
/// reused nonce.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LedgerMyEventsRequest {
    pub grant: crate::record::LedgerReadGrant,
}
