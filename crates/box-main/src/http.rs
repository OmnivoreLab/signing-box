//! HTTP/1.1 over box-transport's checked TLS connections.
//!
//! - Status codes per pb-formats `api.rs`: 200 for every decided outcome, 400 + `ApiError` for malformed input,
//!   404 not found, 503 + `ApiError` while starting, busy, or when a dependency is unreachable.
//! - Bodies are parsed straight into the contract types (serde refuses unknown and duplicate fields); `v` is checked
//!   first so a version mismatch is `UnsupportedVersion`, not `Malformed`. Error details never echo request content
//!   (a pasted exchange secret could otherwise come back in a parse error).
//! - State-changing routes run in their own task: a client that disconnects cannot cancel an order or a statement
//!   half-way (FORMATS §14). Those tasks are capped per surface and the cap is taken before any work starts, so
//!   connect-POST-close loops cannot pile them up.
//! - On the order route, a task that panicked or is still running at the deadline answers `OutcomeUnknown`: PB must
//!   retry with the same request_id (FORMATS §23.4).
//! - Deadlines: handshake, headers, body + handler (`request_timeout`), connection lifetime. Caps: connections per
//!   listener, detached tasks per surface, concurrent attestations (each asks the NSM), and the registration
//!   challenge rate (global bucket + per connection, agreed with keys-passkeys; per-IP limits live on the door).

use std::convert::Infallible;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use box_transport::listen::{Handshaker, Listener};
use box_transport::peer::PeerIdentity;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use pb_formats::api::{
    ApiError, ApiErrorCode, KeysHostsResponse, PageEntry, PageEntryRequest, StatementOutcome,
    StatementRefusal, WellKnownWebauthn,
};
use pb_formats::canonical::CanonicalError;
use pb_formats::order::{AmendRequest, CancelRequest, OrderRequest};
use pb_formats::statement::Statement;
use pb_formats::{Hash32, IdentityId, FORMAT_VERSION};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::config::Limits;
use crate::entry::{self, EntryGate};
use crate::ports::{api_error, ApiResult, BoxApi};
use crate::ratelimit::{PerConnection, TokenBucket};
use crate::routes::{canary_may_send, route, Route, RouteError, Surface};

/// Connections the canary client may hold at once: it shares the mutual-TLS listener with PB and must never use up the
/// slots orders need.
const MAX_CANARY_CONNECTIONS: usize = 4;

/// Shared state of the HTTP layer.
pub struct App<A> {
    api: A,
    ready: AtomicBool,
    served_keys_host: String,
    well_known: Bytes,
    /// `/.well-known/keys-page`: `{"v":1,"link_callbacks":[...],"door_ips":[...]}` from the image config (empty until wired).
    keys_page: std::sync::OnceLock<Bytes>,
    /// `GET /v1/keys-hosts` (PB listener, FORMATS §5 item 5): `KeysHostsResponse` of `BoxConfig.keys_hosts` in config
    /// order, built once at start.
    keys_hosts: Bytes,
    limits: Limits,
    detached_keys: Arc<Semaphore>,
    detached_orders: Arc<Semaphore>,
    attestations: Arc<Semaphore>,
    challenges: TokenBucket,
    /// SPEC-TLS-11 1-lite: `/.well-known/keys-csr` and `/.well-known/keys-cert` (wired after the boot).
    keys_cert: std::sync::OnceLock<Arc<crate::keys_cert::KeysCertApi>>,
    /// Their own global bucket: an unauthenticated loop on them never starves PB's challenges.
    keys_cert_bucket: TokenBucket,
    /// `BoxConfig.canary_identities` (none until wired: the canary client can then do nothing).
    canary_identities: std::sync::OnceLock<Vec<IdentityId>>,
    /// Who may load the keys page. Consulted only here, before a route is served; no handler sees it.
    entry: EntryGate,
}

impl<A: BoxApi> App<A> {
    pub fn new(
        api: A,
        served_keys_host: &str,
        related_origins: &[String],
        keys_hosts: &[String],
        limits: &Limits,
    ) -> Arc<Self> {
        let wk = WellKnownWebauthn {
            origins: related_origins.to_vec(),
        };
        let kh = KeysHostsResponse {
            keys_hosts: keys_hosts.to_vec(),
        };
        Arc::new(App {
            api,
            ready: AtomicBool::new(false),
            served_keys_host: served_keys_host.to_owned(),
            well_known: Bytes::from(serde_json::to_vec(&wk).expect("serialise well-known")),
            keys_page: std::sync::OnceLock::new(),
            keys_hosts: Bytes::from(serde_json::to_vec(&kh).expect("serialise keys-hosts")),
            limits: limits.clone(),
            detached_keys: Arc::new(Semaphore::new(limits.max_detached_keys_page)),
            detached_orders: Arc::new(Semaphore::new(limits.max_detached_orders)),
            attestations: Arc::new(Semaphore::new(limits.attestation_concurrency)),
            challenges: TokenBucket::new(limits.challenge_rate_per_sec, limits.challenge_burst),
            keys_cert: std::sync::OnceLock::new(),
            keys_cert_bucket: TokenBucket::new(
                limits.challenge_rate_per_sec,
                limits.challenge_burst,
            ),
            canary_identities: std::sync::OnceLock::new(),
            entry: EntryGate::default(),
        })
    }

    /// Wire the canary identities from the image config (once), before the listeners serve.
    pub fn wire_canary_identities(&self, ids: Vec<IdentityId>) {
        let _ = self.canary_identities.set(ids);
    }

    fn is_canary(&self, id: &IdentityId) -> bool {
        self.canary_identities
            .get()
            .is_some_and(|ids| ids.contains(id))
    }

    /// Whether `st` may be sent on `surface`: the canary client speaks for a canary identity only, and only connects
    /// and removes keys; a canary identity is served nowhere else.
    fn statement_fits(&self, surface: Surface, st: &Statement) -> bool {
        match surface {
            Surface::Canary => self.is_canary(&st.identity) && canary_may_send(&st.body),
            Surface::KeysHost | Surface::Pb => !self.is_canary(&st.identity),
        }
    }

    /// Open the API (after unsealing, the AWS-settings check and the startup record). Until then every API route
    /// answers 503 `Starting`.
    /// Wire the keys-host certificate routes (once).
    pub fn wire_keys_cert(&self, k: Arc<crate::keys_cert::KeysCertApi>) {
        let _ = self.keys_cert.set(k);
    }

    /// Wire `/.well-known/keys-page` from the image config (once): `link_callbacks`, and `door_ips` = the door's
    /// egress addresses (`door_egress_ips`, §52.7), which the page shows so the user locks the exchange key to
    /// exactly them.
    /// FORMATS 71.146: and `ledger_root_key_pin` (config `ledger.root_key_pin`, only when configured), the key the
    /// page checks epoch-root signatures with; without it the page offers no "My events".
    pub fn wire_keys_page(
        &self,
        callbacks: &[String],
        door_ips: &[String],
        root_key_pin: Option<&pb_formats::ledger::LedgerRootKeyPin>,
        link_bases: [Option<&str>; 2],
    ) {
        self.entry.wire_pb(callbacks);
        let mut body = serde_json::json!({
            "v": pb_formats::FORMAT_VERSION,
            "link_callbacks": callbacks,
            "door_ips": door_ips,
        });
        if let Some(p) = root_key_pin {
            body["ledger_root_key_pin"] = serde_json::to_value(p).expect("serialise the pin");
        }
        // 71.146 (f8a7362): `link_bases` = [ledger.explorer_base, ledger.anchor_tx_base], each only when configured.
        let [explorer, tx] = link_bases;
        if let Some(e) = explorer {
            body["ledger_explorer_base"] = e.into();
        }
        if let Some(t) = tx {
            body["ledger_anchor_tx_base"] = t.into();
        }
        let _ = self.keys_page.set(Bytes::from(
            serde_json::to_vec(&body).expect("serialise keys-page"),
        ));
    }

    pub fn set_ready(&self) {
        self.ready.store(true, Ordering::SeqCst);
    }

    pub fn api(&self) -> &A {
        &self.api
    }
}

type Resp = Response<Full<Bytes>>;

fn status_of(code: ApiErrorCode) -> StatusCode {
    match code {
        ApiErrorCode::Malformed | ApiErrorCode::UnsupportedVersion => StatusCode::BAD_REQUEST,
        ApiErrorCode::NotFound => StatusCode::NOT_FOUND,
        ApiErrorCode::Starting
        | ApiErrorCode::S3Unavailable
        | ApiErrorCode::LedgerUnavailable
        | ApiErrorCode::KmsUnavailable
        // FORMATS §23.4: the order may be live; PB retries with the same request_id.
        | ApiErrorCode::OutcomeUnknown
        // FORMATS §55: an exchange unreachable during a key check or a pasted-secret check.
        | ApiErrorCode::ExchangeUnavailable
        // FORMATS §70.3: still loading state the request needs (e.g. §54); retry.
        | ApiErrorCode::Busy => StatusCode::SERVICE_UNAVAILABLE,
        // FORMATS §40.1: a reused (tenant, key_ref, request_id) with a different order; nothing was done.
        ApiErrorCode::RequestIdConflict => StatusCode::CONFLICT,
        // FORMATS §71.52: one recovery in flight per identity.
        ApiErrorCode::RecoveryInFlight => StatusCode::CONFLICT,
        ApiErrorCode::RegistrationInFlight => StatusCode::CONFLICT,
    }
}

const COMMON_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    // §71.44: no Referer ever leaves the keys page (a link's fragment carries the challenge).
    ("referrer-policy", keys_ui::REFERRER_POLICY),
];

const KEYS_HOST_HEADERS: &[(&str, &str)] = &[
    ("strict-transport-security", "max-age=63072000"),
    // keys-ui's own policy, the one the page is built for (no second, looser copy here).
    ("content-security-policy", keys_ui::CONTENT_SECURITY_POLICY),
    ("cross-origin-opener-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    (
        "permissions-policy",
        "publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), \
         geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), accelerometer=(), gyroscope=(), \
         magnetometer=()",
    ),
];

/// Not on `/.well-known/webauthn`: browsers fetch it for Related Origin Requests from another origin.
const CORP: (&str, &str) = ("cross-origin-resource-policy", "same-origin");

fn respond(surface: Surface, status: StatusCode, content_type: &str, body: Bytes) -> Resp {
    let mut r = respond_shareable(surface, status, content_type, body);
    if surface == Surface::KeysHost {
        r.headers_mut().insert(
            HeaderName::from_static(CORP.0),
            HeaderValue::from_static(CORP.1),
        );
    }
    r
}

fn respond_shareable(
    surface: Surface,
    status: StatusCode,
    content_type: &str,
    body: Bytes,
) -> Resp {
    let mut r = Response::new(Full::new(body));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    let extra: &[(&str, &str)] = if surface == Surface::KeysHost {
        KEYS_HOST_HEADERS
    } else {
        &[]
    };
    for (k, v) in COMMON_HEADERS.iter().chain(extra) {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    r
}

/// An answer that shows nothing: no body, no hint why.
fn forbidden() -> Resp {
    respond(
        Surface::KeysHost,
        StatusCode::FORBIDDEN,
        "text/plain",
        Bytes::new(),
    )
}

fn see_other(to: &str, cookies: &[String]) -> Resp {
    let mut r = respond(
        Surface::KeysHost,
        StatusCode::SEE_OTHER,
        "text/plain",
        Bytes::new(),
    );
    let h = r.headers_mut();
    let Ok(to) = HeaderValue::from_str(to) else {
        return forbidden();
    };
    h.insert(hyper::header::LOCATION, to);
    for c in cookies {
        if let Ok(c) = HeaderValue::from_str(c) {
            h.append(hyper::header::SET_COOKIE, c);
        }
    }
    r
}

/// A browser without a visit: to PB, with nothing of the page. It keeps the entry cookie it has, so two tabs opened
/// together both come back. `again`: see [`EntryGate::redirect`].
fn to_pb(gate: &EntryGate, headers: &hyper::HeaderMap, again: bool) -> Resp {
    let (browser, cookies) = match entry::cookie(headers, entry::BROWSER_COOKIE) {
        Some(b) => (b, vec![]),
        None => match crate::adapters::my_events::random_nonce() {
            Some(b) => (
                b,
                vec![entry::set_cookie(
                    entry::BROWSER_COOKIE,
                    &b,
                    Duration::from_secs(3600),
                )],
            ),
            None => return forbidden(),
        },
    };
    match gate.redirect(&browser, again) {
        Some(to) => see_other(&to, &cookies),
        None => forbidden(),
    }
}

/// `GET /enter`: the browser is back from PB. Only a browser that PB was asked about gets the empty page whose script
/// hands the ticket over. A query never counts: a ticket there has been through logs, so it is not even looked at.
fn enter(gate: &EntryGate, headers: &hyper::HeaderMap, query: Option<&str>) -> Resp {
    if query.is_none() && entry::cookie(headers, entry::BROWSER_COOKIE).is_some() {
        return file(keys_ui::ENTER);
    }
    // The back button, a second tab: already visiting.
    if gate.visiting(headers) {
        return see_other("/", &[]);
    }
    to_pb(gate, headers, true)
}

/// `GET /leave?return_to=<a link callback>`, from PB's sign-out. The visit ends and every cookie goes, also when the
/// address is refused: signing out never fails. Anyone's link can bring a browser here; all it does is end the visit.
fn leave(gate: &EntryGate, headers: &hyper::HeaderMap, query: Option<&str>) -> Resp {
    gate.leave(headers);
    let cookies = [
        entry::VISIT_COOKIE,
        entry::BROWSER_COOKIE,
        entry::THEME_COOKIE,
    ]
    .map(entry::clear_cookie);
    if let Some(to) = gate.back_to(query) {
        return see_other(to, &cookies);
    }
    let mut r = forbidden();
    for c in &cookies {
        if let Ok(c) = HeaderValue::from_str(c) {
            r.headers_mut().append(hyper::header::SET_COOKIE, c);
        }
    }
    r
}

fn file(a: keys_ui::Asset) -> Resp {
    respond(
        Surface::KeysHost,
        StatusCode::OK,
        a.content_type,
        Bytes::from_static(a.body),
    )
}

/// `POST /enter`, from that page: the ticket, once, from the browser it was issued for. Any other answer is the same
/// empty 403. (Another site can't send it: the cookie is `SameSite=Lax`.)
fn enter_ticket(gate: &EntryGate, headers: &hyper::HeaderMap, body: &[u8]) -> Resp {
    let Ok(e) = serde_json::from_slice::<entry::Entry>(body) else {
        return forbidden();
    };
    let (Some(ticket), Some(browser), Some(visit)) = (
        e.ticket(),
        entry::cookie(headers, entry::BROWSER_COOKIE),
        crate::adapters::my_events::random_nonce(),
    ) else {
        return forbidden();
    };
    if gate.enter(&browser, &ticket, &visit).is_err() {
        return forbidden();
    }
    let mut r = respond(
        Surface::KeysHost,
        StatusCode::NO_CONTENT,
        "text/plain",
        Bytes::new(),
    );
    for c in [
        entry::set_cookie(entry::VISIT_COOKIE, &visit, entry::VISIT_TTL),
        entry::clear_cookie(entry::BROWSER_COOKIE),
        // None: an earlier visit's theme goes too, and the browser's own setting decides.
        e.theme().map_or_else(
            || entry::clear_cookie(entry::THEME_COOKIE),
            entry::theme_cookie,
        ),
    ] {
        if let Ok(c) = HeaderValue::from_str(&c) {
            r.headers_mut().append(hyper::header::SET_COOKIE, c);
        }
    }
    r
}

/// `POST /v1/page-entry` (PB mutual TLS only).
fn page_entry<A>(app: &App<A>, body: &[u8]) -> ApiResult<PageEntry> {
    let r: PageEntryRequest = parse(body, VAt::Top)?;
    if r.keys_host != app.served_keys_host {
        return Err(malformed("not the keys host this box serves"));
    }
    let browser =
        entry::decode32(&r.browser.0).ok_or_else(|| malformed("browser must be 32 bytes"))?;
    let ticket = crate::adapters::my_events::random_nonce().ok_or_else(busy)?;
    app.entry.issue(browser, &ticket).map_err(|_| busy())?;
    Ok(PageEntry {
        v: FORMAT_VERSION,
        ticket: pb_formats::B64u::encode(&ticket),
        expires_in_s: entry::TICKET_TTL.as_secs() as u32,
    })
}

fn json<T: Serialize>(surface: Surface, status: StatusCode, v: &T) -> Resp {
    match serde_json::to_vec(v) {
        Ok(b) => respond(surface, status, "application/json", Bytes::from(b)),
        Err(_) => respond(
            surface,
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            Bytes::new(),
        ),
    }
}

fn error(surface: Surface, e: &ApiError) -> Resp {
    json(surface, status_of(e.code), e)
}

fn outcome<T: Serialize>(surface: Surface, r: ApiResult<T>) -> Resp {
    match r {
        Ok(v) => json(surface, StatusCode::OK, &v),
        Err(e) => error(surface, &e),
    }
}

fn malformed(detail: impl Into<String>) -> ApiError {
    api_error(ApiErrorCode::Malformed, detail)
}

fn busy() -> ApiError {
    api_error(ApiErrorCode::Starting, "busy; retry later")
}

/// Describe a serde_json error without echoing any of the input.
fn json_err(e: &serde_json::Error) -> ApiError {
    use serde_json::error::Category;
    let what = match e.classify() {
        Category::Io => "io",
        Category::Syntax => "syntax",
        Category::Data => "data",
        Category::Eof => "eof",
    };
    malformed(format!(
        "invalid json ({what}) at line {} column {}",
        e.line(),
        e.column()
    ))
}

#[derive(Deserialize)]
struct VOnly {
    v: Option<u64>,
}

#[derive(Deserialize)]
struct RuleBookV {
    rulebook: Option<VOnly>,
}

/// Where a request body keeps its format version.
#[derive(Clone, Copy)]
enum VAt {
    Top,
    RuleBook,
}

/// What names a fund, a key, an identity or an order in a request body. Checked where the body is parsed, so a name that
/// can't exist is malformed and reaches nothing that looks it up or remembers it. Every body has an answer here.
trait Ids {
    /// The first field that is not what it has to be.
    fn bad_id(&self) -> Option<&'static str>;
}

fn bad_hash(h: &Hash32, field: &'static str) -> Option<&'static str> {
    (!h.is_valid()).then_some(field)
}

fn bad_opt(h: &Option<Hash32>, field: &'static str) -> Option<&'static str> {
    h.as_ref().and_then(|h| bad_hash(h, field))
}

impl Ids for OrderRequest {
    fn bad_id(&self) -> Option<&'static str> {
        use box_records::validate::MAX_SYMBOL_LEN;
        let symbol = self.symbol.as_bytes();
        bad_hash(&self.tenant, "tenant")
            .or_else(|| bad_hash(&self.key_ref, "key_ref"))
            .or_else(|| {
                crate::orders::uuid_v7_millis(&self.request_id)
                    .is_none()
                    .then_some("request_id")
            })
            .or_else(|| {
                let ok = (1..=MAX_SYMBOL_LEN).contains(&symbol.len())
                    && symbol.iter().all(u8::is_ascii_graphic);
                (!ok).then_some("symbol")
            })
            .or_else(|| {
                let id = &self.change.as_ref()?.exchange_order_id;
                box_ex_core::check_exchange_order_id(id)
                    .is_err()
                    .then_some("exchange_order_id")
            })
    }
}

impl Ids for Statement {
    fn bad_id(&self) -> Option<&'static str> {
        use pb_formats::statement::StatementBody as B;
        bad_hash(&self.identity, "identity").or_else(|| match &self.body {
            B::ConnectKey { tenant, .. } => bad_opt(tenant, "tenant"),
            B::ReplaceKey { key_ref, .. }
            | B::RemoveKey { key_ref }
            | B::SetExchangeKeyId { key_ref, .. } => bad_hash(key_ref, "key_ref"),
            B::AttachToTenant { key_ref, tenant } | B::DetachFromTenant { key_ref, tenant } => {
                bad_hash(key_ref, "key_ref").or_else(|| bad_hash(tenant, "tenant"))
            }
            B::ConnectKeyNewTenant { rulebook_hash, .. } => {
                bad_hash(rulebook_hash, "rulebook_hash")
            }
            B::RuleBookVersion {
                tenant,
                rulebook_hash,
                ..
            } => bad_opt(tenant, "tenant").or_else(|| bad_hash(rulebook_hash, "rulebook_hash")),
            B::AddPasskey { .. } | B::RemovePasskey { .. } | B::ReadMyEvents { .. } => None,
        })
    }
}

impl Ids for pb_formats::api::SubmitStatement {
    fn bad_id(&self) -> Option<&'static str> {
        self.signed.statement.bad_id()
    }
}

impl Ids for pb_formats::api::MyEventsRequest {
    fn bad_id(&self) -> Option<&'static str> {
        self.signed.statement.bad_id()
    }
}

impl Ids for pb_formats::rulebook::RuleBookFile {
    fn bad_id(&self) -> Option<&'static str> {
        bad_opt(&self.rulebook.tenant, "tenant")
            .or_else(|| bad_opt(&self.rulebook.prev_hash, "prev_hash"))
            .or_else(|| self.approvals.iter().find_map(|a| a.statement.bad_id()))
    }
}

impl Ids for pb_formats::identity::IdentityRegistration {
    fn bad_id(&self) -> Option<&'static str> {
        bad_opt(&self.recovers, "recovers")
    }
}

impl Ids for pb_formats::identity::RecoveryRequest {
    fn bad_id(&self) -> Option<&'static str> {
        bad_hash(&self.identity, "identity").or_else(|| self.new_registration.bad_id())
    }
}

/// The host is compared with the served one; the browser value is a SHA-256.
impl Ids for PageEntryRequest {
    fn bad_id(&self) -> Option<&'static str> {
        let ok = self.browser.0.len() == 43 && self.browser.decode().is_ok_and(|b| b.len() == 32);
        (!ok).then_some("browser")
    }
}

impl Ids for pb_formats::api::RecoveryChallengeRequest {
    fn bad_id(&self) -> Option<&'static str> {
        bad_hash(&self.identity, "identity")
    }
}

impl Ids for pb_formats::api::LinkAssertion {
    fn bad_id(&self) -> Option<&'static str> {
        bad_hash(&self.identity, "identity")
    }
}

/// Names none of them.
impl Ids for pb_formats::api::RegistrationChallengeRequest {
    fn bad_id(&self) -> Option<&'static str> {
        None
    }
}

/// Names none of them.
impl Ids for pb_formats::api::RegistrationChallengeStatusQuery {
    fn bad_id(&self) -> Option<&'static str> {
        None
    }
}

fn parse<T: DeserializeOwned + Ids>(body: &[u8], at: VAt) -> ApiResult<T> {
    with_ids(parse_body(body, at)?)
}

fn with_ids<T: Ids>(x: T) -> ApiResult<T> {
    match x.bad_id() {
        None => Ok(x),
        Some(field) => Err(malformed(format!("{field} is not valid"))),
    }
}

fn parse_body<T: DeserializeOwned>(body: &[u8], at: VAt) -> ApiResult<T> {
    let v = match at {
        VAt::Top => serde_json::from_slice::<VOnly>(body).map(|x| x.v),
        VAt::RuleBook => {
            serde_json::from_slice::<RuleBookV>(body).map(|x| x.rulebook.and_then(|r| r.v))
        }
    }
    .map_err(|e| json_err(&e))?;
    match v {
        Some(v) if v == u64::from(FORMAT_VERSION) => {}
        Some(_) => {
            return Err(api_error(
                ApiErrorCode::UnsupportedVersion,
                format!("only v = {FORMAT_VERSION} is accepted"),
            ))
        }
        None => return Err(malformed("missing v")),
    }
    // §1 / §62.1 (v0.27): integers within ±(2^53 − 1), no floats, no duplicate keys at any depth, checked before anything
    // is recorded; unknown fields still refused by the contract types.
    pb_formats::canonical::from_slice_checked(body).map_err(|e| match e {
        CanonicalError::Json(e) => json_err(&e),
        CanonicalError::Float => malformed("floats are not allowed"),
        CanonicalError::IntegerOutOfRange => malformed("integers must lie within ±(2^53 - 1)"),
    })
}

fn attestation_nonce(query: Option<&str>) -> ApiResult<[u8; 32]> {
    let mut nonce = None;
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("nonce", v)) if nonce.is_none() => nonce = Some(v),
            _ => return Err(malformed("expected exactly one query parameter: nonce")),
        }
    }
    let bytes = pb_formats::B64u(nonce.ok_or_else(|| malformed("missing nonce"))?.to_owned())
        .decode()
        .map_err(|_| malformed("nonce is not base64url"))?;
    bytes
        .try_into()
        .map_err(|_| malformed("nonce must be 32 bytes"))
}

/// `?tenant=<64 lowercase hex>`, or no query at all. Anything else is malformed.
fn tenant_param(query: Option<&str>) -> ApiResult<Option<Hash32>> {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    // One pair only: a second one leaves `&` in the value, which is then no hash.
    let t = q
        .strip_prefix("tenant=")
        .ok_or_else(|| malformed("the only query parameter is tenant"))?;
    let t = Hash32(t.to_owned());
    if !t.is_valid() {
        return Err(malformed("expected one tenant, 64 lowercase hex"));
    }
    Ok(Some(t))
}

/// Keys host: the Host header must name the served keys host exactly (with or without `:443`).
fn host_ok(req: &Request<Incoming>, served: &str) -> bool {
    let Some(h) = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|h| h.to_str().ok())
    else {
        return false;
    };
    let h = h.to_ascii_lowercase();
    h == served || h.strip_suffix(":443") == Some(served)
}

async fn read_body(body: Incoming, max: usize, deadline: Duration) -> ApiResult<Bytes> {
    match tokio::time::timeout(deadline, Limited::new(body, max).collect()).await {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            Err(malformed(format!("body larger than {max} bytes")))
        }
        Ok(Err(_)) => Err(malformed("could not read body")),
        Err(_) => Err(malformed("body not received in time")),
    }
}

/// A short handler awaited in place, bounded by `request_timeout`.
async fn bounded<T>(deadline: Duration, f: impl Future<Output = ApiResult<T>>) -> ApiResult<T> {
    tokio::time::timeout(deadline, f)
        .await
        .unwrap_or_else(|_| Err(api_error(ApiErrorCode::Starting, "timed out")))
}

/// Run a state-changing handler to completion even if the client goes away. The task slot is taken before any work
/// starts (none free → 503, nothing done). The caller waits at most `request_timeout`; the task keeps running.
/// On the order route a lost or late answer is `OutcomeUnknown` (retry with the same request_id), never `Starting`.
async fn detached<A: BoxApi, T: Send + 'static, F>(
    app: &Arc<App<A>>,
    order: bool,
    f: impl FnOnce(Arc<App<A>>) -> F,
) -> ApiResult<T>
where
    F: Future<Output = ApiResult<T>> + Send + 'static,
{
    let slots = if order {
        &app.detached_orders
    } else {
        &app.detached_keys
    };
    let Ok(permit) = slots.clone().try_acquire_owned() else {
        return Err(busy());
    };
    let fut = f(app.clone());
    let task = tokio::spawn(async move {
        let _permit = permit;
        fut.await
    });
    let lost = |what: &str| {
        if order {
            api_error(
                ApiErrorCode::OutcomeUnknown,
                format!("{what}; retry with the same request_id"),
            )
        } else {
            api_error(ApiErrorCode::Starting, what)
        }
    };
    match tokio::time::timeout(app.limits.request_timeout(), task).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(lost("internal task failed")),
        Err(_) => Err(lost("still processing")),
    }
}

async fn handle<A: BoxApi>(
    app: Arc<App<A>>,
    surface: Surface,
    peer: Option<PeerIdentity>,
    conn: Arc<PerConnection>,
    req: Request<Incoming>,
) -> Result<Resp, Infallible> {
    if surface == Surface::KeysHost && !host_ok(&req, &app.served_keys_host) {
        return Ok(error(surface, &malformed("wrong host")));
    }
    let method = req.method().as_str().to_owned();
    let r = match route(surface, &method, req.uri().path()) {
        Ok(r) => r,
        Err(RouteError::NotFound) => {
            return Ok(error(
                surface,
                &api_error(ApiErrorCode::NotFound, "no such route"),
            ))
        }
        Err(RouteError::MethodNotAllowed) => {
            let mut resp = error(surface, &malformed("method not allowed"));
            *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            return Ok(resp);
        }
    };
    // The keys page is only for browsers PB sent. Before anything is read or answered: a page file redirects, any other
    // route answers an empty 403. No request is an exception, whoever it names.
    if surface == Surface::KeysHost && !r.open_without_visit() && !app.entry.visiting(req.headers())
    {
        return Ok(match &r {
            Route::Static(_) => to_pb(&app.entry, req.headers(), false),
            _ => forbidden(),
        });
    }
    match &r {
        Route::Enter => {
            return Ok(enter(&app.entry, req.headers(), req.uri().query()));
        }
        Route::EnterScript => return Ok(file(keys_ui::ENTER_SCRIPT)),
        Route::Leave => return Ok(leave(&app.entry, req.headers(), req.uri().query())),
        Route::EnterTicket => {
            let headers = req.headers().clone();
            let body = read_body(req.into_body(), 1024, app.limits.request_timeout()).await;
            return Ok(match body {
                Ok(b) => enter_ticket(&app.entry, &headers, &b),
                Err(_) => forbidden(),
            });
        }
        // Served before the box is ready: it depends on nothing but this process.
        Route::PageEntry => {
            let max = app.limits.max_body_bytes;
            let body = read_body(req.into_body(), max, app.limits.request_timeout()).await;
            return Ok(outcome(
                surface,
                body.and_then(|b| page_entry(app.as_ref(), &b)),
            ));
        }
        Route::Static(path) => {
            let page = matches!(path.as_str(), "/" | "/index.html");
            if let Some(theme) = entry::theme_of(req.headers()).filter(|_| page) {
                let a = keys_ui::index_in(theme);
                let body = Bytes::from_static(a.body);
                return Ok(respond(surface, StatusCode::OK, a.content_type, body));
            }
            return Ok(match app.api.static_asset(path) {
                Some(a) => respond(
                    surface,
                    StatusCode::OK,
                    a.content_type,
                    Bytes::from_static(a.body),
                ),
                None => error(surface, &api_error(ApiErrorCode::NotFound, "no such file")),
            });
        }
        // §63.6: served while the first boot waits for the trust anchor, so before the ready gate. Same nonce rule and
        // NSM cap as /.well-known/attestation.
        Route::LoginAuthority => {
            let deadline = app.limits.request_timeout();
            return Ok(match attestation_nonce(req.uri().query()) {
                Ok(n) => match app.attestations.clone().try_acquire_owned() {
                    Ok(_permit) => {
                        outcome(surface, bounded(deadline, app.api.login_authority(n)).await)
                    }
                    Err(_) => error(surface, &busy()),
                },
                Err(e) => error(surface, &e),
            });
        }
        Route::WellKnownWebauthn => {
            return Ok(respond_shareable(
                surface,
                StatusCode::OK,
                "application/json",
                app.well_known.clone(),
            ))
        }
        // The keys page reads its PB callback URLs here at start (public data from the measured config).
        Route::KeysPageConfig => {
            let body = app.keys_page.get().cloned().unwrap_or_else(|| {
                Bytes::from_static(br#"{"door_ips":[],"link_callbacks":[],"v":1}"#)
            });
            return Ok(respond_shareable(
                surface,
                StatusCode::OK,
                "application/json",
                body,
            ));
        }
        // FORMATS §5 item 5: "`GET /v1/keys-hosts` is served on the PB mTLS listener only. It answers
        // `api::KeysHostsResponse { keys_hosts: [string] }`, exactly `BoxConfig.keys_hosts` in config order, with no
        // other field (unknown fields are refused, as everywhere). The same path on the keys-host surface answers
        // 404, any other method 405, and a non-PB client certificate is refused by the listener. There is no write
        // route." The body is fixed at start from the measured config, so it is served before the box is ready.
        Route::KeysHosts => {
            return Ok(respond(
                surface,
                StatusCode::OK,
                "application/json",
                app.keys_hosts.clone(),
            ));
        }
        _ => {}
    }
    if !app.ready.load(Ordering::SeqCst) {
        return Ok(error(
            surface,
            &api_error(ApiErrorCode::Starting, "box is starting"),
        ));
    }
    let deadline = app.limits.request_timeout();
    // Challenge issuing (registration and link, both PB-only, §71.43–§71.45) shares the challenge store's buckets.
    if matches!(
        r,
        Route::RegistrationChallenge
            | Route::LinkChallenge
            | Route::RecoveryChallenge
            | Route::MyEventsChallenge
    ) && !(conn.try_take(app.limits.challenges_per_connection) && app.challenges.try_take())
    {
        return Ok(error(surface, &busy()));
    }
    if matches!(r, Route::KeysCsr | Route::KeysCert | Route::AcmeChallenge)
        && !(conn.try_take(app.limits.challenges_per_connection) && app.keys_cert_bucket.try_take())
    {
        return Ok(error(surface, &busy()));
    }
    let query = req.uri().query().map(str::to_owned);
    let body = if req.method() == Method::POST {
        match read_body(req.into_body(), app.limits.max_body_bytes, deadline).await {
            Ok(b) => b,
            Err(e) => return Ok(error(surface, &e)),
        }
    } else {
        Bytes::new()
    };
    let resp = match r {
        Route::Attestation => match attestation_nonce(query.as_deref()) {
            Ok(n) => match app.attestations.clone().try_acquire_owned() {
                Ok(_permit) => outcome(surface, bounded(deadline, app.api.attestation(n)).await),
                Err(_) => error(surface, &busy()),
            },
            Err(e) => error(surface, &e),
        },
        // §43.6: same nonce rule, and the same NSM cap (the read-out carries an attestation document).
        Route::AwsSettings => match attestation_nonce(query.as_deref()) {
            Ok(n) => match app.attestations.clone().try_acquire_owned() {
                Ok(_permit) => outcome(surface, bounded(deadline, app.api.aws_settings(n)).await),
                Err(_) => error(surface, &busy()),
            },
            Err(e) => error(surface, &e),
        },
        // SPEC-TLS-11 1-lite: public data only (a CSR; a CA-issued chain the box checks before installing).
        Route::KeysCsr => match app.keys_cert.get() {
            Some(k) => outcome(surface, k.csr()),
            None => error(surface, &api_error(ApiErrorCode::Starting, "not wired")),
        },
        Route::AcmeChallenge => match app.keys_cert.get() {
            Some(k) => outcome(surface, k.post_challenge(&body)),
            None => error(surface, &api_error(ApiErrorCode::Starting, "not wired")),
        },
        Route::KeysCert => match app.keys_cert.get() {
            // Parsing and chain building off the async workers.
            Some(k) => {
                let k = k.clone();
                let b = body.clone();
                match tokio::task::spawn_blocking(move || k.install(&b)).await {
                    Ok(r) => outcome(surface, r),
                    Err(_) => error(surface, &busy()),
                }
            }
            None => error(surface, &api_error(ApiErrorCode::Starting, "not wired")),
        },
        // §71.43–§71.45: PB-only routes, each with the verified PB caller as the challenge's origin.
        Route::RegistrationChallenge => match (peer.clone(), parse(&body, VAt::Top)) {
            (Some(c), Ok(x)) => outcome(
                surface,
                detached(&app, false, |a| async move {
                    a.api.registration_challenge(c, x).await
                })
                .await,
            ),
            (None, _) => error(
                surface,
                &api_error(ApiErrorCode::Starting, "no verified caller"),
            ),
            (_, Err(e)) => error(surface, &e),
        },
        Route::RegistrationChallengeStatus => match (peer.clone(), parse(&body, VAt::Top)) {
            (Some(c), Ok(x)) => outcome(
                surface,
                detached(&app, false, |a| async move {
                    a.api.challenge_status(c, x).await
                })
                .await,
            ),
            (None, _) => error(
                surface,
                &api_error(ApiErrorCode::Starting, "no verified caller"),
            ),
            (_, Err(e)) => error(surface, &e),
        },
        Route::LinkChallenge => match (peer.clone(), parse(&body, VAt::Top)) {
            (Some(c), Ok(x)) => outcome(
                surface,
                detached(
                    &app,
                    false,
                    |a| async move { a.api.link_challenge(c, x).await },
                )
                .await,
            ),
            (None, _) => error(
                surface,
                &api_error(ApiErrorCode::Starting, "no verified caller"),
            ),
            (_, Err(e)) => error(surface, &e),
        },
        Route::RecoveryChallenge => match (peer.clone(), parse(&body, VAt::Top)) {
            (Some(c), Ok(x)) => outcome(
                surface,
                detached(&app, false, |a| async move {
                    a.api.recovery_challenge(c, x).await
                })
                .await,
            ),
            (None, _) => error(
                surface,
                &api_error(ApiErrorCode::Starting, "no verified caller"),
            ),
            (_, Err(e)) => error(surface, &e),
        },
        Route::Link => match parse(&body, VAt::Top) {
            Ok(x) => outcome(
                surface,
                detached(&app, false, |a| async move { a.api.link(x).await }).await,
            ),
            Err(e) => error(surface, &e),
        },
        Route::Registration => match parse(&body, VAt::Top) {
            Ok(x) => outcome(
                surface,
                detached(&app, false, |a| async move { a.api.register(x).await }).await,
            ),
            Err(e) => error(surface, &e),
        },
        Route::Statements => match parse::<pb_formats::api::SubmitStatement>(&body, VAt::Top) {
            // Decided before any other check, and before the pasted secret goes anywhere.
            Ok(x) if !app.statement_fits(surface, &x.signed.statement) => outcome(
                surface,
                Ok(StatementOutcome::Refused {
                    refusal: StatementRefusal::NotAllowedForIdentity,
                }),
            ),
            // FORMATS §35.4: rule-book statements go only to /v1/rulebooks; refused here before any signature or
            // origin check, because routing is structural.
            Ok(x)
                if matches!(
                    x.signed.statement.body,
                    pb_formats::statement::StatementBody::RuleBookVersion { .. }
                ) =>
            {
                error(
                    surface,
                    &malformed("rule-book statements go to /v1/rulebooks"),
                )
            }
            // FORMATS §71.146: a read statement is never a state change; only the read route takes it.
            Ok(x)
                if matches!(
                    x.signed.statement.body,
                    pb_formats::statement::StatementBody::ReadMyEvents { .. }
                ) =>
            {
                error(surface, &malformed("read statements go to /v1/my-events"))
            }
            Ok(x) => outcome(
                surface,
                detached(
                    &app,
                    false,
                    |a| async move { a.api.submit_statement(x).await },
                )
                .await,
            ),
            Err(e) => error(surface, &e),
        },
        Route::MyEventsChallenge => {
            let host = app.served_keys_host.clone();
            outcome(
                surface,
                bounded(deadline, app.api.my_events_challenge(host)).await,
            )
        }
        Route::MyEvents => match parse::<pb_formats::api::MyEventsRequest>(&body, VAt::Top) {
            // The same answer as any refused read.
            Ok(x) if app.is_canary(&x.signed.statement.identity) => {
                error(surface, &malformed("read refused"))
            }
            Ok(x) => {
                let host = app.served_keys_host.clone();
                outcome(
                    surface,
                    detached(
                        &app,
                        false,
                        |a| async move { a.api.my_events(host, x).await },
                    )
                    .await,
                )
            }
            Err(e) => error(surface, &e),
        },
        Route::RuleBooks => match parse(&body, VAt::RuleBook) {
            Ok(x) => outcome(
                surface,
                detached(
                    &app,
                    false,
                    |a| async move { a.api.submit_rulebook(x).await },
                )
                .await,
            ),
            Err(e) => error(surface, &e),
        },
        Route::Recovery => match parse(&body, VAt::Top) {
            Ok(x) => outcome(
                surface,
                detached(&app, false, |a| async move { a.api.recover(x).await }).await,
            ),
            Err(e) => error(surface, &e),
        },
        Route::Identity(id) => outcome(surface, bounded(deadline, app.api.identity(id)).await),
        Route::Key(k) => outcome(surface, bounded(deadline, app.api.key(k)).await),
        Route::Enforced(t) => outcome(surface, bounded(deadline, app.api.enforced(t)).await),
        // Detached: the fund's rule book is re-read, which may sign a record and must then run to its end.
        Route::Integrations => match tenant_param(query.as_deref()) {
            Ok(t) => outcome(
                surface,
                detached(&app, false, |a| async move { a.api.integrations(t).await }).await,
            ),
            Err(e) => error(surface, &e),
        },
        Route::Orders | Route::OrdersCancel | Route::OrdersAmend => {
            let order = match r {
                Route::OrdersCancel => {
                    parse_body::<CancelRequest>(&body, VAt::Top).map(OrderRequest::from)
                }
                Route::OrdersAmend => {
                    parse_body::<AmendRequest>(&body, VAt::Top).map(OrderRequest::from)
                }
                _ => parse_body::<OrderRequest>(&body, VAt::Top).and_then(|o| match o.change {
                    None => Ok(o),
                    Some(_) => Err(api_error(
                        ApiErrorCode::Malformed,
                        "change is not part of a new order",
                    )),
                }),
            }
            .and_then(with_ids);
            match (peer, order) {
                (Some(caller), Ok(x)) => outcome(
                    surface,
                    detached(&app, true, |a| async move { a.api.order(caller, x).await }).await,
                ),
                (None, _) => error(
                    surface,
                    &api_error(ApiErrorCode::Starting, "no verified caller"),
                ),
                (_, Err(e)) => error(surface, &e),
            }
        }
        Route::Static(_)
        | Route::WellKnownWebauthn
        | Route::KeysPageConfig
        | Route::KeysHosts
        | Route::PageEntry
        | Route::Enter
        | Route::EnterScript
        | Route::EnterTicket
        | Route::Leave
        | Route::LoginAuthority => {
            unreachable!("answered above")
        }
    };
    Ok(resp)
}

/// Accept on `listener` forever: handshake (with deadline), then HTTP/1.1. At most `max_connections` at once;
/// further connections are closed immediately.
/// One listener's loop. A connection still in its TLS handshake (unauthenticated) holds only a handshake permit, from
/// its own smaller pool; a connection slot is taken only once the handshake has succeeded (§64.10). So stalled
/// handshakes can never use up the slots of established connections (enrolled PB on the orders surface).
pub async fn serve<A: BoxApi>(
    app: Arc<App<A>>,
    listener: Listener,
    handshaker: Handshaker,
    surface: Surface,
    max_handshakes: usize,
    max_connections: usize,
    limits: Limits,
) {
    let handshakes = Arc::new(Semaphore::new(max_handshakes));
    let slots = Arc::new(Semaphore::new(max_connections));
    let canary_slots = Arc::new(Semaphore::new(MAX_CANARY_CONNECTIONS));
    let handshaker = handshaker.with_timeout(limits.handshake_timeout());
    loop {
        let raw = match listener.accept().await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(handshake_permit) = handshakes.clone().try_acquire_owned() else {
            drop(raw);
            continue;
        };
        let (app, hs, limits, slots, canary_slots) = (
            app.clone(),
            handshaker.clone(),
            limits.clone(),
            slots.clone(),
            canary_slots.clone(),
        );
        tokio::spawn(async move {
            let accepted = hs.handshake(raw).await;
            drop(handshake_permit);
            let Ok(accepted) = accepted else {
                return;
            };
            // SPEC-TLS-11 / FORMATS 71.84: an ACME tls-alpn-01 validation got its challenge certificate in the
            // handshake; it gets nothing else (closed here, no HTTP).
            if accepted.acme_challenge {
                return;
            }
            // The certificate decides whose routes the whole connection gets, never anything in a request.
            let surface = if accepted.canary {
                Surface::Canary
            } else {
                surface
            };
            let _canary_permit = if accepted.canary {
                let Ok(p) = canary_slots.try_acquire_owned() else {
                    return;
                };
                Some(p)
            } else {
                None
            };
            let Ok(_permit) = slots.try_acquire_owned() else {
                return;
            };
            let peer = accepted.peer.clone();
            let conn_state = Arc::new(PerConnection::default());
            let io = hyper_util::rt::TokioIo::new(accepted.stream);
            let svc = hyper::service::service_fn(move |req| {
                handle(app.clone(), surface, peer.clone(), conn_state.clone(), req)
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(limits.header_timeout())
                .max_buf_size(16 * 1024)
                .serve_connection(io, svc);
            let _ = tokio::time::timeout(limits.connection_lifetime(), conn).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // FORMATS §5 item 5: the body is exactly `BoxConfig.keys_hosts` in config order, and nothing else.
    #[test]
    fn formats_5_5_keys_hosts_body_is_the_config_list_in_order() {
        let hosts = [
            "keys.tenant-c.example".to_string(),
            "keys.example.org".to_string(),
            "keys.b.example".to_string(),
        ];
        let app = App::new(
            crate::ports::NotWired,
            "keys.example.org",
            &[],
            &hosts,
            &Limits::default(),
        );
        assert_eq!(
            &app.keys_hosts[..],
            br#"{"keys_hosts":["keys.tenant-c.example","keys.example.org","keys.b.example"]}"#
        );
        let back: KeysHostsResponse = serde_json::from_slice(&app.keys_hosts).unwrap();
        assert_eq!(back.keys_hosts, hosts);
    }

    // FORMATS §5 item 5: "with no other field (unknown fields are refused, as everywhere)".
    #[test]
    fn formats_5_5_keys_hosts_response_refuses_unknown_fields() {
        for body in [
            r#"{"keys_hosts":["keys.example.org"],"v":1}"#,
            r#"{"keys_hosts":["keys.example.org"],"extra":null}"#,
            r#"{}"#,
            r#"{"keys_hosts":"keys.example.org"}"#,
        ] {
            assert!(
                serde_json::from_str::<KeysHostsResponse>(body).is_err(),
                "{body}"
            );
        }
        assert!(serde_json::from_str::<KeysHostsResponse>(r#"{"keys_hosts":[]}"#).is_ok());
    }

    // FORMATS §12 (api.rs): 400 malformed, 404 not found, 503 starting / dependency unreachable / outcome unknown /
    // busy (§70.3: still loading state the request needs; retry).
    #[test]
    fn every_error_code_has_its_status() {
        use ApiErrorCode::*;
        let cases = [
            (Malformed, 400),
            (UnsupportedVersion, 400),
            (NotFound, 404),
            (Starting, 503),
            (S3Unavailable, 503),
            (LedgerUnavailable, 503),
            (KmsUnavailable, 503),
            (OutcomeUnknown, 503),
            (RequestIdConflict, 409),
            (ExchangeUnavailable, 503),
            (Busy, 503),
        ];
        for (code, status) in cases {
            assert_eq!(status_of(code).as_u16(), status, "{code:?}");
        }
    }
}
