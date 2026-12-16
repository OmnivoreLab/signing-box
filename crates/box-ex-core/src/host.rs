//! Which exchange server a key is used at: the one its signed connect statement names or, for a key an
//! older box version connected before statements named one, the one that version used; and only while the exchange's integration in
//! force lists it. The single decision point.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use pb_formats::common::{is_exchange_host, TenantId};
use pb_formats::integration::Integration;
use pb_formats::keys::{KeyRecord, KeyStatus, KeyVerification};
use pb_formats::statement::StatementBody;
use pb_formats::{Exchange, IdentityId};
use serde::Deserialize;

use crate::adapter::Sent;

/// The exchange server a key belongs to. Only [`server_of_connect`], [`server_of_key`] and [`OldKeyServer::now`] hand
/// one out. Nothing is sent to it before [`NamedServer::approve`] gives its [`KeyServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedServer {
    exchange: Exchange,
    host: String,
    /// From the pinned block of older keys, not from a signed statement: only an integration entry approves it.
    pinned: bool,
}

impl NamedServer {
    fn new(exchange: Exchange, host: &str) -> Option<Self> {
        is_exchange_host(host).then(|| NamedServer {
            exchange,
            host: host.to_string(),
            pinned: false,
        })
    }
    pub fn exchange(&self) -> Exchange {
        self.exchange
    }
    /// A bare lowercase DNS name, always dialled on 443.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The server as the key may use it now.
    pub fn approve(&self, by: &Approval) -> Result<KeyServer, NotApproved> {
        let facts = match by {
            Approval::Nothing => return Err(NotApproved::NotListed),
            Approval::ConfigRoots if self.pinned => return Err(NotApproved::NotListed),
            Approval::ConfigRoots => None,
            Approval::Entry { in_force, newest } => {
                match in_force.as_ref().and_then(|e| e.facts_of(self)) {
                    Some(f) => Some(f.clone()),
                    None if newest.facts_of(self).is_some() => return Err(NotApproved::Waiting),
                    None => return Err(NotApproved::NotListed),
                }
            }
        };
        Ok(KeyServer {
            exchange: self.exchange,
            host: self.host.clone(),
            facts,
        })
    }
}

/// Why a server may not be used now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotApproved {
    /// No integration in force lists it, nor does a newer one.
    NotListed,
    /// The exchange's newest integration lists it. It was activated without the waiting period, the fund's rule book
    /// does not accept that, and the period is not over.
    Waiting,
}

/// What the release log says about one exchange's servers for one fund, from a read made for this use.
#[derive(Clone, Debug)]
pub enum Approval {
    Entry {
        /// The integration in force for the fund, if it has one.
        in_force: Option<Entry>,
        /// The newest activated one: the same, unless the fund has to wait for it. It approves nothing.
        newest: Entry,
    },
    /// Only on the development log, and only for an exchange whose integration that log never activated: the server
    /// the connect statement names counts, and the image config has the exchange's TLS roots. Never for an older key.
    ConfigRoots,
    /// No integration, or one the box refuses: no server of the exchange is used.
    Nothing,
}

/// An integration the box has checked, its TLS roots included.
#[derive(Clone, Debug)]
pub struct Entry {
    exchange: Exchange,
    hosts: BTreeMap<String, Arc<HostFacts>>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct HostFacts {
    /// DER.
    roots: Vec<Vec<u8>>,
    tighten: Tighten,
}

impl Entry {
    /// `usable_root`: whether a DER certificate is one a TLS connection can be anchored in. One root of one host that
    /// is not refuses the whole entry.
    pub fn load(
        integration: &Integration,
        usable_root: impl Fn(&[u8]) -> Result<(), String>,
    ) -> Result<Self, String> {
        let tighten = Tighten::of(integration);
        let mut hosts = BTreeMap::new();
        for h in &integration.hosts {
            let mut roots = Vec::with_capacity(h.tls_roots.len());
            for (i, r) in h.tls_roots.iter().enumerate() {
                let der = r
                    .decode()
                    .map_err(|_| format!("{} root {i}: not base64url", h.api))?;
                usable_root(&der).map_err(|e| format!("{} root {i}: {e}", h.api))?;
                roots.push(der);
            }
            if roots.is_empty() {
                return Err(format!("{}: no root", h.api));
            }
            let tighten = tighten.clone();
            hosts.insert(h.api.clone(), Arc::new(HostFacts { roots, tighten }));
        }
        Ok(Entry {
            exchange: integration.exchange,
            hosts,
        })
    }

    fn facts_of(&self, server: &NamedServer) -> Option<&Arc<HostFacts>> {
        self.hosts
            .get(&server.host)
            .filter(|_| self.exchange == server.exchange)
    }
}

/// A server a key may be used at, with the TLS roots that count for this exchange and this host only. Only
/// [`NamedServer::approve`] makes one, and nothing reaches an exchange without one. Two with other roots or rules are
/// never equal, so nothing kept for one is used for the other.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyServer {
    exchange: Exchange,
    host: String,
    /// `None` under [`Approval::ConfigRoots`].
    facts: Option<Arc<HostFacts>>,
}

impl KeyServer {
    pub fn exchange(&self) -> Exchange {
        self.exchange
    }
    /// A bare lowercase DNS name, always dialled on 443.
    pub fn host(&self) -> &str {
        &self.host
    }
    /// The only roots (DER) its certificate may chain to. `None`: the image config's, on the development log.
    pub fn roots(&self) -> Option<&[Vec<u8>]> {
        self.facts.as_ref().map(|f| f.roots.as_slice())
    }
    /// What the integration makes stricter in the exchange's adapter.
    pub fn tighten(&self) -> Tighten {
        self.facts
            .as_ref()
            .map(|f| f.tighten.clone())
            .unwrap_or_default()
    }
}

/// What an integration changes in an adapter. Each answer starts from the value in code and can only be stricter: what
/// an integration says beyond that has no effect. The default changes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Tighten {
    not_definite: BTreeSet<String>,
    recv_window_ms: Option<u32>,
    settle_window_ms: u32,
    /// Lowercase.
    refuse_permissions: BTreeSet<String>,
}

impl Tighten {
    pub fn of(i: &Integration) -> Self {
        Tighten {
            not_definite: i.not_definite.iter().cloned().collect(),
            recv_window_ms: i.recv_window_ms,
            settle_window_ms: i.settle_window_ms,
            refuse_permissions: i
                .refuse_permissions
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Whether `code` means the order was certainly not placed: only if the code says so (`in_code`) and the
    /// integration does not take it off the list.
    pub fn is_definite_refusal(&self, code: &str, in_code: bool) -> bool {
        in_code && !self.not_definite.contains(code)
    }

    /// The receive window to send: the shorter of the one in code and the integration's.
    pub fn recv_window_ms(&self, in_code: u64) -> u64 {
        self.recv_window_ms
            .map_or(in_code, |w| u64::from(w).min(in_code))
    }

    /// How long "not found" must repeat: the longer of the one in code and the integration's.
    pub fn settle_window(&self, in_code: Duration) -> Duration {
        in_code.max(Duration::from_millis(u64::from(self.settle_window_ms)))
    }

    /// Whether a key with the permission `name` is refused: one refused in code (`in_code`) or by the integration. Case
    /// is ignored. `false` allows nothing by itself: which names may trade is in code.
    pub fn refuses_permission(&self, name: &str, in_code: bool) -> bool {
        in_code || self.refuse_permissions.contains(&name.to_ascii_lowercase())
    }

    /// The exchange's answer to a sent order, cancel or amend, as the adapter mapped it by its own list of definite
    /// refusals: one the integration takes off that list leaves the outcome unknown.
    pub fn outcome(&self, sent: Sent) -> Sent {
        match sent {
            Sent::Rejected { code } if !self.is_definite_refusal(&code, true) => Sent::Unknown,
            sent => sent,
        }
    }

    /// The adapter's report on a key that holds the permissions `granted`, in the exchange's own names: with one the
    /// integration refuses, the key can do more than trade.
    pub fn key_check<N: AsRef<str>>(
        &self,
        granted: impl IntoIterator<Item = N>,
        mut report: KeyVerification,
    ) -> KeyVerification {
        if granted
            .into_iter()
            .any(|n| self.refuses_permission(n.as_ref(), false))
        {
            report.trade_only = false;
        }
        report
    }
}

/// The server a connect statement names. The caller must have verified the statement's signature and that its signer
/// may act for the tenant. `None`: no server, a malformed one, or not a connect.
pub fn server_of_connect(body: &StatementBody) -> Option<NamedServer> {
    match body {
        StatementBody::ConnectKey {
            exchange,
            exchange_host: Some(host),
            ..
        }
        | StatementBody::ConnectKeyNewTenant {
            exchange,
            exchange_host: Some(host),
            ..
        } => NamedServer::new(*exchange, host),
        _ => None,
    }
}

/// The server of a key used for `tenant`: the one its verified record carries from the connect statement, and only for
/// the tenant that statement named. `None`: the key cannot be used for `tenant`.
pub fn server_of_key(key: &KeyRecord, tenant: &TenantId) -> Option<NamedServer> {
    if key.host_tenant.as_ref() != Some(tenant) {
        return None;
    }
    NamedServer::new(key.exchange, key.exchange_host.as_deref()?)
}

/// The keys connected before connect statements named a server, as the measured box config pins them. Without this
/// block such a key has no server.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OldKeys {
    /// PCR0s (lowercase hex) of the older box versions whose measured config used exactly `servers`.
    pub boxes: Vec<String>,
    pub servers: Vec<OldServer>,
}

/// The server those versions used for one exchange.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OldServer {
    pub exchange: Exchange,
    pub host: String,
}

impl OldKeys {
    /// Whether the block is well formed, for the config check at boot.
    pub fn check(&self) -> Result<(), &'static str> {
        let pcr0 = |p: &String| {
            p.len() == 96
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.boxes.is_empty() || !self.boxes.iter().all(pcr0) {
            return Err("boxes must be PCR0s, 96 lowercase hex characters each");
        }
        if self.servers.is_empty() || !self.servers.iter().all(|s| is_exchange_host(&s.host)) {
            return Err("servers must be bare lowercase DNS names");
        }
        let twice = |(i, s): (usize, &OldServer)| {
            self.servers[..i].iter().any(|o| o.exchange == s.exchange)
        };
        if self.servers.iter().enumerate().any(twice) {
            return Err("servers lists an exchange twice");
        }
        Ok(())
    }
}

/// The server an older box version used a key at. It counts only through [`OldKeyServer::now`], at each use, and like any
/// other only while it is approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OldKeyServer {
    server: NamedServer,
    owner: IdentityId,
}

/// What a key's verified record proves about its server under an older box version. `signed_under`: whether the last
/// signed statement in the key's chain was stored while the box version with this PCR0 was in force. `None`: the key
/// names a server itself, is not Active, is not attached to `tenant`, or was not left so by a pinned version.
pub fn server_of_old_key(
    key: &KeyRecord,
    tenant: &TenantId,
    old: &OldKeys,
    signed_under: impl Fn(&str) -> bool,
) -> Option<OldKeyServer> {
    if key.host_tenant.is_some()
        || key.exchange_host.is_some()
        || key.tenant.as_ref() != Some(tenant)
        || key.status != KeyStatus::Active
        || !old.boxes.iter().any(|pcr0| signed_under(pcr0))
    {
        return None;
    }
    let pinned = old.servers.iter().find(|s| s.exchange == key.exchange)?;
    Some(OldKeyServer {
        server: NamedServer {
            pinned: true,
            ..NamedServer::new(key.exchange, &pinned.host)?
        },
        owner: key.owner.clone(),
    })
}

impl OldKeyServer {
    /// The server, if the key may still be used there now. `approvers`: those of the tenant's enforced rule book; the
    /// key's owner, who signed its attachment, must be one. It still needs [`NamedServer::approve`], by an integration entry.
    pub fn now(&self, approvers: &[IdentityId]) -> Option<NamedServer> {
        approvers.contains(&self.owner).then(|| self.server.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::statement::Statement;
    use pb_formats::Hash32;

    fn connect(vector: &str) -> StatementBody {
        let v: serde_json::Value = serde_json::from_str(vector).unwrap_or_default();
        let st: Statement =
            serde_json::from_value(v["object"].clone()).unwrap_or_else(|e| panic!("vector: {e}"));
        st.body
    }

    const BAD: [&str; 6] = [
        "",
        "127.0.0.1",
        "api.bybit.example:443",
        "https://api.bybit.example",
        "api.bybit.example.",
        "API.bybit.example",
    ];

    #[test]
    fn a_connect_names_its_server_or_has_none() {
        for (with, without) in [
            (
                include_str!("../../pb-formats/vectors/statement.connect_key_exchange_host.json"),
                include_str!("../../pb-formats/vectors/statement.connect_key.json"),
            ),
            (
                include_str!(
                    "../../pb-formats/vectors/statement.connect_key_new_tenant_exchange_host.json"
                ),
                include_str!("../../pb-formats/vectors/statement.connect_key_new_tenant.json"),
            ),
        ] {
            let body = connect(with);
            let got = server_of_connect(&body).map(|s| (s.exchange(), s.host().to_string()));
            assert_eq!(got, Some((Exchange::Bybit, "api.eu.bybit.example".into())));
            assert_eq!(server_of_connect(&connect(without)), None);
            for bad in BAD {
                let mut b = body.clone();
                if let StatementBody::ConnectKey { exchange_host, .. }
                | StatementBody::ConnectKeyNewTenant { exchange_host, .. } = &mut b
                {
                    *exchange_host = Some(bad.into());
                }
                assert_eq!(server_of_connect(&b), None, "{bad:?}");
            }
        }
    }

    #[test]
    fn a_key_has_its_server_only_for_the_tenant_it_was_connected_for() {
        let mut key: KeyRecord = serde_json::from_str(include_str!(
            "../../box-main/tests/fixtures/key-record.without-host.json"
        ))
        .unwrap_or_else(|e| panic!("fixture: {e}"));
        let (fund, other) = (Hash32::of(b"fund"), Hash32::of(b"other"));
        key.tenant = Some(fund.clone());
        assert_eq!(server_of_key(&key, &fund), None, "an old record");
        key.exchange_host = Some("api.bybit.example".into());
        assert_eq!(server_of_key(&key, &fund), None, "no tenant named");
        key.host_tenant = Some(fund.clone());
        let got = server_of_key(&key, &fund).map(|s| (s.exchange(), s.host().to_string()));
        assert_eq!(got, Some((key.exchange, "api.bybit.example".into())));
        key.tenant = Some(other.clone());
        assert_eq!(server_of_key(&key, &other), None, "moved to another tenant");
        for bad in BAD {
            key.exchange_host = Some(bad.into());
            assert_eq!(server_of_key(&key, &fund), None, "{bad:?}");
        }
    }

    const OLD_BOX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn old_keys() -> OldKeys {
        OldKeys {
            boxes: vec![OLD_BOX.into()],
            servers: vec![OldServer {
                exchange: Exchange::Bybit,
                host: "api.bybit.example".into(),
            }],
        }
    }

    /// A record as the older version left it: Active, attached, no server.
    fn old_record() -> (KeyRecord, TenantId) {
        let key: KeyRecord = serde_json::from_str(include_str!(
            "../../box-main/tests/fixtures/key-record.without-host.json"
        ))
        .unwrap_or_else(|e| panic!("fixture: {e}"));
        let fund = key.tenant.clone().unwrap_or_else(|| panic!("attached"));
        (key, fund)
    }

    #[test]
    fn an_old_key_keeps_the_server_the_older_version_used() {
        let (key, fund) = old_record();
        let old = server_of_old_key(&key, &fund, &old_keys(), |p| p == OLD_BOX);
        let old = old.unwrap_or_else(|| panic!("no server"));
        let approvers = [Hash32::of(b"someone"), key.owner.clone()];
        assert_eq!(old.now(&approvers[..1]), None, "not an approver");
        assert_eq!(old.now(&[]), None, "no approver");
        let server = old.now(&approvers).unwrap_or_else(|| panic!("approver"));
        let good = [("api.bybit.example", ROOT), ("api.eu.bybit.example", ROOT)];
        let got = server.approve(&in_force(&integration(&good)));
        let got = got.map(|s| (s.exchange(), s.host().to_string()));
        assert_eq!(got, Ok((Exchange::Bybit, "api.bybit.example".into())));
        let mut other_exchange = integration(&good);
        other_exchange.exchange = Exchange::Okx;
        let waiting = Approval::Entry {
            in_force: None,
            newest: load(&integration(&good)),
        };
        for (why, by, want) in [
            ("no entry", Approval::Nothing, NotApproved::NotListed),
            (
                "the development log without an entry",
                Approval::ConfigRoots,
                NotApproved::NotListed,
            ),
            (
                "not listed",
                in_force(&integration(&good[1..])),
                NotApproved::NotListed,
            ),
            (
                "another exchange's entry",
                in_force(&other_exchange),
                NotApproved::NotListed,
            ),
            (
                "an entry without servers",
                in_force(&integration(&[])),
                NotApproved::NotListed,
            ),
            ("the fund waits for it", waiting, NotApproved::Waiting),
        ] {
            assert_eq!(server.approve(&by), Err(want), "{why}");
        }
    }

    #[test]
    fn an_old_key_has_no_server_unless_its_chain_proves_it() {
        let (key, fund) = old_record();
        let other = Hash32::of(b"other");
        type Edit = fn(&mut KeyRecord);
        let edits: [(&str, Edit); 9] = [
            ("names a server", |k| {
                k.exchange_host = Some("api.evil.example".into())
            }),
            ("names a fund", |k| k.host_tenant = k.tenant.clone()),
            ("not attached", |k| k.tenant = None),
            ("another fund", |k| k.tenant = Some(Hash32::of(b"other"))),
            ("never checked", |k| {
                k.status = KeyStatus::PendingVerification
            }),
            ("no key id", |k| k.status = KeyStatus::AwaitingKeyId),
            ("refused", |k| {
                k.status = KeyStatus::Refused { reason: "r".into() }
            }),
            ("removed", |k| k.status = KeyStatus::Removed),
            ("no pinned server", |k| k.exchange = Exchange::Okx),
        ];
        for (why, edit) in edits {
            let mut k = key.clone();
            edit(&mut k);
            let got = server_of_old_key(&k, &fund, &old_keys(), |_| true);
            assert_eq!(got, None, "{why}");
        }
        assert_eq!(server_of_old_key(&key, &other, &old_keys(), |_| true), None);
        let later = server_of_old_key(&key, &fund, &old_keys(), |_| false);
        assert_eq!(later, None, "signed under another version");
        for bad in BAD {
            let mut old = old_keys();
            old.servers[0].host = bad.into();
            let got = server_of_old_key(&key, &fund, &old, |_| true);
            assert_eq!(got, None, "{bad:?}");
        }
    }

    #[test]
    fn the_pinned_block_is_checked() {
        assert_eq!(old_keys().check(), Ok(()));
        type Edit = fn(&mut OldKeys);
        let edits: [(&str, Edit); 6] = [
            ("no version", |o| o.boxes.clear()),
            ("a short PCR0", |o| o.boxes.push("aa".into())),
            ("an uppercase PCR0", |o| {
                o.boxes[0] = o.boxes[0].to_uppercase()
            }),
            ("no server", |o| o.servers.clear()),
            ("a port", |o| {
                o.servers[0].host = "api.bybit.example:443".into()
            }),
            ("an exchange twice", |o| {
                o.servers.push(o.servers[0].clone())
            }),
        ];
        for (why, edit) in edits {
            let mut o = old_keys();
            edit(&mut o);
            assert!(o.check().is_err(), "{why}");
        }
    }

    const ROOT: &[u8] = &[0x30, 0x00];
    const OTHER_ROOT: &[u8] = &[0x30, 0x02, 0x05, 0x00];

    /// Bybit with these hosts. Each "certificate" is a bare DER sequence: whether one is usable is the caller's to say.
    fn integration(hosts: &[(&str, &[u8])]) -> Integration {
        let hosts: Vec<_> = hosts
            .iter()
            .map(|(api, root)| {
                serde_json::json!({
                    "api": api,
                    "private_stream": "stream.bybit.example",
                    "tls_roots": [pb_formats::B64u::encode(root)]
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "exchange": "bybit",
            "hosts": hosts,
            "settle_window_ms": 20000,
            "recv_window_ms": 3000,
            "not_definite": ["10002", "99999"],
            "refuse_permissions": ["Wallet:AccountTransfer"]
        }))
        .unwrap_or_else(|e| panic!("integration: {e}"))
    }

    fn load(i: &Integration) -> Entry {
        Entry::load(i, |_| Ok(())).unwrap_or_else(|e| panic!("entry: {e}"))
    }

    fn in_force(i: &Integration) -> Approval {
        Approval::Entry {
            in_force: Some(load(i)),
            newest: load(i),
        }
    }

    fn named(exchange: Exchange, host: &str) -> NamedServer {
        NamedServer::new(exchange, host).unwrap_or_else(|| panic!("{host}"))
    }

    #[test]
    fn only_a_server_listed_for_its_own_exchange_is_approved_with_its_own_roots() {
        let by = in_force(&integration(&[
            ("api.bybit.example", ROOT),
            ("api.eu.bybit.example", OTHER_ROOT),
        ]));
        for (exchange, host, root) in [
            (Exchange::Bybit, "api.bybit.example", Some(ROOT)),
            (Exchange::Bybit, "api.eu.bybit.example", Some(OTHER_ROOT)),
            (Exchange::Bybit, "api2.bybit.example", None),
            (Exchange::Bybit, "bybit.example", None),
            (Exchange::Bybit, "x.api.bybit.example", None),
            // A stream host is no server for requests.
            (Exchange::Bybit, "stream.bybit.example", None),
            // The same host under another exchange.
            (Exchange::Okx, "api.bybit.example", None),
        ] {
            let server = named(exchange, host);
            match (server.approve(&by), root) {
                (Ok(k), Some(root)) => {
                    assert_eq!((k.exchange(), k.host()), (exchange, host));
                    assert_eq!(k.roots(), Some([root.to_vec()].as_slice()));
                }
                (got, None) => assert_eq!(got, Err(NotApproved::NotListed), "{host}"),
                (got, _) => panic!("{host}: {got:?}"),
            }
            assert_eq!(
                server.approve(&Approval::Nothing),
                Err(NotApproved::NotListed)
            );
        }
    }

    /// A server only in an integration the fund has to wait for is refused as waiting; one that none lists is not
    /// listed.
    #[test]
    fn a_server_the_fund_has_to_wait_for_is_refused_as_waiting() {
        let newest = load(&integration(&[
            ("api.bybit.example", ROOT),
            ("api.eu.bybit.example", ROOT),
        ]));
        for (in_force, kept) in [
            (
                Some(load(&integration(&[("api.bybit.example", ROOT)]))),
                true,
            ),
            (None, false),
        ] {
            let by = Approval::Entry {
                in_force,
                newest: newest.clone(),
            };
            let at = |host| named(Exchange::Bybit, host).approve(&by).map(|_| ());
            let old = if kept {
                Ok(())
            } else {
                Err(NotApproved::Waiting)
            };
            assert_eq!(at("api.bybit.example"), old);
            assert_eq!(at("api.eu.bybit.example"), Err(NotApproved::Waiting));
            assert_eq!(at("api2.bybit.example"), Err(NotApproved::NotListed));
        }
    }

    #[test]
    fn one_unusable_root_of_one_host_refuses_the_whole_entry() {
        let i = integration(&[
            ("api.bybit.example", ROOT),
            ("api.eu.bybit.example", OTHER_ROOT),
        ]);
        assert!(Entry::load(&i, |_| Ok(())).is_ok());
        let only_first = |d: &[u8]| {
            if d == ROOT {
                Ok(())
            } else {
                Err("not a CA certificate".to_string())
            }
        };
        let e = Entry::load(&i, only_first).err().unwrap_or_default();
        assert_eq!(e, "api.eu.bybit.example root 0: not a CA certificate");
        let mut none = i.clone();
        none.hosts[0].tls_roots.clear();
        assert!(Entry::load(&none, |_| Ok(())).is_err(), "no root");
    }

    #[test]
    fn what_is_kept_for_one_entry_is_not_used_under_another() {
        let host = named(Exchange::Bybit, "api.bybit.example");
        let first = integration(&[("api.bybit.example", ROOT)]);
        let at = |i: &Integration| host.approve(&in_force(i));
        assert_eq!(at(&first), at(&first));
        assert_ne!(
            at(&first),
            at(&integration(&[("api.bybit.example", OTHER_ROOT)]))
        );
        let mut longer = first.clone();
        longer.settle_window_ms += 1;
        assert_ne!(at(&first), at(&longer));
        assert_ne!(at(&first), host.approve(&Approval::ConfigRoots));
    }

    #[test]
    fn an_integration_only_tightens() {
        let t = Tighten::of(&integration(&[("api.bybit.example", ROOT)]));
        // Definite in code and left alone; taken off the list; never on it.
        assert!(t.is_definite_refusal("10001", true));
        assert!(!t.is_definite_refusal("10002", true));
        assert!(!t.is_definite_refusal("10001", false));
        // 3 s: shorter than 5 s counts, longer than 2 s does not.
        assert_eq!(t.recv_window_ms(5_000), 3_000);
        assert_eq!(t.recv_window_ms(2_000), 2_000);
        // 20 s: longer than 15 s counts, shorter than 30 s does not.
        let s = Duration::from_secs;
        assert_eq!(t.settle_window(s(15)), s(20));
        assert_eq!(t.settle_window(s(30)), s(30));
        let rejected = |code: &str| Sent::Rejected { code: code.into() };
        assert_eq!(t.outcome(rejected("10001")), rejected("10001"));
        assert_eq!(t.outcome(rejected("10002")), Sent::Unknown);
        let accepted = Sent::Accepted {
            exchange_order_id: "10002".into(),
        };
        assert_eq!(t.outcome(accepted.clone()), accepted);
        assert!(t.refuses_permission("wallet:accounttransfer", false));
        assert!(t.refuses_permission("Wallet:Withdraw", true));
        assert!(!t.refuses_permission("Order", false));
    }

    #[test]
    fn without_an_integration_the_code_stands() {
        let t = Tighten::default();
        assert!(t.is_definite_refusal("10001", true));
        assert!(!t.is_definite_refusal("10001", false));
        assert_eq!(t.recv_window_ms(5_000), 5_000);
        let s = Duration::from_secs(15);
        assert_eq!(t.settle_window(s), s);
        assert!(t.refuses_permission("Withdraw", true));
        assert!(!t.refuses_permission("Order", false));
    }
}
