//! One exchange's integration: the exchange's own facts the box needs to speak to it, published in the release log
//! and activated like a release. It holds no trading limit and grants nothing: what a fund may trade comes from the
//! fund's own signed rule book. Where the box's code has its own value, the entry can only make the box stricter;
//! it has no field that could make it looser.

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Everything exchange-specific that is data, not code. Lists are strictly ascending, so one integration has one
/// encoding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Integration {
    pub exchange: Exchange,
    /// The exchange's own servers, by `api`. A key is used only at the `api` host its connect statement names, and
    /// only while that host is listed here.
    pub hosts: Vec<IntegrationHost>,
    /// How long "not found" must repeat before an unanswered order counts as not placed. The box uses the LONGER of
    /// this and its own.
    pub settle_window_ms: u32,
    /// The receive window sent with a request, where the exchange has one. The box uses the SHORTER of this and its
    /// own; None leaves its own.
    pub recv_window_ms: Option<u32>,
    /// Error codes the box must NOT take as proof that an order was not placed, whatever its code says.
    pub not_definite: Vec<String>,
    /// Names of key permissions the box must refuse, on top of those it refuses itself. Which names may trade is in
    /// the box's code only; a name neither knows is refused too.
    pub refuse_permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntegrationHost {
    /// REST host: a bare name, port 443.
    pub api: String,
    /// The private stream host that belongs to this `api` host, if the exchange has one.
    pub private_stream: Option<String>,
    /// The only TLS roots accepted from these two names, for this exchange and nowhere else: one DER certificate
    /// each, ordered by their SHA-256.
    pub tls_roots: Vec<B64u>,
}

/// Memory-safety ceilings, not exchange facts.
pub const MAX_INTEGRATION_HOSTS: usize = 64;
/// For each host.
pub const MAX_TLS_ROOTS: usize = 16;
pub const MAX_TLS_ROOT_LEN: usize = 8 * 1024;
pub const MAX_NAMES: usize = 1024;
pub const MAX_NAME_LEN: usize = 128;
/// A window outside these would refuse an order that may exist, or hold its slot for good.
pub const SETTLE_WINDOW_MS: std::ops::RangeInclusive<u32> = 5_000..=600_000;

/// Why an integration is refused by every reader.
#[derive(Clone, Debug, PartialEq)]
pub enum BadIntegration {
    Hosts(&'static str),
    TlsRoots(&'static str),
    Range(&'static str),
    Names(&'static str),
}

impl std::fmt::Display for BadIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BadIntegration::Hosts(w) => write!(f, "hosts: {w}"),
            BadIntegration::TlsRoots(w) => write!(f, "tls_roots: {w}"),
            BadIntegration::Range(w) => write!(f, "{w} is out of range"),
            BadIntegration::Names(w) => write!(
                f,
                "{w}: empty, too long, not printable, repeated or out of order"
            ),
        }
    }
}

impl std::error::Error for BadIntegration {}

/// Plain printable ASCII without spaces, strictly ascending.
fn names_ok(v: &[String]) -> bool {
    v.len() <= MAX_NAMES
        && v.iter().all(|n| {
            (1..=MAX_NAME_LEN).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_graphic())
        })
        && v.windows(2).all(|w| w[0] < w[1])
}

impl Integration {
    /// The checks every reader makes before the entry counts. They need nothing but the entry. Whether a TLS root
    /// is a usable certificate is checked by the tool that drafts it and again by the box when it loads it.
    pub fn check(&self) -> Result<(), BadIntegration> {
        if !(1..=MAX_INTEGRATION_HOSTS).contains(&self.hosts.len()) {
            return Err(BadIntegration::Hosts("none, or too many"));
        }
        if !self.hosts.iter().all(|h| {
            is_exchange_host(&h.api) && h.private_stream.as_deref().is_none_or(is_exchange_host)
        }) {
            return Err(BadIntegration::Hosts("not a bare host name"));
        }
        if !self.hosts.windows(2).all(|w| w[0].api < w[1].api) {
            return Err(BadIntegration::Hosts("repeated or out of order"));
        }
        for h in &self.hosts {
            check_roots(&h.tls_roots)?;
        }
        if !SETTLE_WINDOW_MS.contains(&self.settle_window_ms) {
            return Err(BadIntegration::Range("settle_window_ms"));
        }
        // A request can still be accepted until its receive window ends, so the settle window must outlast it.
        if self
            .recv_window_ms
            .is_some_and(|r| r == 0 || r >= self.settle_window_ms)
        {
            return Err(BadIntegration::Range("recv_window_ms"));
        }
        for (list, what) in [
            (&self.not_definite, "not_definite"),
            (&self.refuse_permissions, "refuse_permissions"),
        ] {
            if !names_ok(list) {
                return Err(BadIntegration::Names(what));
            }
        }
        Ok(())
    }

    /// The stricter of the two in every field, or None when they leave no host: what a fund gets that does not
    /// accept the fast lane, while a fast-lane entry is young. So what an entry takes away is gone for everybody at
    /// once, and what it adds waits.
    pub fn stricter(&self, other: &Integration) -> Option<Integration> {
        if self.exchange != other.exchange {
            return None;
        }
        let hosts: Vec<IntegrationHost> = self
            .hosts
            .iter()
            .filter_map(|a| {
                let b = other.hosts.iter().find(|b| b.api == a.api)?;
                let tls_roots: Vec<B64u> = a
                    .tls_roots
                    .iter()
                    .filter(|r| b.tls_roots.contains(r))
                    .cloned()
                    .collect();
                (!tls_roots.is_empty()).then(|| IntegrationHost {
                    api: a.api.clone(),
                    private_stream: a
                        .private_stream
                        .clone()
                        .filter(|_| a.private_stream == b.private_stream),
                    tls_roots,
                })
            })
            .collect();
        if hosts.is_empty() {
            return None;
        }
        let union = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter()
                .chain(b)
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        Some(Integration {
            exchange: self.exchange,
            hosts,
            settle_window_ms: self.settle_window_ms.max(other.settle_window_ms),
            // None leaves the box's own, so the one that has a value is the stricter.
            recv_window_ms: self
                .recv_window_ms
                .into_iter()
                .chain(other.recv_window_ms)
                .min(),
            not_definite: union(&self.not_definite, &other.not_definite),
            refuse_permissions: union(&self.refuse_permissions, &other.refuse_permissions),
        })
    }
}

fn check_roots(roots: &[B64u]) -> Result<(), BadIntegration> {
    if !(1..=MAX_TLS_ROOTS).contains(&roots.len()) {
        return Err(BadIntegration::TlsRoots("none, or too many"));
    }
    let mut last: Option<Hash32> = None;
    for r in roots {
        // One DER SEQUENCE and nothing else; the encoding itself must be the canonical one.
        let der = r
            .decode()
            .ok()
            .filter(|d| B64u::encode(d) == *r && d.len() <= MAX_TLS_ROOT_LEN)
            .filter(|d| is_one_der_sequence(d))
            .ok_or(BadIntegration::TlsRoots("not one DER certificate"))?;
        let h = Hash32::of(&der);
        if last.as_ref().is_some_and(|l| l.0 >= h.0) {
            return Err(BadIntegration::TlsRoots("repeated or out of order"));
        }
        last = Some(h);
    }
    Ok(())
}

/// Exactly one DER SEQUENCE with a minimal definite length that covers every byte.
fn is_one_der_sequence(d: &[u8]) -> bool {
    let (Some(0x30), Some(&l)) = (d.first(), d.get(1)) else {
        return false;
    };
    if l < 0x80 {
        return d.len() == 2 + usize::from(l);
    }
    let n = usize::from(l & 0x7f);
    let Some(b) = d.get(2..2 + n).filter(|_| (1..=3).contains(&n)) else {
        return false;
    };
    let len = b.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x));
    b[0] != 0 && len >= 0x80 && d.len() == 2 + n + len
}
