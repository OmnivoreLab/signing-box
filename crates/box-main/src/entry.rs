//! Who may load the keys page: only a browser PB has just sent, for a user registered there. Everyone else is
//! redirected to PB and gets no page content.
//!
//! 1. A browser without a visit gets a random value in a cookie and a redirect to PB that carries only its SHA-256.
//! 2. PB, once its user is signed in and registered, asks the box on the mutual-TLS listener for a ticket bound to
//!    that hash, and sends the browser back with it in the fragment, which reaches no server, log or referrer. An
//!    empty page here hands it to the box.
//! 3. The box takes the ticket only from the browser holding the cookie, once, within [`TICKET_TTL`], and starts a
//!    visit of at most [`VISIT_TTL`].
//!
//! PB's sign-out sends the browser through `/leave`, which ends the visit at once: the next person at a shared computer
//! starts at PB's sign-in.
//!
//! A visit lets a browser load the page and reach its routes. It is never an approval: no handler is told about it,
//! and every registration, statement, rule book and recovery keeps its own proof. Tickets and visits live in box
//! memory as SHA-256 hashes; after a restart every browser goes through PB again.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use hyper::header::COOKIE;
use hyper::HeaderMap;
use pb_formats::B64u;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

/// Binds a ticket to one browser, from its first request until it comes back from PB.
pub const BROWSER_COOKIE: &str = "__Host-entry";
/// The visit itself.
pub const VISIT_COOKIE: &str = "__Host-visit";
/// The theme cookie earlier versions set from the app's link. No longer read or set (the page reads the app's own
/// cookie itself, theme.js); the hand-over clears what an earlier visit left.
pub const THEME_COOKIE: &str = "__Host-theme";
/// PB's page that signs the user in and sends the browser back: the one link callback with exactly this path.
pub const PB_ENTRY_PATH: &str = "/keys-entry";

pub const TICKET_TTL: Duration = Duration::from_secs(120);
pub const VISIT_TTL: Duration = Duration::from_secs(30 * 60);
/// Most live tickets, and most live visits. Full: no new one until some expire; none is evicted early.
pub const MAX_LIVE: usize = 10_000;

pub type Digest32 = [u8; 32];

fn sha256(b: &[u8]) -> Digest32 {
    Sha256::digest(b).into()
}

struct Ticket {
    browser: Digest32,
    until: Instant,
    /// PB's account name for this ticket (display only), carried to the visit it opens.
    account: Option<String>,
    /// SHA-256 of the hand-over fragment PB's server made for this entry, carried to the visit it opens.
    fragment: Option<Digest32>,
    /// PB's signed-in user's own identities (box-confirmed links only, at most 8, lowercase hex), carried to the visit.
    identities: Vec<String>,
}

/// What PB announced with a ticket (pb-formats PageEntryRequest), each checked by the caller.
#[derive(Default)]
pub struct Announced {
    /// The account name, display only.
    pub account: Option<String>,
    /// The hand-over check: SHA-256 of the hand-over fragment PB's server made for this entry.
    pub fragment: Option<Digest32>,
    /// The user's own identities, lowercase hex (box-confirmed links only, at most [`MAX_IDENTITIES`]).
    pub identities: Vec<String>,
}

/// At most this many identities per entry.
pub const MAX_IDENTITIES: usize = 8;

struct Visit {
    until: Instant,
    account: Option<String>,
    /// The announced fragment's hash; taken (None) by the first ask, whatever its answer: used once.
    fragment: Option<Digest32>,
    /// The visit's own identities (from its ticket): whose key and identity records this visit may read.
    identities: Vec<String>,
}

#[derive(Default)]
struct State {
    tickets: HashMap<Digest32, Ticket>,
    visits: HashMap<Digest32, Visit>,
}

/// An account name the box will hand to a visit's page: at most 254 printable ASCII characters, exactly one "@" with
/// something on both sides, nothing else (a stricter form of the page's own parseAccount).
pub fn valid_account(s: &str) -> bool {
    s.len() <= 254
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
        && matches!(s.split_once('@'), Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('@'))
}

/// No room for another ticket or visit; retry later.
#[derive(Debug, PartialEq, Eq)]
pub struct Full;

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// No such live ticket for this browser: unknown, used, expired, or issued for another browser.
    NotThisBrowser,
    Full,
}

#[derive(Default)]
pub struct EntryGate {
    pb: OnceLock<String>,
    /// Every configured link callback: the only addresses `/leave` goes back to.
    callbacks: OnceLock<Vec<String>>,
    state: Mutex<State>,
}

impl EntryGate {
    /// PB's entry page: exactly the address the measured config lists among its link callbacks, nothing added. None, or
    /// more than one: there is nowhere to redirect to, and a stranger gets an empty refusal.
    pub fn wire_pb(&self, callbacks: &[String]) {
        let _ = self.callbacks.set(callbacks.to_vec());
        if let Some(u) = entry_page(callbacks) {
            let _ = self.pb.set(u.to_owned());
        }
    }

    /// Where a browser without a visit goes. `again`: it just came back with a ticket that didn't count, so PB must ask
    /// the user before sending it here once more (never a redirect loop).
    pub fn redirect(&self, browser: &Digest32, again: bool) -> Option<String> {
        let pb = self.pb.get()?;
        let hash = B64u::encode(&sha256(browser)).0;
        Some(format!(
            "{pb}?browser={hash}{}",
            if again { "&again=1" } else { "" }
        ))
    }

    /// PB's request (mutual TLS only): `ticket` (fresh random bytes) for the browser whose cookie hashes to `browser`.
    pub fn issue(&self, browser: Digest32, ticket: &Digest32) -> Result<(), Full> {
        self.issue_for(browser, ticket, Announced::default())
    }

    /// As [`Self::issue`], with what PB announced for the visit this ticket opens (each checked by the caller).
    pub fn issue_for(
        &self,
        browser: Digest32,
        ticket: &Digest32,
        a: Announced,
    ) -> Result<(), Full> {
        let Announced {
            account,
            fragment,
            identities,
        } = a;
        let now = Instant::now();
        let mut s = self.lock();
        s.tickets.retain(|_, t| t.until > now);
        if s.tickets.len() >= MAX_LIVE {
            return Err(Full);
        }
        s.tickets.insert(
            sha256(ticket),
            Ticket {
                browser,
                until: now + TICKET_TTL,
                account,
                fragment,
                identities,
            },
        );
        Ok(())
    }

    /// The browser comes back with `ticket`. Used up only by the browser it was issued for, so a stranger who saw the
    /// link can neither use it nor spend it. `visit`: fresh random bytes for the new visit's cookie.
    pub fn enter(
        &self,
        browser: &Digest32,
        ticket: &Digest32,
        visit: &Digest32,
    ) -> Result<(), Refused> {
        let now = Instant::now();
        let mut s = self.lock();
        let id = sha256(ticket);
        match s.tickets.get(&id) {
            Some(t) if t.until > now && t.browser == sha256(browser) => {}
            _ => return Err(Refused::NotThisBrowser),
        }
        s.visits.retain(|_, v| v.until > now);
        if s.visits.len() >= MAX_LIVE {
            return Err(Refused::Full);
        }
        let (account, fragment, identities) =
            s.tickets.remove(&id).map_or((None, None, Vec::new()), |t| {
                (t.account, t.fragment, t.identities)
            });
        s.visits.insert(
            sha256(visit),
            Visit {
                until: now + VISIT_TTL,
                account,
                fragment,
                identities,
            },
        );
        Ok(())
    }

    /// Ends this browser's visit, if it has one, wherever PB asked to go afterwards.
    pub fn leave(&self, headers: &HeaderMap) {
        if let Some(v) = cookie(headers, VISIT_COOKIE) {
            self.lock().visits.remove(&sha256(&v));
        }
    }

    /// The address `/leave?return_to=<address>` names, if it is exactly a configured link callback (as it is or
    /// percent-encoded). Anything else, or anything more in the query: `None`.
    pub fn back_to(&self, query: Option<&str>) -> Option<&str> {
        let to = query?.strip_prefix("return_to=")?;
        let all = self.callbacks.get()?;
        all.iter()
            .find(|c| to == c.as_str() || to == percent_encoded(c))
            .map(String::as_str)
    }

    /// Whether these headers carry a live visit.
    pub fn visiting(&self, headers: &HeaderMap) -> bool {
        let Some(v) = cookie(headers, VISIT_COOKIE) else {
            return false;
        };
        let now = Instant::now();
        self.lock()
            .visits
            .get(&sha256(&v))
            .is_some_and(|x| x.until > now)
    }

    /// The account name of these headers' live visit, if PB named one with its ticket.
    pub fn account(&self, headers: &HeaderMap) -> Option<String> {
        let v = cookie(headers, VISIT_COOKIE)?;
        let now = Instant::now();
        self.lock()
            .visits
            .get(&sha256(&v))
            .filter(|x| x.until > now)
            .and_then(|x| x.account.clone())
    }

    /// The identities PB announced for these headers' live visit (none without a visit or an announcement).
    pub fn identities(&self, headers: &HeaderMap) -> Vec<String> {
        let Some(v) = cookie(headers, VISIT_COOKIE) else {
            return Vec::new();
        };
        let now = Instant::now();
        self.lock()
            .visits
            .get(&sha256(&v))
            .filter(|x| x.until > now)
            .map(|x| x.identities.clone())
            .unwrap_or_default()
    }

    /// Whether `sha` is the fragment hash announced for these headers' live visit. Asked once per visit: the first
    /// ask takes the announcement away whatever it answers, so a second ask, another value, a visit without one or no
    /// visit are all `false`, alike (the caller answers every miss the same way).
    pub fn fragment_once(&self, headers: &HeaderMap, sha: &Digest32) -> bool {
        let Some(v) = cookie(headers, VISIT_COOKIE) else {
            return false;
        };
        let now = Instant::now();
        let mut s = self.lock();
        let Some(x) = s.visits.get_mut(&sha256(&v)).filter(|x| x.until > now) else {
            return false;
        };
        let announced = x.fragment.take();
        // Constant time on the 32 bytes: no timing hint about how much of a guess was right.
        announced.is_some_and(|a| a.iter().zip(sha.iter()).fold(0u8, |d, (p, q)| d | (p ^ q)) == 0)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The one URL in `urls` whose path is exactly [`PB_ENTRY_PATH`]. The config check has already made them https URLs in
/// normal form, without query or fragment.
fn entry_page(urls: &[String]) -> Option<&str> {
    let mut found = urls.iter().filter(|u| {
        u.strip_prefix("https://")
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(host, path)| !host.is_empty() && path == &PB_ENTRY_PATH[1..])
    });
    let one = found.next()?;
    found.next().is_none().then_some(one.as_str())
}

/// As a browser's `encodeURIComponent` writes an https URL in normal form.
fn percent_encoded(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => char::from(b).to_string(),
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// 32 bytes as exactly 43 base64url characters.
pub fn decode32(s: &str) -> Option<Digest32> {
    if s.len() != 43 {
        return None;
    }
    B64u(s.to_owned()).decode().ok()?.try_into().ok()
}

/// The value of cookie `name`; `None` when absent, malformed, or sent more than once.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<Digest32> {
    decode32(&cookie_text(headers, name)?)
}

/// Read as bytes, one pair at a time: a pair that isn't visible ASCII (a cookie another host on the same site set,
/// e.g. on the parent domain) is skipped instead of hiding every other cookie. A pair with our name still counts in
/// full: ours sent twice, or ours with a value that isn't ASCII, is `None`.
fn cookie_text(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for h in headers.get_all(COOKIE) {
        for pair in h.as_bytes().split(|b| *b == b';') {
            let pair = pair.trim_ascii();
            let Some(eq) = pair.iter().position(|b| *b == b'=') else {
                continue;
            };
            let (k, v) = (&pair[..eq], &pair[eq + 1..]);
            if k != name.as_bytes() {
                continue;
            }
            let v = std::str::from_utf8(v)
                .ok()
                .filter(|v| v.bytes().all(|b| b.is_ascii_graphic()));
            if found.replace(v?.to_owned()).is_some() {
                return None;
            }
        }
    }
    found
}

/// What the entry page hands over: the ticket from the fragment. The app's link may still carry a theme, which the
/// entry page passes on: accepted as a string or null, and ignored (the page shows the app's cookie, theme.js).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    ticket: String,
    #[allow(dead_code)]
    theme: Option<String>,
}

impl Entry {
    pub fn ticket(&self) -> Option<Digest32> {
        decode32(&self.ticket)
    }
}

/// `Set-Cookie` for this host only, over TLS only, out of reach of scripts, and not sent by other sites' forms or
/// fetches (`Lax`: PB's links to the page still carry it).
pub fn set_cookie(name: &str, value: &Digest32, max_age: Duration) -> String {
    format!(
        "{name}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        B64u::encode(value).0,
        max_age.as_secs()
    )
}

pub fn clear_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    const A: Digest32 = [1; 32];
    const B: Digest32 = [2; 32];
    const T: Digest32 = [3; 32];
    const V: Digest32 = [4; 32];
    const W: Digest32 = [5; 32];
    const T2: Digest32 = [6; 32];

    fn with(cookies: &[String]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for c in cookies {
            h.append(COOKIE, HeaderValue::from_str(c).unwrap());
        }
        h
    }
    fn visit(v: &Digest32) -> HeaderMap {
        with(&[format!("{VISIT_COOKIE}={}", B64u::encode(v).0)])
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_starts_one_visit_for_the_browser_it_was_issued_for() {
        let g = EntryGate::default();
        assert!(!g.visiting(&visit(&V)));
        g.issue(sha256(&A), &T).unwrap();
        g.enter(&A, &T, &V).unwrap();
        assert!(g.visiting(&visit(&V)));
        assert!(!g.visiting(&visit(&B)));
        // Replay: used up.
        assert_eq!(g.enter(&A, &T, &B), Err(Refused::NotThisBrowser));
        assert!(!g.visiting(&visit(&B)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_account_goes_with_its_ticket_to_that_visit_only_and_ends_with_it() {
        let g = EntryGate::default();
        g.issue_for(
            sha256(&A),
            &T,
            Announced {
                account: Some("ann@example.com".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(g.account(&visit(&V)), None, "no visit yet");
        g.enter(&A, &T, &V).unwrap();
        assert_eq!(g.account(&visit(&V)).as_deref(), Some("ann@example.com"));
        assert_eq!(g.account(&visit(&W)), None, "another visit sees nothing");
        // A ticket without one opens a visit without one; a new ticket and visit replace the old one's.
        g.issue(sha256(&A), &T2).unwrap();
        g.enter(&A, &T2, &W).unwrap();
        assert_eq!(g.account(&visit(&W)), None);
        // The visit's end and /leave take it away.
        tokio::time::advance(VISIT_TTL).await;
        assert_eq!(g.account(&visit(&V)), None);
        g.issue_for(
            sha256(&A),
            &T,
            Announced {
                account: Some("b@c.d".into()),
                ..Default::default()
            },
        )
        .unwrap();
        g.enter(&A, &T, &V).unwrap();
        g.leave(&visit(&V));
        assert_eq!(g.account(&visit(&V)), None);
    }

    // The identities PB announces go with their ticket to that visit only, end with it, and a ticket without them
    // opens a visit without them.
    #[tokio::test(start_paused = true)]
    async fn the_identities_go_with_their_ticket_to_that_visit_only_and_end_with_it() {
        let g = EntryGate::default();
        let ids = vec!["ab".repeat(32), "cd".repeat(32)];
        g.issue_for(
            sha256(&A),
            &T,
            Announced {
                identities: ids.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g.identities(&visit(&V)).is_empty(), "no visit yet");
        g.enter(&A, &T, &V).unwrap();
        assert_eq!(g.identities(&visit(&V)), ids);
        assert!(
            g.identities(&visit(&W)).is_empty(),
            "another visit sees nothing"
        );
        assert!(
            g.identities(&HeaderMap::new()).is_empty(),
            "no cookie sees nothing"
        );
        g.issue(sha256(&A), &T2).unwrap();
        g.enter(&A, &T2, &W).unwrap();
        assert!(g.identities(&visit(&W)).is_empty(), "a ticket without them");
        tokio::time::advance(VISIT_TTL).await;
        assert!(g.identities(&visit(&V)).is_empty(), "the visit's end");
        g.issue_for(
            sha256(&A),
            &T,
            Announced {
                identities: ids,
                ..Default::default()
            },
        )
        .unwrap();
        g.enter(&A, &T, &V).unwrap();
        g.leave(&visit(&V));
        assert!(g.identities(&visit(&V)).is_empty(), "/leave");
    }

    // The hand-over check: the announced fragment hash answers true once, to its own visit and the exact value only.
    #[tokio::test(start_paused = true)]
    async fn the_fragment_is_asked_once_by_its_own_visit() {
        let g = EntryGate::default();
        let f: Digest32 = [9; 32];
        g.issue_for(
            sha256(&A),
            &T,
            Announced {
                fragment: Some(f),
                ..Default::default()
            },
        )
        .unwrap();
        g.enter(&A, &T, &V).unwrap();
        assert!(!g.fragment_once(&visit(&W), &f), "another visit");
        assert!(!g.fragment_once(&HeaderMap::new(), &f), "no visit");
        assert!(g.fragment_once(&visit(&V), &f));
        assert!(!g.fragment_once(&visit(&V), &f), "used once");
        g.issue_for(
            sha256(&A),
            &T2,
            Announced {
                fragment: Some(f),
                ..Default::default()
            },
        )
        .unwrap();
        g.enter(&A, &T2, &W).unwrap();
        assert!(!g.fragment_once(&visit(&W), &[8; 32]), "another value");
        assert!(!g.fragment_once(&visit(&W), &f), "spent by the wrong ask");
    }

    // A new ticket entered while an older visit is still live: the new visit has the NEW fragment and identities only;
    // nothing of the old one carries over.
    #[tokio::test(start_paused = true)]
    async fn a_new_entry_replaces_the_fragment_and_the_identities() {
        let g = EntryGate::default();
        let (f1, f2): (Digest32, Digest32) = ([1; 32], [2; 32]);
        let (i1, i2) = (vec!["ab".repeat(32)], vec!["cd".repeat(32)]);
        g.issue_for(
            sha256(&A),
            &T,
            Announced {
                fragment: Some(f1),
                identities: i1.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        g.enter(&A, &T, &V).unwrap();
        g.issue_for(
            sha256(&A),
            &T2,
            Announced {
                fragment: Some(f2),
                identities: i2.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        g.enter(&A, &T2, &W).unwrap();
        assert_eq!(g.identities(&visit(&W)), i2);
        assert!(
            !g.fragment_once(&visit(&W), &f1),
            "the old fragment doesn't count in the new visit"
        );
        let g2 = EntryGate::default();
        g2.issue_for(
            sha256(&A),
            &T,
            Announced {
                fragment: Some(f1),
                identities: i1,
                ..Default::default()
            },
        )
        .unwrap();
        g2.enter(&A, &T, &V).unwrap();
        g2.issue_for(
            sha256(&A),
            &T2,
            Announced {
                fragment: Some(f2),
                identities: i2,
                ..Default::default()
            },
        )
        .unwrap();
        g2.enter(&A, &T2, &W).unwrap();
        assert!(
            g2.fragment_once(&visit(&W), &f2),
            "the new fragment counts in the new visit"
        );
    }

    #[test]
    fn only_a_plain_account_name_is_kept() {
        assert!(valid_account("ann@example.com"));
        for bad in [
            "",
            "no-at",
            "@x",
            "x@",
            "a@b@c",
            "a b@c",
            "a\u{202e}@x.y",
            "ä@x.y",
            "a@b\n",
        ] {
            assert!(!valid_account(bad), "{bad:?}");
        }
        assert!(!valid_account(&format!("{}@x.y", "a".repeat(260))));
    }

    #[tokio::test(start_paused = true)]
    async fn another_browser_can_neither_use_nor_spend_a_ticket() {
        let g = EntryGate::default();
        g.issue(sha256(&A), &T).unwrap();
        assert_eq!(g.enter(&B, &T, &V), Err(Refused::NotThisBrowser));
        assert!(!g.visiting(&visit(&V)));
        g.enter(&A, &T, &V).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn forged_and_expired_tickets_and_old_visits_do_not_count() {
        let g = EntryGate::default();
        assert_eq!(g.enter(&A, &T, &V), Err(Refused::NotThisBrowser));
        g.issue(sha256(&A), &T).unwrap();
        tokio::time::advance(TICKET_TTL).await;
        assert_eq!(g.enter(&A, &T, &V), Err(Refused::NotThisBrowser));
        g.issue(sha256(&A), &T).unwrap();
        tokio::time::advance(TICKET_TTL - Duration::from_secs(1)).await;
        g.enter(&A, &T, &V).unwrap();
        tokio::time::advance(VISIT_TTL - Duration::from_secs(1)).await;
        assert!(g.visiting(&visit(&V)));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!g.visiting(&visit(&V)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_gate_refuses_new_tickets_and_evicts_nobody() {
        let g = EntryGate::default();
        let n = |i: usize| sha256(&i.to_be_bytes());
        for i in 0..MAX_LIVE {
            g.issue(sha256(&A), &n(i)).unwrap();
        }
        assert_eq!(g.issue(sha256(&A), &T), Err(Full));
        g.enter(&A, &n(0), &V).unwrap();
        assert!(g.visiting(&visit(&V)));
        tokio::time::advance(TICKET_TTL).await;
        g.issue(sha256(&A), &T).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn leaving_ends_only_this_browsers_visit() {
        let g = EntryGate::default();
        for (ticket, v) in [([7; 32], V), ([8; 32], B)] {
            g.issue(sha256(&A), &ticket).unwrap();
            g.enter(&A, &ticket, &v).unwrap();
        }
        g.leave(&visit(&[9; 32]));
        g.leave(&HeaderMap::new());
        assert!(g.visiting(&visit(&V)) && g.visiting(&visit(&B)));
        g.leave(&visit(&V));
        assert!(!g.visiting(&visit(&V)) && g.visiting(&visit(&B)));
    }

    #[test]
    fn leaving_goes_back_only_to_a_listed_address() {
        let g = EntryGate::default();
        let to = "https://pb.example.com/keys-entry";
        assert_eq!(g.back_to(Some(&format!("return_to={to}"))), None);
        g.wire_pb(&["https://pb.example.com/box-link".into(), to.into()]);
        let encoded = "https%3A%2F%2Fpb.example.com%2Fkeys-entry";
        for q in [format!("return_to={to}"), format!("return_to={encoded}")] {
            assert_eq!(g.back_to(Some(&q)), Some(to), "{q}");
        }
        assert_eq!(g.back_to(None), None);
        for bad in [
            String::new(),
            "return_to=".into(),
            format!("return_to={to}/"),
            format!("return_to={to}?x=1"),
            format!("return_to={to}&x=1"),
            format!("x=1&return_to={to}"),
            format!("return_to={}", to.to_uppercase()),
            "return_to=https://evil.example/keys-entry".into(),
            "return_to=https://pb.example.com.evil.example/keys-entry".into(),
            "return_to=https://pb.example.com@evil.example/keys-entry".into(),
            "return_to=//pb.example.com/keys-entry".into(),
            "return_to=/".into(),
            format!("return_to={}", encoded.to_lowercase()),
            format!("return_to={to}%0d%0aSet-Cookie:x=1"),
        ] {
            assert_eq!(g.back_to(Some(&bad)), None, "{bad}");
        }
    }

    #[test]
    fn a_cookie_counts_only_once_and_well_formed() {
        let v = B64u::encode(&V).0;
        let name = VISIT_COOKIE;
        assert_eq!(cookie(&visit(&V), name), Some(V));
        assert_eq!(
            cookie(&with(&[format!("a=b; {name}={v}; c=d")]), name),
            Some(V)
        );
        for bad in [
            vec![],
            vec![format!("x{name}={v}")],
            vec![format!("{name}={v}; {name}={v}")],
            vec![format!("{name}={v}"), format!("{name}={v}")],
            vec![format!("{name}={v}A")],
            vec![format!("{name}=")],
            vec![format!("{name}={}=", &v[..42])],
        ] {
            assert_eq!(cookie(&with(&bad), name), None, "{bad:?}");
        }
    }

    /// A header with raw bytes, as a browser sends a UTF-8 cookie another host on the same site set.
    fn raw(bytes: &[u8]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.append(COOKIE, HeaderValue::from_bytes(bytes).unwrap());
        h
    }

    #[tokio::test(start_paused = true)]
    async fn a_neighbours_non_ascii_cookie_does_not_hide_the_visit() {
        let g = EntryGate::default();
        g.issue(sha256(&A), &T).unwrap();
        g.enter(&A, &T, &V).unwrap();
        let v = B64u::encode(&V).0;
        let name = VISIT_COOKIE;
        // In the same header, before and after ours, and in a header of its own.
        for h in [
            raw(format!("x=\u{e9}; {name}={v}").as_bytes()),
            raw(format!("{name}={v}; x=\u{e9}; y=\u{fffd}").as_bytes()),
            {
                let mut h = raw("x=\u{e9}".as_bytes());
                h.append(
                    COOKIE,
                    HeaderValue::from_str(&format!("{name}={v}")).unwrap(),
                );
                h
            },
        ] {
            assert_eq!(cookie(&h, name), Some(V), "{h:?}");
            assert!(g.visiting(&h), "{h:?}");
        }
    }

    #[test]
    fn our_cookie_twice_or_not_ascii_still_counts_as_none_next_to_a_neighbours() {
        let v = B64u::encode(&V).0;
        let name = VISIT_COOKIE;
        for bad in [
            format!("x=\u{e9}; {name}={v}; {name}={v}"),
            format!("{name}={v}; x=\u{e9}; {name}={v}"),
            format!("x=\u{e9}; {name}=\u{e9}{v}"),
            format!("{name}={v}; {name}=\u{e9}"),
        ] {
            assert_eq!(cookie(&raw(bad.as_bytes()), name), None, "{bad:?}");
        }
    }

    #[test]
    fn a_theme_is_accepted_and_ignored_and_never_decides_about_the_ticket() {
        let t = B64u::encode(&T).0;
        let parse = |b: String| serde_json::from_str::<Entry>(&b).ok();
        // The app's link still carries one: any string or null is accepted, and changes nothing.
        for theme in [
            "null",
            "\"light\"",
            "\"dark\"",
            "\"\"",
            "\"LIGHT\"",
            "\"\\u003cscript\\u003e\"",
        ] {
            let e = parse(format!(r#"{{"ticket":"{t}","theme":{theme}}}"#)).unwrap();
            assert_eq!(e.ticket(), Some(T), "{theme}");
        }
        for bad in [
            format!(r#"{{"ticket":"{t}","theme":7}}"#),
            format!(r#"{{"ticket":"{t}","theme":null,"user":"x"}}"#),
            r#"{"theme":"light"}"#.into(),
            String::new(),
        ] {
            assert!(parse(bad.clone()).is_none(), "{bad}");
        }
        assert_eq!(
            parse(r#"{"ticket":"AA","theme":null}"#.into())
                .unwrap()
                .ticket(),
            None
        );
        let h = |v: &str| with(&[format!("{THEME_COOKIE}={v}")]);
        assert!(!EntryGate::default().visiting(&h("light")));
    }

    #[test]
    fn the_redirect_goes_only_to_the_listed_entry_page_with_only_the_hash() {
        let g = EntryGate::default();
        assert_eq!(g.redirect(&A, false), None);
        let listed = "https://pb.example.com/keys-entry";
        g.wire_pb(&["https://pb.example.com/box-link".into(), listed.into()]);
        let hash = B64u::encode(&sha256(&A)).0;
        let to = g.redirect(&A, false).unwrap();
        assert_eq!(to, format!("{listed}?browser={hash}"));
        assert!(!to.contains(&B64u::encode(&A).0));
        assert_eq!(g.redirect(&A, true).unwrap(), format!("{to}&again=1"));
        for bad in [
            vec![],
            vec!["https://pb.example.com/box-link"],
            vec!["https://pb.example.com/keys-entry/"],
            vec!["https://pb.example.com/keys-entry2"],
            vec!["https://pb.example.com/x/keys-entry"],
            vec!["https:///keys-entry"],
            vec!["http://pb.example.com/keys-entry"],
            vec![listed, "https://other.example.com/keys-entry"],
        ] {
            let urls: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert_eq!(entry_page(&urls), None, "{bad:?}");
        }
    }
}
