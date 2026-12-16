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
use keys_ui::Theme;
use pb_formats::B64u;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

/// Binds a ticket to one browser, from its first request until it comes back from PB.
pub const BROWSER_COOKIE: &str = "__Host-entry";
/// The visit itself.
pub const VISIT_COOKIE: &str = "__Host-visit";
/// The theme the visitor uses in PB, `light` or `dark`. Display only: it picks which of the page's two looks is served.
pub const THEME_COOKIE: &str = "__Host-theme";
/// PB's page that signs the user in and sends the browser back: the one link callback with exactly this path.
pub const PB_ENTRY_PATH: &str = "/keys-entry";

pub const TICKET_TTL: Duration = Duration::from_secs(120);
pub const VISIT_TTL: Duration = Duration::from_secs(30 * 60);
/// Most live tickets, and most live visits. Full: no new one until some expire; none is evicted early.
pub const MAX_LIVE: usize = 10_000;

type Digest32 = [u8; 32];

fn sha256(b: &[u8]) -> Digest32 {
    Sha256::digest(b).into()
}

struct Ticket {
    browser: Digest32,
    until: Instant,
}

#[derive(Default)]
struct State {
    tickets: HashMap<Digest32, Ticket>,
    visits: HashMap<Digest32, Instant>,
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
        s.visits.retain(|_, until| *until > now);
        if s.visits.len() >= MAX_LIVE {
            return Err(Refused::Full);
        }
        s.tickets.remove(&id);
        s.visits.insert(sha256(visit), now + VISIT_TTL);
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
            .is_some_and(|until| *until > now)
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

fn cookie_text(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for h in headers.get_all(COOKIE) {
        for pair in h.to_str().ok()?.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k == name && found.replace(v.to_owned()).is_some() {
                    return None;
                }
            }
        }
    }
    found
}

/// `light` or `dark`, and nothing else.
fn theme(s: &str) -> Option<Theme> {
    match s {
        "light" => Some(Theme::Light),
        "dark" => Some(Theme::Dark),
        _ => None,
    }
}

/// The theme to serve the page in; `None`: the browser's own setting decides.
pub fn theme_of(headers: &HeaderMap) -> Option<Theme> {
    theme(&cookie_text(headers, THEME_COOKIE)?)
}

/// What the entry page hands over: the ticket from the fragment, and the theme PB shows, which only display uses.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    ticket: String,
    theme: Option<String>,
}

impl Entry {
    pub fn ticket(&self) -> Option<Digest32> {
        decode32(&self.ticket)
    }

    /// An unknown theme is as if absent.
    pub fn theme(&self) -> Option<Theme> {
        theme(self.theme.as_deref()?)
    }
}

pub fn theme_cookie(t: Theme) -> String {
    let v = match t {
        Theme::Light => "light",
        Theme::Dark => "dark",
    };
    format!(
        "{THEME_COOKIE}={v}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        VISIT_TTL.as_secs()
    )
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

    #[test]
    fn a_theme_is_light_or_dark_and_never_decides_about_the_ticket() {
        let t = B64u::encode(&T).0;
        let parse = |b: String| serde_json::from_str::<Entry>(&b).ok();
        for (theme, want) in [
            ("null", None),
            ("\"light\"", Some(Theme::Light)),
            ("\"dark\"", Some(Theme::Dark)),
            ("\"\"", None),
            ("\"LIGHT\"", None),
            ("\"\\u003cscript\\u003e\"", None),
        ] {
            let e = parse(format!(r#"{{"ticket":"{t}","theme":{theme}}}"#)).unwrap();
            assert_eq!((e.ticket(), e.theme()), (Some(T), want), "{theme}");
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
        assert_eq!(theme_of(&h("dark")), Some(Theme::Dark));
        for bad in ["", "light;x", "Light", "url(x)"] {
            let want = bad.starts_with("light;").then_some(Theme::Light); // a cookie ends at ';'
            assert_eq!(theme_of(&h(bad)), want, "{bad}");
        }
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
