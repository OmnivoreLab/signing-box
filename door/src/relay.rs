//! Inbound: public TCP to the enclave's vsock listeners (FORMATS §71.24: TCP 443 → keys page, TCP 8443 → order
//! API). TLS ends inside the box; the relay only copies encrypted bytes and never reads them.
//!
//! Abuse limits here (per-IP new-connection rate, per-IP and total open connections, connection lifetime) are a
//! cost guard, not a security boundary (§71.24); the box applies its own limits.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::config::BoxListeners;

/// Public port of the keys page (browsers).
pub const KEYS_PAGE_PORT: u16 = 443;
/// Public port of the order API (mTLS; the security group admits only PB host IPs).
pub const ORDERS_PORT: u16 = 8443;

/// Where the relay sends a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Vsock {
        cid: u32,
        port: u32,
    },
    /// Tests only. Always compiled; the installer only ever sets vsock targets.
    Tcp(SocketAddr),
}

/// One public port and where it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inbound {
    pub public_port: u16,
    pub target: Target,
}

/// The two inbound relays for an enclave with CID `cid`.
pub fn inbound_map(cid: u32, l: BoxListeners) -> Vec<Inbound> {
    vec![
        Inbound {
            public_port: KEYS_PAGE_PORT,
            target: Target::Vsock {
                cid,
                port: l.keys_page_vsock,
            },
        },
        Inbound {
            public_port: ORDERS_PORT,
            target: Target::Vsock {
                cid,
                port: l.orders_vsock,
            },
        },
    ]
}

#[derive(Clone, Debug)]
pub struct Limits {
    /// New connections per IP per window.
    pub new_per_ip: u32,
    pub window: Duration,
    pub open_per_ip: u32,
    /// Open connections through this relay (each port has its own admission).
    pub open_total: usize,
    /// Per-IP limits apply (the anonymous keys page). False for :8443: SG-locked to PB host IPs and mTLS-authenticated at
    /// the box, so only the global cap (and the box's own limits) guard it, and PB's traffic never meets a per-IP budget.
    pub per_ip: bool,
    /// PB's pinned host addresses: never metered per IP even where `per_ip` is on (the :443 exemption; same list as
    /// the :8443 security group). Empty = nobody exempt.
    pub exempt: crate::config::PbHosts,
    /// IPs remembered at once; beyond it new IPs are refused until windows expire (memory bound).
    pub max_tracked_ips: usize,
    pub connect_timeout: Duration,
    /// A relayed connection with no bytes either way for this long is closed.
    pub idle: Duration,
    /// Hard lifetime of one relayed connection (the box closes sooner; this only bounds stuck sockets).
    pub lifetime: Duration,
}

impl Limits {
    /// The order API (:8443): no per-IP limit, only the global cap (authenticated PB traffic never
    /// shares or consumes a per-IP budget).
    pub fn authenticated() -> Self {
        Limits {
            per_ip: false,
            ..Limits::default()
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            new_per_ip: 30,
            window: Duration::from_secs(60),
            open_per_ip: 32,
            open_total: 1024,
            per_ip: true,
            exempt: crate::config::PbHosts::none(),
            max_tracked_ips: 65_536,
            connect_timeout: Duration::from_secs(5),
            idle: Duration::from_secs(60),
            lifetime: Duration::from_secs(600),
        }
    }
}

#[derive(Debug)]
struct IpState {
    window_start: Instant,
    new_in_window: u32,
    open: u32,
}

/// Per-IP admission. `admit` returns a guard that releases the open slot when dropped.
#[derive(Clone)]
pub struct Admission {
    limits: Limits,
    ips: Arc<Mutex<HashMap<IpAddr, IpState>>>,
    /// Open relayed connections across every relay sharing this admission (both public ports).
    total: Arc<Semaphore>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    RateLimited,
    TooManyOpen,
    TableFull,
}

impl Refused {
    pub fn as_str(&self) -> &'static str {
        match self {
            Refused::RateLimited => "rate",
            Refused::TooManyOpen => "open-per-ip",
            Refused::TableFull => "ip-table",
        }
    }
}

/// Refusals are counted, and printed at most once a minute per port (a flood must not flood the console).
pub struct RefusalLog {
    port: u16,
    counts: std::collections::BTreeMap<&'static str, u64>,
    last: Option<Instant>,
}

impl RefusalLog {
    pub fn new(port: u16) -> Self {
        RefusalLog {
            port,
            counts: Default::default(),
            last: None,
        }
    }

    /// Counts one refusal; returns the line printed, if this call printed one.
    pub fn note(&mut self, reason: &'static str, now: Instant) -> Option<String> {
        *self.counts.entry(reason).or_default() += 1;
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(60))
        {
            return None;
        }
        let detail: Vec<String> = self
            .counts
            .iter()
            .map(|(r, n)| format!("{r} {n}"))
            .collect();
        let line = format!(
            "ALARM caphub-door: relay {} refused connections: {}",
            self.port,
            detail.join(", ")
        );
        eprintln!("{line}");
        self.counts.clear();
        self.last = Some(now);
        Some(line)
    }
}

pub struct Admitted {
    ip: IpAddr,
    ips: Arc<Mutex<HashMap<IpAddr, IpState>>>,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut m = self.ips.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = m.get_mut(&self.ip) {
            s.open = s.open.saturating_sub(1);
        }
    }
}

impl Admission {
    pub fn new(limits: Limits) -> Self {
        Admission {
            total: Arc::new(Semaphore::new(limits.open_total)),
            limits,
            ips: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn admit(&self, ip: IpAddr, now: Instant) -> Result<Admitted, Refused> {
        let l = &self.limits;
        if !l.per_ip || l.exempt.contains(ip) {
            // Nothing tracked per IP (the authenticated port, or a pinned PB host); the caller already holds a slot of the
            // global cap.
            return Ok(Admitted {
                ip,
                ips: self.ips.clone(),
            });
        }
        let mut m = self.ips.lock().unwrap_or_else(|p| p.into_inner());
        if !m.contains_key(&ip) && m.len() >= l.max_tracked_ips {
            m.retain(|_, s| s.open > 0 || now.duration_since(s.window_start) < l.window);
            if m.len() >= l.max_tracked_ips {
                return Err(Refused::TableFull);
            }
        }
        let s = m.entry(ip).or_insert(IpState {
            window_start: now,
            new_in_window: 0,
            open: 0,
        });
        if now.duration_since(s.window_start) >= l.window {
            s.window_start = now;
            s.new_in_window = 0;
        }
        if s.new_in_window >= l.new_per_ip {
            return Err(Refused::RateLimited);
        }
        if s.open >= l.open_per_ip {
            return Err(Refused::TooManyOpen);
        }
        s.new_in_window += 1;
        s.open += 1;
        Ok(Admitted {
            ip,
            ips: self.ips.clone(),
        })
    }
}

async fn dial(t: &Target) -> std::io::Result<Box<dyn Duplex>> {
    match t {
        Target::Vsock { cid, port } => Ok(Box::new(
            tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(*cid, *port)).await?,
        )),
        Target::Tcp(a) => Ok(Box::new(TcpStream::connect(a).await?)),
    }
}

trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// Where one public port currently goes; `None` while no box runs (connections are closed at once). The installer
/// sets it after a swap.
pub type TargetCell = Arc<std::sync::RwLock<Option<Target>>>;

/// Runs one relay until the listener fails. Each accepted connection is admitted, dialled and copied both ways.
pub async fn serve(
    listener: TcpListener,
    target: TargetCell,
    admission: Admission,
) -> std::io::Result<()> {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    serve_from(|| listener.accept(), port, target, admission).await
}

async fn serve_from<F>(
    mut next: impl FnMut() -> F,
    port: u16,
    target: TargetCell,
    admission: Admission,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<(TcpStream, SocketAddr)>>,
{
    let total = admission.total.clone();
    let mut refusals = RefusalLog::new(port);
    loop {
        // Out of file handles, or the client already gone: wait a moment and go on. Giving up here would end the door,
        // and the box with it.
        let (sock, peer) = match next().await {
            Ok(c) => c,
            Err(_) => {
                refusals.note("accept-error", Instant::now());
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(slot) = total.clone().try_acquire_owned() else {
            refusals.note("total", Instant::now());
            drop(sock);
            continue;
        };
        let guard = match admission.admit(peer.ip(), Instant::now()) {
            Ok(g) => g,
            Err(r) => {
                refusals.note(r.as_str(), Instant::now());
                drop(sock);
                continue;
            }
        };
        let Some(target) = target.read().unwrap_or_else(|p| p.into_inner()).clone() else {
            drop(sock);
            continue;
        };
        let limits = admission.limits.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _guard = guard;
            relay_one(sock, peer, &target, &limits).await;
        });
    }
}

async fn relay_one(mut sock: TcpStream, peer: SocketAddr, target: &Target, limits: &Limits) {
    let _ = sock.set_nodelay(true);
    let mut up = match tokio::time::timeout(limits.connect_timeout, dial(target)).await {
        Ok(Ok(s)) => s,
        // The box is down or swapping: close; the client retries.
        _ => return,
    };
    let _ = peer;
    pump(&mut sock, &mut up, limits.idle, limits.lifetime).await;
}

/// Copies both ways until either side ends or errors, nothing moves for `idle`, or `lifetime` passes. Ending on the
/// first EOF (not waiting for both) means a silent client cannot hold a slot after the box has closed.
pub(crate) async fn pump(
    a: &mut (impl AsyncRead + AsyncWrite + Unpin),
    b: &mut (impl AsyncRead + AsyncWrite + Unpin),
    idle: Duration,
    lifetime: Duration,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let mut abuf = vec![0u8; 16 * 1024];
    let mut bbuf = vec![0u8; 16 * 1024];
    let end = Instant::now() + lifetime;
    loop {
        let step = async {
            tokio::select! {
                r = ar.read(&mut abuf) => match r {
                    Ok(n) if n > 0 => bw.write_all(&abuf[..n]).await.is_ok(),
                    _ => false,
                },
                r = br.read(&mut bbuf) => match r {
                    Ok(n) if n > 0 => aw.write_all(&bbuf[..n]).await.is_ok(),
                    _ => false,
                },
            }
        };
        let deadline = (Instant::now() + idle).min(end);
        if !matches!(tokio::time::timeout_at(deadline, step).await, Ok(true)) {
            return;
        }
    }
}

/// nftables rules for the same per-IP new-connection limit, enforced before the relay sees the packet.
pub fn nftables_rules(l: &Limits) -> String {
    let per_min = (u64::from(l.new_per_ip) * 60 / l.window.as_secs().max(1)).max(1);
    // PB's pinned hosts are exempt from the IPv4 meter (they are IPv4 only); an empty list exempts nobody.
    let exempt = if l.exempt.is_empty() {
        String::new()
    } else {
        format!("ip saddr != {{ {} }} ", l.exempt.nft_set())
    };
    format!(
        "# Generated by caphub-door. Per-IP new-connection limit (cost guard, FORMATS §71.24) on the anonymous keys page\n\
         # (443) only. 8443 has none: it is SG-locked to PB host IPs and mTLS-authenticated at the box, so PB's traffic\n\
         # never shares or consumes a per-IP budget; the relay's global cap guards it.\n\
         # Idempotent: re-running replaces any older ruleset (e.g. one that still metered 8443).\n\
         table inet caphub_door {{}}\n\
         delete table inet caphub_door\n\
         table inet caphub_door {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority 0; policy accept;\n\
         \t\t{exempt}tcp dport {KEYS_PAGE_PORT} ct state new meter caphub_door_new {{ ip saddr limit rate over {per_min}/minute burst {per_min} packets }} drop\n\
         \t\ttcp dport {KEYS_PAGE_PORT} ct state new meter caphub_door_new6 {{ ip6 saddr limit rate over {per_min}/minute burst {per_min} packets }} drop\n\
         \t}}\n\
         }}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Running out of file handles must not end the relay: the door would exit, and the box with it.
    #[tokio::test]
    async fn an_accept_error_does_not_stop_the_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = server.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = server.accept().await.unwrap();
            s.write_all(b"hello").await.unwrap();
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let l = Arc::new(l);
        let mut calls = 0;
        let next = move || {
            calls += 1;
            let (l, out_of_handles) = (l.clone(), calls <= 3);
            async move {
                if out_of_handles {
                    return Err(std::io::Error::from_raw_os_error(24)); // EMFILE
                }
                l.accept().await
            }
        };
        let target: TargetCell = Arc::new(std::sync::RwLock::new(Some(Target::Tcp(to))));
        tokio::spawn(serve_from(
            next,
            443,
            target,
            Admission::new(Limits::default()),
        ));
        let mut c = TcpStream::connect(at).await.unwrap();
        let mut b = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut b))
            .await
            .expect("the relay stopped after an accept error")
            .unwrap();
        assert_eq!(&b, b"hello");
    }

    /// Two handles per connection on each of the three ports, plus room for the rest of the door.
    #[test]
    fn the_unit_allows_enough_file_handles_for_all_ports_at_their_limits() {
        let unit = include_str!("../systemd/caphub-door.service");
        let limit: usize = unit
            .lines()
            .find_map(|l| l.strip_prefix("LimitNOFILE="))
            .expect("the default is too low")
            .parse()
            .unwrap();
        let open = Limits::default().open_total
            + Limits::authenticated().open_total
            + crate::connect::MAX_OPEN;
        assert!(limit >= 2 * open + 1024, "{limit} for {open} connections");
    }

    fn lim() -> Limits {
        Limits {
            new_per_ip: 3,
            open_per_ip: 2,
            max_tracked_ips: 2,
            window: Duration::from_secs(60),
            ..Limits::default()
        }
    }
    fn ip(n: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, n])
    }

    #[test]
    fn inbound_map_443_keys_page_8443_orders() {
        let m = inbound_map(
            16,
            BoxListeners {
                keys_page_vsock: 5000,
                orders_vsock: 5001,
            },
        );
        assert_eq!(
            m[0],
            Inbound {
                public_port: 443,
                target: Target::Vsock {
                    cid: 16,
                    port: 5000
                }
            }
        );
        assert_eq!(
            m[1],
            Inbound {
                public_port: 8443,
                target: Target::Vsock {
                    cid: 16,
                    port: 5001
                }
            }
        );
    }

    #[test]
    fn per_ip_open_cap_and_release() {
        let a = Admission::new(lim());
        let t = Instant::now();
        let g1 = a.admit(ip(1), t).unwrap();
        let _g2 = a.admit(ip(1), t).unwrap();
        assert_eq!(a.admit(ip(1), t).err(), Some(Refused::TooManyOpen));
        drop(g1);
        assert!(a.admit(ip(1), t).is_ok());
    }

    #[test]
    fn per_ip_rate_resets_after_window() {
        let a = Admission::new(Limits {
            open_per_ip: 100,
            ..lim()
        });
        let t = Instant::now();
        for _ in 0..3 {
            drop(a.admit(ip(1), t).unwrap());
        }
        assert_eq!(a.admit(ip(1), t).err(), Some(Refused::RateLimited));
        // Another IP is unaffected.
        assert!(a.admit(ip(2), t).is_ok());
        assert!(a.admit(ip(1), t + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn ip_table_is_bounded() {
        let a = Admission::new(lim());
        let t = Instant::now();
        let _g1 = a.admit(ip(1), t).unwrap();
        let _g2 = a.admit(ip(2), t).unwrap();
        assert_eq!(a.admit(ip(3), t).err(), Some(Refused::TableFull));
        // Once idle entries age out, a new IP gets in.
        drop((_g1, _g2));
        assert!(a.admit(ip(3), t + Duration::from_secs(61)).is_ok());
    }

    #[test]
    fn nftables_limits_both_public_ports() {
        let r = nftables_rules(&Limits::default());
        // The anonymous keys page only; :8443 (authenticated PB traffic) has no per-IP meter at all.
        assert!(r.contains("tcp dport 443 ct state new meter caphub_door_new {"));
        assert!(!r.contains("tcp dport 8443"));
        assert!(!r.contains("{ 443, 8443 }"));
        assert_eq!(r.matches("limit rate over 30/minute").count(), 2);
        // Re-runnable: the old table (and any stale 8443 meter) is replaced, not merged.
        assert!(r.contains("table inet caphub_door {}\ndelete table inet caphub_door\n"));
        assert!(r.contains("limit rate over 30/minute"));
    }
}

#[cfg(test)]
mod refusal_log_tests {
    use super::*;

    #[test]
    fn refusals_print_at_most_once_a_minute_with_counts() {
        let mut log = RefusalLog::new(443);
        let t = Instant::now();
        let first = log.note("rate", t).expect("first refusal prints");
        assert!(first.contains("relay 443") && first.contains("rate 1"));
        assert!(log.note("rate", t + Duration::from_secs(1)).is_none());
        assert!(log
            .note("open-per-ip", t + Duration::from_secs(30))
            .is_none());
        let next = log
            .note("rate", t + Duration::from_secs(61))
            .expect("next minute prints");
        assert!(
            next.contains("rate 2") && next.contains("open-per-ip 1"),
            "{next}"
        );
    }
}

#[cfg(test)]
mod pb_exempt_tests {
    use super::*;
    use crate::config::PbHosts;

    #[test]
    fn nft_meter_on_443_exempts_exactly_the_pb_hosts_and_nobody_when_the_list_is_empty() {
        let l = Limits {
            exempt: PbHosts::parse("198.51.100.243/32").unwrap(),
            ..Limits::default()
        };
        let r = nftables_rules(&l);
        assert!(r.contains("ip saddr != { 198.51.100.243/32 } tcp dport 443 ct state new meter caphub_door_new {"), "{r}");
        // IPv6 has no PB hosts: its meter exempts nobody.
        assert!(
            r.contains("\t\ttcp dport 443 ct state new meter caphub_door_new6 {"),
            "{r}"
        );
        // Fail closed: an empty list leaves everyone metered.
        let r = nftables_rules(&Limits::default());
        assert!(!r.contains("saddr !="), "{r}");
        assert!(r.contains("\t\ttcp dport 443 ct state new meter caphub_door_new {"));
    }

    #[test]
    fn relay_443_admission_skips_only_pb_hosts() {
        let l = Limits {
            new_per_ip: 2,
            exempt: PbHosts::parse("10.9.9.9/32").unwrap(),
            ..Limits::default()
        };
        let a = Admission::new(l);
        let t = Instant::now();
        let pb: IpAddr = "10.9.9.9".parse().unwrap();
        let other: IpAddr = "10.9.9.10".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..10 {
            held.push(a.admit(pb, t).expect("PB host is not metered"));
        }
        held.push(a.admit(other, t).unwrap());
        held.push(a.admit(other, t).unwrap());
        assert_eq!(a.admit(other, t).err(), Some(Refused::RateLimited));
    }
}
