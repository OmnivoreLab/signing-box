//! The exchange port: the box names an exchange server with HTTP CONNECT and the door relays the raw bytes. TLS runs
//! end to end between the box and the exchange; the door never sees inside it and holds no list of exchanges.
//!
//! The door protects its own network: only a DNS name on port 443, never an address, and never a name that leads to a
//! loopback, private, link-local or otherwise non-public address. The name is looked up once, every address found is
//! checked, and only a checked address is dialled, so a second answer from DNS can never replace the checked one.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::is_dns_name;

const PORT: u16 = 443;
/// A CONNECT head is two short lines; a host name is at most 253 bytes and appears twice.
const MAX_HEAD: usize = 1024;
/// Addresses tried for one name.
const MAX_DIALS: usize = 4;
/// Connections open at once on this port.
pub(crate) const MAX_OPEN: usize = 1024;
/// Of those, connections to one host: a slow or silent server can't take the port away from the others. The box has at
/// most 256 orders running at once, so a burst to one exchange fits.
const MAX_PER_HOST: usize = 256;
/// Lookups running at once, counting those whose caller has already given up.
const MAX_LOOKUPS: usize = 32;
/// Refusals printed per minute; the rest are counted, so they can't push alarms out of the console log.
const LINES_PER_MINUTE: u32 = 20;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(120);
const LIFETIME: Duration = Duration::from_secs(3600);

/// How the door reaches the internet. A trait so tests can see exactly what is looked up and dialled.
pub trait Net: Send + Sync + 'static {
    type Conn: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn lookup(&self, host: &str) -> impl Future<Output = std::io::Result<Vec<IpAddr>>> + Send;
    fn dial(&self, addr: SocketAddr) -> impl Future<Output = std::io::Result<Self::Conn>> + Send;
}

/// The host's own resolver and TCP.
pub struct Internet {
    lookups: Arc<Semaphore>,
}

impl Default for Internet {
    fn default() -> Self {
        Internet {
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        }
    }
}

/// Runs a blocking call on its own thread. The permit goes with the thread: a caller that times out leaves it running,
/// and it counts until it really ends.
async fn limited<T: Send + 'static>(
    permits: &Arc<Semaphore>,
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    let permit = permits
        .clone()
        .acquire_owned()
        .await
        .map_err(std::io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(std::io::Error::other)?
}

impl Net for Internet {
    type Conn = tokio::net::TcpStream;
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        // The final dot makes the name absolute: the resolver must not try it inside a search domain.
        let name = format!("{host}.");
        limited(&self.lookups, move || {
            Ok((name.as_str(), PORT)
                .to_socket_addrs()?
                .map(|a| a.ip())
                .collect())
        })
        .await
    }
    async fn dial(&self, addr: SocketAddr) -> std::io::Result<Self::Conn> {
        let s = tokio::net::TcpStream::connect(addr).await?;
        s.set_nodelay(true)?;
        Ok(s)
    }
}

/// Why a request was not relayed: 403 is the door's rule, 502 is DNS or the network.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    pub reason: &'static str,
}

const fn forbidden(reason: &'static str) -> Refused {
    Refused {
        status: 403,
        reason,
    }
}

const fn unreachable(reason: &'static str) -> Refused {
    Refused {
        status: 502,
        reason,
    }
}

/// The host of `CONNECT <host>:443 HTTP/1.1` with exactly one header, `Host`, naming the same target.
pub fn parse_head(head: &[u8]) -> Result<String, Refused> {
    let text = std::str::from_utf8(head).map_err(|_| forbidden("head is not text"))?;
    let body = text
        .strip_suffix("\r\n\r\n")
        .ok_or(forbidden("head is cut off"))?;
    let mut lines = body.split("\r\n");
    let target = lines
        .next()
        .and_then(|l| l.strip_prefix("CONNECT "))
        .and_then(|l| l.strip_suffix(" HTTP/1.1"))
        .ok_or(forbidden("not a CONNECT request"))?;
    let (host, port) = target.rsplit_once(':').ok_or(forbidden("no port"))?;
    if port != "443" {
        return Err(forbidden("port is not 443"));
    }
    if !is_dns_name(host) {
        return Err(forbidden("not a DNS name"));
    }
    let named = lines
        .next()
        .and_then(|l| l.split_once(": "))
        .filter(|(k, v)| k.eq_ignore_ascii_case("host") && *v == target);
    if named.is_none() || lines.next().is_some() {
        return Err(forbidden("headers are not exactly the same Host"));
    }
    Ok(host.to_string())
}

/// Refuses every address that isn't a public unicast one.
pub fn check_address(ip: IpAddr) -> Result<(), Refused> {
    match ip {
        IpAddr::V4(a) => check_v4(a),
        IpAddr::V6(a) => check_v6(a),
    }
}

fn check_v4(a: Ipv4Addr) -> Result<(), Refused> {
    let why = match a.octets() {
        [0, ..] => "address: unspecified",
        [127, ..] => "address: loopback",
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => "address: private",
        [169, 254, ..] => "address: link-local",
        [100, 64..=127, ..] => "address: shared",
        [192, 0, 0, _] | [192, 88, 99, _] | [198, 18..=19, ..] => "address: special purpose",
        [224..=239, ..] => "address: multicast",
        [240..=255, ..] => "address: reserved",
        _ => return Ok(()),
    };
    Err(forbidden(why))
}

/// Public IPv6 is 2000::/3. Everything else is refused with it: loopback, unique local, link-local, multicast and the
/// forms that carry an IPv4 address (mapped, compatible, NAT64). Inside 2000::/3, the two tunnels that also carry one.
fn check_v6(a: Ipv6Addr) -> Result<(), Refused> {
    let s = a.segments();
    if s[0] & 0xe000 != 0x2000 {
        return Err(forbidden("address: IPv6 not public"));
    }
    if s[0] == 0x2002 || (s[0] == 0x2001 && s[1] == 0) {
        return Err(forbidden("address: IPv6 tunnel"));
    }
    Ok(())
}

/// One lookup. All its addresses must be public: one bad address refuses the name, whatever else it resolves to.
async fn checked_addresses<N: Net>(net: &N, host: &str) -> Result<Vec<SocketAddr>, Refused> {
    let found = match tokio::time::timeout(LOOKUP_TIMEOUT, net.lookup(host)).await {
        Ok(Ok(v)) if !v.is_empty() => v,
        _ => return Err(unreachable("name does not resolve")),
    };
    for ip in &found {
        check_address(*ip)?;
    }
    Ok(found
        .into_iter()
        .take(MAX_DIALS)
        .map(|ip| SocketAddr::new(ip, PORT))
        .collect())
}

async fn open<N: Net>(net: &N, host: &str) -> Result<N::Conn, Refused> {
    for addr in checked_addresses(net, host).await? {
        if let Ok(Ok(s)) = tokio::time::timeout(DIAL_TIMEOUT, net.dial(addr)).await {
            return Ok(s);
        }
    }
    Err(unreachable("no connection"))
}

async fn read_head(s: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Refused> {
    let mut head = Vec::with_capacity(256);
    let mut buf = [0u8; 256];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if head.len() > MAX_HEAD {
            return Err(forbidden("head is too long"));
        }
        match s.read(&mut buf).await {
            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
            _ => return Err(forbidden("head is cut off")),
        }
    }
    // The box sends nothing more until it has the answer, so anything after the head is refused by parse_head.
    Ok(head)
}

/// What the connections of one port share.
#[derive(Default)]
struct Shared {
    /// Open connections per host.
    hosts: Mutex<HashMap<String, usize>>,
    refusals: Mutex<RefusalLines>,
}

/// One host's place among its [`MAX_PER_HOST`], given back when dropped.
struct HostSlot {
    shared: Arc<Shared>,
    host: String,
}

impl HostSlot {
    fn take(shared: &Arc<Shared>, host: &str) -> Result<HostSlot, Refused> {
        let mut m = shared.hosts.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(host.to_string()).or_default();
        if *n >= MAX_PER_HOST {
            return Err(unreachable("too many connections to this host"));
        }
        *n += 1;
        Ok(HostSlot {
            shared: shared.clone(),
            host: host.to_string(),
        })
    }
}

impl Drop for HostSlot {
    fn drop(&mut self) {
        let mut m = self.shared.hosts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.host) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.host);
            }
        }
    }
}

/// Decides which refusals are printed.
#[derive(Default)]
struct RefusalLines {
    minute: Option<Instant>,
    printed: u32,
    skipped: u64,
}

impl RefusalLines {
    /// The lines to print for one more refusal: itself, or nothing once the minute's share is used up; first the count
    /// of those skipped in the minute before.
    fn note(&mut self, host: &str, r: &Refused, now: Instant) -> Vec<String> {
        let mut out = Vec::new();
        let same = |t: Instant| now.duration_since(t) < Duration::from_secs(60);
        if !self.minute.is_some_and(same) {
            if self.skipped > 0 {
                out.push(format!(
                    "caphub-door: connect refused {} more, not shown",
                    self.skipped
                ));
            }
            *self = RefusalLines {
                minute: Some(now),
                ..RefusalLines::default()
            };
        }
        if self.printed < LINES_PER_MINUTE {
            self.printed += 1;
            out.push(format!(
                "caphub-door: connect refused host={host} status={} reason={}",
                r.status, r.reason
            ));
        } else {
            self.skipped += 1;
        }
        out
    }
}

impl Shared {
    fn refused(&self, host: &str, r: &Refused) {
        let mut lines = self.refusals.lock().unwrap_or_else(|p| p.into_inner());
        for l in lines.note(host, r, Instant::now()) {
            eprintln!("{l}");
        }
    }
}

async fn answer(client: &mut (impl AsyncWrite + Unpin), text: &str) -> bool {
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, client.write_all(text.as_bytes())).await,
        Ok(Ok(()))
    )
}

/// Serves one connection from the box.
async fn handle<S, N>(mut client: S, net: &N, shared: &Arc<Shared>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    N: Net,
{
    let mut host = String::from("-");
    let opened = async {
        let head = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client))
            .await
            .unwrap_or(Err(forbidden("head timed out")))?;
        host = parse_head(&head)?;
        let slot = HostSlot::take(shared, &host)?;
        Ok((open(net, &host).await?, slot))
    }
    .await;
    match opened {
        Ok((mut server, _slot)) => {
            if answer(&mut client, "HTTP/1.1 200 OK\r\n\r\n").await {
                crate::relay::pump(&mut client, &mut server, IDLE, LIFETIME).await;
            }
        }
        Err(r) => {
            shared.refused(&host, &r);
            let text = if r.status == 403 {
                "Forbidden"
            } else {
                "Bad Gateway"
            };
            answer(
                &mut client,
                &format!("HTTP/1.1 {} {text}\r\n\r\n", r.status),
            )
            .await;
        }
    }
    let _ = tokio::time::timeout(WRITE_TIMEOUT, client.shutdown()).await;
}

/// Accepts from `next` for as long as this future is polled. Dropping it closes every open connection with it.
pub async fn serve<S, N, F>(next: impl FnMut() -> F, net: Arc<N>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    N: Net,
    F: Future<Output = std::io::Result<S>>,
{
    serve_at_most(MAX_OPEN, next, net).await;
}

async fn serve_at_most<S, N, F>(max_open: usize, mut next: impl FnMut() -> F, net: Arc<N>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    N: Net,
    F: Future<Output = std::io::Result<S>>,
{
    let shared = Arc::new(Shared::default());
    let slots = Arc::new(Semaphore::new(max_open));
    let mut open: JoinSet<()> = JoinSet::new();
    loop {
        while open.try_join_next().is_some() {}
        let client = match next().await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // Full: closed at once, so the box knows now and doesn't wait in a queue nobody serves.
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            shared.refused("-", &unreachable("too many connections open"));
            continue;
        };
        let (net, shared) = (net.clone(), shared.clone());
        open.spawn(async move {
            let _slot = slot;
            handle(client, &*net, &shared).await;
        });
    }
}

/// The exchange port on vsock, for the enclave `cid` alone: any other peer is closed unanswered.
pub async fn serve_vsock(port: u32, cid: u32) -> std::io::Result<impl Future<Output = ()> + Send> {
    let l = tokio_vsock::VsockListener::bind(tokio_vsock::VsockAddr::new(
        tokio_vsock::VMADDR_CID_ANY,
        port,
    ))?;
    Ok(async move {
        let l = &l;
        let next = || async move {
            loop {
                let (s, peer) = l.accept().await?;
                if peer.cid() == cid {
                    return Ok(s);
                }
            }
        };
        serve(next, Arc::new(Internet::default())).await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    /// Answers each lookup with the next list, and records lookups and dials.
    struct Fake {
        answers: Mutex<Vec<Vec<IpAddr>>>,
        lookups: Mutex<Vec<String>>,
        dials: Mutex<Vec<SocketAddr>>,
        down: Vec<IpAddr>,
        /// The far ends of the connections dialled, kept open.
        far: Mutex<Vec<DuplexStream>>,
    }

    impl Fake {
        fn new(answers: &[&[&str]]) -> Fake {
            let ips = |l: &&[&str]| l.iter().map(|a| a.parse().unwrap()).collect();
            Fake {
                answers: Mutex::new(answers.iter().map(ips).collect()),
                lookups: Mutex::default(),
                dials: Mutex::default(),
                down: vec![],
                far: Mutex::default(),
            }
        }
        fn dialled(&self) -> Vec<String> {
            self.dials
                .lock()
                .unwrap()
                .iter()
                .map(|a| a.to_string())
                .collect()
        }
    }

    impl Net for Fake {
        type Conn = DuplexStream;
        async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
            self.lookups.lock().unwrap().push(host.to_string());
            let mut a = self.answers.lock().unwrap();
            if a.is_empty() {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            Ok(a.remove(0))
        }
        async fn dial(&self, addr: SocketAddr) -> std::io::Result<DuplexStream> {
            self.dials.lock().unwrap().push(addr);
            if self.down.contains(&addr.ip()) {
                return Err(std::io::ErrorKind::ConnectionRefused.into());
            }
            let (near, far) = tokio::io::duplex(4096);
            self.far.lock().unwrap().push(far);
            Ok(near)
        }
    }

    fn head(target: &str) -> String {
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
    }

    /// Sends `request` and returns the door's whole answer.
    async fn ask(net: &Fake, request: &str) -> String {
        let (mut near, far) = tokio::io::duplex(8192);
        near.write_all(request.as_bytes()).await.unwrap();
        near.shutdown().await.unwrap();
        let mut out = String::new();
        let shared = Arc::default();
        let (_, r) = tokio::join!(handle(far, net, &shared), near.read_to_string(&mut out));
        r.unwrap();
        out
    }

    const FORBIDDEN: &str = "HTTP/1.1 403 Forbidden\r\n\r\n";
    const GATEWAY: &str = "HTTP/1.1 502 Bad Gateway\r\n\r\n";

    #[tokio::test]
    async fn an_approved_host_is_relayed_both_ways() {
        let net = Arc::new(Fake::new(&[&["198.51.100.7"]]));
        let (mut near, far) = tokio::io::duplex(8192);
        let n = net.clone();
        let door = tokio::spawn(async move { handle(far, &*n, &Arc::default()).await });
        near.write_all(head("api.example.com:443").as_bytes())
            .await
            .unwrap();
        let mut ok = [0u8; 19];
        near.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"HTTP/1.1 200 OK\r\n\r\n");
        let mut server = net.far.lock().unwrap().pop().unwrap();
        let mut b = [0u8; 5];
        near.write_all(b"hello").await.unwrap();
        server.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        server.write_all(b"world").await.unwrap();
        near.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"world");
        drop(server);
        door.await.unwrap();
        assert_eq!(net.dialled(), ["198.51.100.7:443"]);
        assert_eq!(*net.lookups.lock().unwrap(), ["api.example.com"]);
    }

    #[tokio::test]
    async fn only_a_dns_name_on_443_is_even_looked_up() {
        let h = "api.example.com:443";
        let bad = [
            head("api.example.com:80"),
            head("api.example.com:0443"),
            head("api.example.com"),
            head("198.51.100.7:443"),
            head("127.0.0.1:443"),
            head("[::1]:443"),
            head("[::ffff:127.0.0.1]:443"),
            head("2130706433:443"),
            head("0x7f.0.0.1:443"),
            head("localhost:443"),
            head("api.example.com.:443"),
            head("API.example.com:443"),
            head("user@api.example.com:443"),
            format!("GET https://{h}/ HTTP/1.1\r\nHost: {h}\r\n\r\n"),
            format!("CONNECT {h} HTTP/1.0\r\nHost: {h}\r\n\r\n"),
            format!("CONNECT {h} HTTP/1.1\r\n\r\n"),
            format!("CONNECT {h} HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n"),
            format!("CONNECT {h} HTTP/1.1\r\nHost: {h}\r\nX-A: b\r\n\r\n"),
            format!("CONNECT {h} HTTP/1.1\r\nHost: {h}\r\n"),
            format!("{}early bytes", head(h)),
            format!("CONNECT {h} HTTP/1.1\r\nHost: {}\r\n\r\n", "a".repeat(4000)),
            String::new(),
        ];
        for r in bad {
            let net = Fake::new(&[&["198.51.100.7"]]);
            assert_eq!(ask(&net, &r).await, FORBIDDEN, "{r:?}");
            assert!(net.lookups.lock().unwrap().is_empty(), "looked up: {r:?}");
            assert!(net.dialled().is_empty(), "dialled: {r:?}");
        }
    }

    #[tokio::test]
    async fn a_name_leading_to_a_non_public_address_is_refused_and_never_dialled() {
        let bad = [
            ("loopback", "127.0.0.1"),
            ("loopback", "127.9.9.9"),
            ("loopback", "::1"),
            ("private", "10.0.0.1"),
            ("private", "172.16.0.1"),
            ("private", "172.31.255.254"),
            ("private", "192.168.1.1"),
            ("unique local", "fc00::1"),
            ("unique local", "fd12::1"),
            ("link-local", "169.254.1.1"),
            ("link-local", "fe80::1"),
            ("metadata", "169.254.169.254"),
            ("metadata", "fd00:ec2::254"),
            ("metadata", "::ffff:169.254.169.254"),
            ("mapped", "::ffff:127.0.0.1"),
            ("mapped", "::ffff:10.0.0.1"),
            ("compatible", "::10.0.0.1"),
            ("NAT64", "64:ff9b::a00:1"),
            ("6to4", "2002:a00:1::1"),
            ("Teredo", "2001:0:a00:1::1"),
            ("shared", "100.64.0.1"),
            ("unspecified", "0.0.0.0"),
            ("unspecified", "::"),
            ("multicast", "224.0.0.1"),
            ("multicast", "ff02::1"),
            ("broadcast", "255.255.255.255"),
            ("special", "198.18.0.1"),
            ("special", "192.0.0.8"),
        ];
        for (what, ip) in bad {
            let net = Fake::new(&[&[ip]]);
            assert_eq!(
                ask(&net, &head("api.example.com:443")).await,
                FORBIDDEN,
                "{what} {ip}"
            );
            assert!(net.dialled().is_empty(), "dialled {what} {ip}");
            // One bad address among good ones refuses the name too, in either order.
            for both in [["198.51.100.7", ip], [ip, "198.51.100.7"]] {
                let net = Fake::new(&[&both]);
                assert_eq!(
                    ask(&net, &head("api.example.com:443")).await,
                    FORBIDDEN,
                    "{both:?}"
                );
                assert!(net.dialled().is_empty(), "dialled {both:?}");
            }
        }
        for ok in [
            "9.255.255.255",
            "11.0.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "169.253.0.1",
            "223.1.1.1",
            "2606:4700::1",
        ] {
            assert_eq!(check_address(ok.parse().unwrap()), Ok(()), "{ok}");
        }
    }

    #[tokio::test]
    async fn the_checked_address_is_the_one_dialled_even_if_dns_changes() {
        let net = Fake::new(&[&["198.51.100.7"], &["10.0.0.1"]]);
        assert!(ask(&net, &head("api.example.com:443"))
            .await
            .starts_with("HTTP/1.1 200"));
        assert_eq!(net.lookups.lock().unwrap().len(), 1, "exactly one lookup");
        assert_eq!(net.dialled(), ["198.51.100.7:443"]);
    }

    #[tokio::test]
    async fn dns_and_connect_failures_answer_502() {
        let net = Fake::new(&[]);
        assert_eq!(ask(&net, &head("api.example.com:443")).await, GATEWAY);
        let net = Fake::new(&[&[]]);
        assert_eq!(ask(&net, &head("api.example.com:443")).await, GATEWAY);
        let mut net = Fake::new(&[&["198.51.100.7"]]);
        net.down = vec!["198.51.100.7".parse().unwrap()];
        assert_eq!(ask(&net, &head("api.example.com:443")).await, GATEWAY);
        // The next checked address is tried when the first is down.
        let mut net = Fake::new(&[&["198.51.100.7", "198.51.100.8"]]);
        net.down = vec!["198.51.100.7".parse().unwrap()];
        assert!(ask(&net, &head("api.example.com:443"))
            .await
            .starts_with("HTTP/1.1 200"));
        assert_eq!(net.dialled(), ["198.51.100.7:443", "198.51.100.8:443"]);
    }

    /// A swap stops the port; nothing it opened may outlive it.
    #[tokio::test]
    async fn stopping_the_port_closes_its_connections() {
        let (mut near, far) = tokio::io::duplex(1024);
        let mut one = Some(far);
        let task = tokio::spawn(serve(
            move || {
                let s = one.take();
                async move {
                    match s {
                        Some(s) => Ok(s),
                        None => std::future::pending().await,
                    }
                }
            },
            Arc::new(Fake::new(&[&["198.51.100.7"]])),
        ));
        near.write_all(head("api.example.com:443").as_bytes())
            .await
            .unwrap();
        let mut ok = [0u8; 19];
        near.read_exact(&mut ok).await.unwrap();
        task.abort();
        let _ = task.await;
        // At once, not when the idle limit ends it.
        let end = tokio::time::timeout(Duration::from_secs(2), near.read(&mut ok)).await;
        assert_eq!(end.expect("still open after the port stopped").unwrap(), 0);
    }

    /// Hands out the given clients, then waits forever.
    fn clients(
        mut all: Vec<DuplexStream>,
    ) -> impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<DuplexStream>> + Send>>
    {
        all.reverse();
        move || match all.pop() {
            Some(s) => Box::pin(std::future::ready(Ok(s))),
            None => Box::pin(std::future::pending()),
        }
    }

    async fn status(near: &mut DuplexStream, host: &str) -> Option<String> {
        let _ = near
            .write_all(head(&format!("{host}:443")).as_bytes())
            .await;
        let mut b = [0u8; 12];
        near.read_exact(&mut b).await.ok()?;
        Some(String::from_utf8_lossy(&b[9..]).to_string())
    }

    #[tokio::test]
    async fn one_host_cannot_take_the_port_from_the_others() {
        let one: &[&str] = &["198.51.100.7"];
        let net = Fake::new(&vec![one; MAX_PER_HOST + 3]);
        let (mut near, far): (Vec<_>, Vec<_>) = (0..MAX_PER_HOST + 3)
            .map(|_| tokio::io::duplex(1024))
            .unzip();
        let task = tokio::spawn(serve(clients(far), Arc::new(net)));
        for n in &mut near[..MAX_PER_HOST] {
            assert_eq!(status(n, "slow.example.com").await.as_deref(), Some("200"));
        }
        let last = near.len() - 1;
        assert_eq!(
            status(&mut near[last], "slow.example.com").await.as_deref(),
            Some("502")
        );
        assert_eq!(
            status(&mut near[last - 1], "other.example.com")
                .await
                .as_deref(),
            Some("200")
        );
        // A closed connection gives its place back.
        near[0].shutdown().await.unwrap();
        let mut rest = Vec::new();
        near[0].read_to_end(&mut rest).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            status(&mut near[last - 2], "slow.example.com")
                .await
                .as_deref(),
            Some("200")
        );
        task.abort();
    }

    #[tokio::test]
    async fn a_full_port_closes_new_connections_at_once() {
        let one: &[&str] = &["198.51.100.7"];
        let (mut near, far): (Vec<_>, Vec<_>) = (0..3).map(|_| tokio::io::duplex(1024)).unzip();
        let task = tokio::spawn(serve_at_most(
            2,
            clients(far),
            Arc::new(Fake::new(&[one; 3])),
        ));
        assert_eq!(
            status(&mut near[0], "a.example.com").await.as_deref(),
            Some("200")
        );
        assert_eq!(
            status(&mut near[1], "b.example.com").await.as_deref(),
            Some("200")
        );
        let third = tokio::time::timeout(
            Duration::from_secs(2),
            status(&mut near[2], "c.example.com"),
        );
        assert_eq!(
            third.await.expect("left waiting"),
            None,
            "closed, not answered"
        );
        task.abort();
    }

    #[tokio::test]
    async fn an_abandoned_lookup_still_counts_until_its_thread_ends() {
        let permits = Arc::new(Semaphore::new(1));
        let (end, wait) = std::sync::mpsc::channel::<()>();
        let stuck = limited(&permits, move || {
            let _ = wait.recv();
            Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_millis(100), stuck)
            .await
            .is_err());
        let next = tokio::time::timeout(Duration::from_millis(100), limited(&permits, || Ok(())));
        assert!(
            next.await.is_err(),
            "the abandoned lookup's permit was given back early"
        );
        end.send(()).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), limited(&permits, || Ok(7)));
        assert_eq!(next.await.unwrap().unwrap(), 7);
    }

    #[test]
    fn refusal_lines_are_limited_per_minute_and_none_is_lost_from_the_count() {
        let (mut l, t) = (RefusalLines::default(), Instant::now());
        let r = forbidden("port is not 443");
        let first = l.note("a.example.com", &r, t);
        assert_eq!(
            first,
            ["caphub-door: connect refused host=a.example.com status=403 reason=port is not 443"]
        );
        let printed: usize = (0..500).map(|_| l.note("a.example.com", &r, t).len()).sum();
        assert_eq!(printed + 1, LINES_PER_MINUTE as usize);
        let later = l.note("b.example.com", &r, t + Duration::from_secs(60));
        assert_eq!(later.len(), 2);
        assert_eq!(later[0], "caphub-door: connect refused 481 more, not shown");
        assert!(later[1].contains("host=b.example.com"));
    }
}
