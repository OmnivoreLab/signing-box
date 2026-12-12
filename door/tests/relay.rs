//! The inbound relay's `serve` loop (FORMATS §71.24) end to end over loopback TCP. Only the local stand-in build can
//! target TCP instead of vsock, so these run with `--features local-standin`.
#![cfg(feature = "local-standin")]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use caphub_door::relay::{serve, Admission, Limits, Target, TargetCell};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// A box stand-in that echoes every byte back.
async fn echo_box() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn door(target: Option<Target>, limits: Limits) -> (SocketAddr, TargetCell) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let cell: TargetCell = Arc::new(RwLock::new(target));
    let c = cell.clone();
    tokio::spawn(async move {
        let _ = serve(l, c, Admission::new(limits)).await;
    });
    (addr, cell)
}

async fn connect_from(src: [u8; 4], door: SocketAddr) -> TcpStream {
    let s = TcpSocket::new_v4().unwrap();
    s.bind(SocketAddr::from((src, 0))).unwrap();
    s.connect(door).await.unwrap()
}

/// Sends a ping and returns whether it came back (false when the door closed the connection).
async fn echoes(s: &mut TcpStream) -> bool {
    if s.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await,
        Ok(Ok(_)) if &buf == b"ping"
    )
}

/// The door closed the connection without relaying (EOF or reset within a few seconds).
async fn closed(s: &mut TcpStream) -> bool {
    let _ = s.write_all(b"ping").await;
    let mut buf = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test]
async fn relays_bytes_to_the_current_target_and_closes_while_no_box_runs() {
    let backend = echo_box().await;
    let (addr, cell) = door(Some(Target::Tcp(backend)), Limits::default()).await;
    let mut c = connect_from([127, 0, 0, 1], addr).await;
    assert!(echoes(&mut c).await);

    // No box (between a stop and the next start): new connections are closed at once.
    *cell.write().unwrap() = None;
    let mut c2 = connect_from([127, 0, 0, 1], addr).await;
    assert!(closed(&mut c2).await);

    // Back after a swap.
    *cell.write().unwrap() = Some(Target::Tcp(backend));
    let mut c3 = connect_from([127, 0, 0, 1], addr).await;
    assert!(echoes(&mut c3).await);
}

#[tokio::test]
async fn per_ip_open_limit_refuses_extra_connections_but_not_other_ips() {
    let backend = echo_box().await;
    let limits = Limits {
        open_per_ip: 1,
        ..Limits::default()
    };
    let (addr, _cell) = door(Some(Target::Tcp(backend)), limits).await;
    let mut first = connect_from([127, 0, 0, 1], addr).await;
    assert!(echoes(&mut first).await);
    let mut second = connect_from([127, 0, 0, 1], addr).await;
    assert!(closed(&mut second).await);
    let mut other_ip = connect_from([127, 0, 0, 2], addr).await;
    assert!(echoes(&mut other_ip).await);
    // Closing the first frees the slot.
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut again = connect_from([127, 0, 0, 1], addr).await;
    assert!(echoes(&mut again).await);
}

#[tokio::test]
async fn total_open_limit_refuses_across_ips() {
    let backend = echo_box().await;
    let limits = Limits {
        open_total: 1,
        ..Limits::default()
    };
    let (addr, _cell) = door(Some(Target::Tcp(backend)), limits).await;
    let mut first = connect_from([127, 0, 0, 1], addr).await;
    assert!(echoes(&mut first).await);
    let mut second = connect_from([127, 0, 0, 2], addr).await;
    assert!(closed(&mut second).await);
}

#[tokio::test]
async fn per_ip_rate_limit_refuses_new_connections_in_the_window() {
    let backend = echo_box().await;
    let limits = Limits {
        new_per_ip: 2,
        ..Limits::default()
    };
    let (addr, _cell) = door(Some(Target::Tcp(backend)), limits).await;
    for _ in 0..2 {
        let mut c = connect_from([127, 0, 0, 1], addr).await;
        assert!(echoes(&mut c).await);
    }
    let mut third = connect_from([127, 0, 0, 1], addr).await;
    assert!(closed(&mut third).await);
}

#[tokio::test]
async fn unreachable_box_closes_the_client_connection() {
    // A port nothing listens on: the dial fails and the client is closed, not left hanging.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let (addr, _cell) = door(Some(Target::Tcp(dead)), Limits::default()).await;
    let mut c = connect_from([127, 0, 0, 1], addr).await;
    assert!(closed(&mut c).await);
}

/// A box that sends a greeting and closes at once.
async fn closing_box() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"bye!").await;
            drop(s);
        }
    });
    addr
}

/// Reads until EOF; true if the connection ended within 5 s without the client sending anything.
async fn ends_silently(s: &mut TcpStream) -> bool {
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .is_ok()
}

#[tokio::test]
async fn box_closing_frees_the_slot_even_if_the_client_stays_silent() {
    let target = Target::Tcp(closing_box().await);
    let limits = Limits {
        open_per_ip: 1,
        ..Limits::default()
    };
    let (door, _cell) = door(Some(target), limits).await;
    let mut a = connect_from([127, 0, 0, 7], door).await;
    assert!(ends_silently(&mut a).await);
    // The slot is free again: a second connection from the same IP is relayed (and also ends).
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut b = connect_from([127, 0, 0, 7], door).await;
    let mut buf = [0u8; 4];
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), b.read_exact(&mut buf)).await,
        Ok(Ok(_)) if &buf == b"bye!"
    ));
}

#[tokio::test]
async fn idle_connection_is_closed() {
    let target = Target::Tcp(echo_box().await);
    let limits = Limits {
        idle: Duration::from_millis(300),
        ..Limits::default()
    };
    let (door, _cell) = door(Some(target), limits).await;
    let mut s = connect_from([127, 0, 0, 8], door).await;
    assert!(echoes(&mut s).await);
    assert!(ends_silently(&mut s).await);
}

#[tokio::test]
async fn one_admission_shared_by_two_listeners_caps_their_total() {
    let target = Target::Tcp(echo_box().await);
    let admission = Admission::new(Limits {
        open_total: 1,
        ..Limits::default()
    });
    let mut doors = Vec::new();
    for _ in 0..2 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        doors.push(l.local_addr().unwrap());
        let cell: TargetCell = Arc::new(RwLock::new(Some(target.clone())));
        let a = admission.clone();
        tokio::spawn(async move {
            let _ = serve(l, cell, a).await;
        });
    }
    let mut first = connect_from([127, 0, 0, 9], doors[0]).await;
    assert!(echoes(&mut first).await);
    let mut second = connect_from([127, 0, 0, 10], doors[1]).await;
    assert!(closed(&mut second).await);
}

#[tokio::test]
async fn saturating_8443_from_one_ip_never_refuses_443_from_the_same_ip() {
    // Two listeners, one admission each (as main.rs wires 443 and 8443).
    let target = Target::Tcp(echo_box().await);
    let limits = Limits {
        new_per_ip: 3,
        open_per_ip: 2,
        ..Limits::default()
    };
    let mut ports = Vec::new();
    for _ in 0..2 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(l.local_addr().unwrap());
        let cell: TargetCell = Arc::new(RwLock::new(Some(target.clone())));
        let a = Admission::new(limits.clone());
        tokio::spawn(async move {
            let _ = serve(l, cell, a).await;
        });
    }
    let (keys, orders) = (ports[0], ports[1]);
    // Exhaust the "8443" budget from one IP: rate and open caps both hit.
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = connect_from([127, 0, 0, 20], orders).await;
        assert!(echoes(&mut s).await);
        held.push(s);
    }
    let mut extra = connect_from([127, 0, 0, 20], orders).await;
    assert!(closed(&mut extra).await, "8443 budget is exhausted");
    // The same IP still gets through on "443".
    let mut k = connect_from([127, 0, 0, 20], keys).await;
    assert!(echoes(&mut k).await, "443 must have its own budget");
}

#[tokio::test]
async fn authenticated_8443_has_no_per_ip_budget_only_the_global_cap() {
    let target = Target::Tcp(echo_box().await);
    // Far above the anonymous per-IP numbers (30/min, 32 open), from ONE IP, as PB's sidecar host does.
    let limits = Limits {
        new_per_ip: 3,
        open_per_ip: 2,
        open_total: 8,
        ..Limits::authenticated()
    };
    let (door, _cell) = door(Some(target), limits).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut s = connect_from([127, 0, 0, 30], door).await;
        assert!(
            echoes(&mut s).await,
            "no per-IP limit on the authenticated port"
        );
        held.push(s);
    }
    // The global cap still holds.
    let mut over = connect_from([127, 0, 0, 30], door).await;
    assert!(closed(&mut over).await, "global cap reached");
}

#[tokio::test]
async fn pb_burst_of_40_per_minute_on_8443_is_admitted_at_the_real_defaults() {
    // The real :8443 limits (Limits::authenticated()), the failure case from 2026-12-10: more than 30 new
    // connections a minute from PB's one IP, each a full handshake (one per box call).
    let target = Target::Tcp(echo_box().await);
    let (door, _cell) = door(Some(target), Limits::authenticated()).await;
    for i in 0..40 {
        let mut s = connect_from([127, 0, 0, 31], door).await;
        assert!(echoes(&mut s).await, "connection {i} refused");
    }
}

#[tokio::test]
async fn keys_page_443_still_refuses_over_30_per_minute_from_one_ip() {
    let target = Target::Tcp(echo_box().await);
    let (door, _cell) = door(Some(target), Limits::default()).await;
    for i in 0..30 {
        let mut s = connect_from([127, 0, 0, 32], door).await;
        assert!(echoes(&mut s).await, "connection {i} within the budget");
    }
    let mut over = connect_from([127, 0, 0, 32], door).await;
    assert!(closed(&mut over).await, "the 31st in the minute is refused");
}

#[tokio::test]
async fn proof_iv_pb_burst_on_443_admitted_while_a_non_pb_ip_is_metered() {
    use caphub_door::config::PbHosts;
    let target = Target::Tcp(echo_box().await);
    let limits = Limits {
        exempt: PbHosts::parse("127.0.0.40/32").unwrap(),
        ..Limits::default()
    };
    let (door, _cell) = door(Some(target), limits).await;
    // PB's pinned host: 40 in a minute, all relayed.
    for i in 0..40 {
        let mut s = connect_from([127, 0, 0, 40], door).await;
        assert!(echoes(&mut s).await, "PB connection {i} refused");
    }
    // Anyone else: the 31st in the minute is refused (and counted in the refusal log).
    for _ in 0..30 {
        let mut s = connect_from([127, 0, 0, 41], door).await;
        assert!(echoes(&mut s).await);
    }
    let mut over = connect_from([127, 0, 0, 41], door).await;
    assert!(closed(&mut over).await, "non-PB 31st refused");
}
