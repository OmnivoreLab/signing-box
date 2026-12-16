//! The checks on one exchange's integration entry.

use pb_formats::common::{B64u, Exchange, Hash32};
use pb_formats::integration::*;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// Two DER SEQUENCEs in the order the entry needs.
fn roots() -> Vec<B64u> {
    let mut d: Vec<Vec<u8>> = (1..=2u8).map(|i| vec![0x30, 1, i]).collect();
    d.sort_by_key(|x| Hash32::of(x).0);
    d.iter().map(|x| B64u::encode(x)).collect()
}

fn good() -> Integration {
    let host = |api: &str, stream: &str| IntegrationHost {
        api: api.into(),
        private_stream: Some(stream.into()),
        tls_roots: roots(),
    };
    Integration {
        exchange: Exchange::Bybit,
        hosts: vec![
            host("api.eu.exchange.example", "stream.eu.exchange.example"),
            host("api.exchange.example", "stream.exchange.example"),
        ],
        settle_window_ms: 15_000,
        recv_window_ms: Some(5_000),
        not_definite: s(&["10001", "10002"]),
        refuse_permissions: s(&["Earn:Redeem", "Wallet:Withdraw"]),
    }
}

#[test]
fn a_complete_integration_is_accepted_and_has_one_encoding() {
    let g = good();
    assert_eq!(g.check(), Ok(()));
    let b = pb_formats::canonical::canonical_bytes(&g).unwrap();
    let back: Integration = pb_formats::canonical::from_slice_checked(&b).unwrap();
    assert_eq!(back, g);
    let mut extra: serde_json::Value = serde_json::from_slice(&b).unwrap();
    extra["trading_limit"] = 1.into();
    assert!(serde_json::from_value::<Integration>(extra).is_err());
}

/// The entry has no field that says what may trade, what is a definite refusal, or any limit: one that tries is not
/// an integration at all.
#[test]
fn nothing_that_loosens_can_be_written() {
    let b = serde_json::to_value(good()).unwrap();
    for field in [
        "permissions",
        "trading",
        "definite_refusals",
        "product_types",
        "refuse_products",
        "rate_limits",
        "credential_sizes",
        "tls_roots",
        "max_order_usd",
        "enabled",
    ] {
        let mut v = b.clone();
        v[field] = serde_json::json!([]);
        assert!(serde_json::from_value::<Integration>(v).is_err(), "{field}");
    }
    // TLS roots belong to their host: none can be left out or shared.
    let mut v = b.clone();
    v["hosts"][0].as_object_mut().unwrap().remove("tls_roots");
    assert!(serde_json::from_value::<Integration>(v).is_err());
}

#[test]
fn every_malformed_field_is_refused() {
    type Change = fn(&mut Integration);
    let cases: [(&str, Change); 22] = [
        ("no hosts", |i| i.hosts.clear()),
        ("host order", |i| i.hosts.reverse()),
        ("host twice", |i| i.hosts[1] = i.hosts[0].clone()),
        ("a URL", |i| {
            i.hosts[0].api = "https://api.exchange.example".into()
        }),
        ("a port", |i| {
            i.hosts[0].api = "api.exchange.example:443".into()
        }),
        ("an address", |i| i.hosts[0].api = "127.0.0.1".into()),
        ("a bad stream", |i| {
            i.hosts[0].private_stream = Some("wss://x.example".into())
        }),
        ("no roots", |i| i.hosts[1].tls_roots.clear()),
        ("root order", |i| i.hosts[1].tls_roots.reverse()),
        ("root twice", |i| {
            i.hosts[1].tls_roots[1] = i.hosts[1].tls_roots[0].clone()
        }),
        ("root not DER", |i| {
            i.hosts[1].tls_roots[0] = B64u::encode(b"-----BEGIN")
        }),
        ("root with a tail", |i| {
            i.hosts[1].tls_roots = vec![B64u::encode(&[0x30, 1, 1, 0])]
        }),
        ("root, long length", |i| {
            i.hosts[1].tls_roots = vec![B64u::encode(&[0x30, 0x81, 1, 1])]
        }),
        ("settle too short", |i| i.settle_window_ms = 4_999),
        ("settle too long", |i| i.settle_window_ms = 600_001),
        ("recv zero", |i| i.recv_window_ms = Some(0)),
        ("recv outlasts settle", |i| i.recv_window_ms = Some(15_000)),
        ("refusal order", |i| i.not_definite.reverse()),
        ("an empty refusal", |i| i.not_definite = vec!["".into()]),
        ("a space", |i| i.not_definite = vec!["10 001".into()]),
        ("permission twice", |i| {
            i.refuse_permissions = vec!["spot".into(), "spot".into()]
        }),
        ("permission order", |i| i.refuse_permissions.reverse()),
    ];
    for (name, change) in cases {
        let mut i = good();
        change(&mut i);
        assert!(i.check().is_err(), "{name}");
    }
}

#[test]
fn the_stricter_of_two_never_loosens_either() {
    let old = good();
    let mut new = good();
    // The new entry takes one root and one code away, and adds a host, a longer wait and looser values.
    new.hosts[1].tls_roots.pop();
    new.hosts.push(IntegrationHost {
        api: "new.exchange.example".into(),
        private_stream: None,
        tls_roots: roots(),
    });
    new.not_definite = s(&["10001", "10009"]);
    new.refuse_permissions = s(&["Earn:Other"]);
    new.settle_window_ms = 10_000;
    new.recv_window_ms = None;
    assert_eq!(new.check(), Ok(()));
    let x = old.stricter(&new).unwrap();
    assert_eq!(x, new.stricter(&old).unwrap(), "the order does not matter");
    assert_eq!(x.check(), Ok(()));
    assert_eq!(x.hosts.len(), 2, "the added host waits");
    assert_eq!(
        x.hosts[1].tls_roots, new.hosts[1].tls_roots,
        "the removed root is gone at once"
    );
    assert_eq!(
        (x.settle_window_ms, x.recv_window_ms),
        (15_000, Some(5_000))
    );
    assert_eq!(x.not_definite, s(&["10001", "10002", "10009"]));
    assert_eq!(
        x.refuse_permissions,
        s(&["Earn:Other", "Earn:Redeem", "Wallet:Withdraw"])
    );
    assert_eq!(old.stricter(&old).unwrap(), old);

    // A changed stream host is in neither; a host whose roots are all new is not there; nothing left is none at all.
    let mut n = good();
    n.hosts[0].private_stream = Some("other.exchange.example".into());
    assert_eq!(old.stricter(&n).unwrap().hosts[0].private_stream, None);
    let mut n = good();
    n.hosts[0].tls_roots = vec![B64u::encode(&[0x30, 1, 9])];
    assert_eq!(old.stricter(&n).unwrap().hosts.len(), 1);
    n.hosts.remove(1);
    assert!(old.stricter(&n).is_none());
    let mut n = good();
    n.exchange = Exchange::Okx;
    assert!(old.stricter(&n).is_none());
}
