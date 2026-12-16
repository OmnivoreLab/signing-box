//! What the door relays, derived from the box's own image config (box-main `BoxConfig`), so the door's inbound map
//! and vsock-proxy allow-list can never drift from what the box listens on and dials (SPEC "The door").
//!
//! Only the two fields the door needs are read; every other box-config field is ignored here and checked by the box.

use std::collections::BTreeSet;

use serde::Deserialize;

/// The parent instance's CID as seen from the enclave; the enclave dials vsock-proxy here (box-transport DOOR_CID).
pub const PARENT_CID: u32 = 3;

/// The door's IMDS, the only IP destination the box may have (box-main config, FORMATS §63).
pub const IMDS_HOST: &str = "169.254.169.254";
pub const IMDS_PORT: u16 = 80;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("box config: {0}")]
    Parse(String),
    #[error("door config: {0}")]
    Invalid(String),
}

#[derive(Debug, Deserialize)]
struct BoxConfigSubset {
    listeners: Listeners,
    outbound: Vec<OutboundRoute>,
    /// Absent in configs of versions that list their exchanges in `outbound`.
    #[serde(default)]
    exchange_proxy: Option<ListenAddr>,
}

#[derive(Debug, Deserialize)]
struct Listeners {
    keys_page: ListenAddr,
    orders: ListenAddr,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ListenAddr {
    Vsock {
        port: u32,
    },
    Tcp {
        #[serde(rename = "addr")]
        _addr: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboundRoute {
    host: String,
    port: u16,
    via: ListenAddr,
}

/// One outbound destination the enclave may reach: vsock-proxy listens on `vsock_port` and forwards to `host:port`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProxyRoute {
    pub vsock_port: u32,
    pub host: String,
    pub port: u16,
}

/// The box's two inbound listeners (vsock ports inside the enclave).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoxListeners {
    pub keys_page_vsock: u32,
    pub orders_vsock: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxRoutes {
    pub listeners: BoxListeners,
    /// Sorted by vsock port.
    pub outbound: Vec<ProxyRoute>,
    /// The vsock port on which the box names an exchange server with HTTP CONNECT. Never an `outbound` route.
    pub exchange_proxy_vsock: Option<u32>,
}

/// Reads the box image config (JSON). Refuses TCP listeners/routes (never on a door: the enclave speaks vsock), port 0,
/// a vsock port used twice, a destination listed twice, and hosts that are not plain DNS names.
pub fn box_routes(box_config_json: &[u8]) -> Result<BoxRoutes, ConfigError> {
    let c: BoxConfigSubset =
        serde_json::from_slice(box_config_json).map_err(|e| ConfigError::Parse(e.to_string()))?;
    let vsock = |a: &ListenAddr, what: &str| match a {
        ListenAddr::Vsock { port: 0 } => Err(ConfigError::Invalid(format!("{what}: vsock port 0"))),
        ListenAddr::Vsock { port } => Ok(*port),
        ListenAddr::Tcp { .. } => Err(ConfigError::Invalid(format!(
            "{what}: tcp never runs on a door (vsock only)"
        ))),
    };
    let listeners = BoxListeners {
        keys_page_vsock: vsock(&c.listeners.keys_page, "listeners.keys_page")?,
        orders_vsock: vsock(&c.listeners.orders, "listeners.orders")?,
    };
    if listeners.keys_page_vsock == listeners.orders_vsock {
        return Err(ConfigError::Invalid("listeners share a vsock port".into()));
    }
    if c.outbound.is_empty() {
        return Err(ConfigError::Invalid("outbound list is empty".into()));
    }
    let mut ports = BTreeSet::new();
    let mut dests = BTreeSet::new();
    let mut outbound = Vec::with_capacity(c.outbound.len());
    for r in &c.outbound {
        let what = format!("outbound {}:{}", r.host, r.port);
        let vsock_port = vsock(&r.via, &what)?;
        if r.port == 0 {
            return Err(ConfigError::Invalid(format!("{what}: port 0")));
        }
        // The one IP route: the door's IMDS at its fixed address and port, which box-main requires (FORMATS §63);
        // the box fetches its bootstrap credentials through it. Every other host must be a DNS name.
        let imds = r.host == IMDS_HOST && r.port == IMDS_PORT;
        if !imds && !is_dns_name(&r.host) {
            return Err(ConfigError::Invalid(format!(
                "{what}: host is not a DNS name"
            )));
        }
        if !ports.insert(vsock_port) {
            return Err(ConfigError::Invalid(format!(
                "{what}: vsock port {vsock_port} used twice"
            )));
        }
        if !dests.insert((r.host.clone(), r.port)) {
            return Err(ConfigError::Invalid(format!("{what}: listed twice")));
        }
        outbound.push(ProxyRoute {
            vsock_port,
            host: r.host.clone(),
            port: r.port,
        });
    }
    let exchange_proxy_vsock = c
        .exchange_proxy
        .as_ref()
        .map(|a| vsock(a, "exchange_proxy"))
        .transpose()?;
    if exchange_proxy_vsock.is_some_and(|p| ports.contains(&p)) {
        return Err(ConfigError::Invalid(
            "exchange_proxy shares an outbound route's vsock port".into(),
        ));
    }
    outbound.sort();
    Ok(BoxRoutes {
        listeners,
        outbound,
        exchange_proxy_vsock,
    })
}

/// Lowercase LDH labels, at least two labels, no trailing dot, not all-numeric (no IP literals): the
/// allow-list names hosts, never addresses.
pub fn is_dns_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    // No hex-dotted IPv4 (`0xa9.0xfe...`): a resolver could turn it into an address, bypassing "one IP route".
    let hex_label = |l: &str| {
        l.len() > 2 && l.starts_with("0x") && l[2..].bytes().all(|b| b.is_ascii_hexdigit())
    };
    labels.iter().all(|l| label_ok(l) && !hex_label(l))
        && !labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(outbound: &str) -> Vec<u8> {
        format!(
            r#"{{"served_keys_host":"keys.example.org","listeners":{{"keys_page":{{"kind":"vsock","port":8443}},
            "orders":{{"kind":"vsock","port":9443}}}},"outbound":[{outbound}]}}"#
        )
        .into_bytes()
    }

    #[test]
    fn door_routes_from_box_config() {
        let r = box_routes(&cfg(
            r#"{"host":"kms.eu-central-1.amazonaws.com","port":443,"via":{"kind":"vsock","port":8001}},
               {"host":"api.bybit.com","port":443,"via":{"kind":"vsock","port":8000}}"#,
        ))
        .unwrap();
        assert_eq!(
            r.listeners,
            BoxListeners {
                keys_page_vsock: 8443,
                orders_vsock: 9443
            }
        );
        assert_eq!(r.outbound[0].host, "api.bybit.com");
        assert_eq!(r.outbound[1].vsock_port, 8001);
    }

    #[test]
    fn exchange_port_is_vsock_and_its_own() {
        let with = |p: &str| {
            let mut v: serde_json::Value = serde_json::from_slice(&cfg(
                r#"{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8002}}"#,
            ))
            .unwrap();
            v["exchange_proxy"] = serde_json::from_str(p).unwrap();
            box_routes(v.to_string().as_bytes())
        };
        let ok = with(r#"{"kind":"vsock","port":8001}"#).unwrap();
        assert_eq!(ok.exchange_proxy_vsock, Some(8001));
        for bad in [
            r#"{"kind":"vsock","port":8002}"#,
            r#"{"kind":"vsock","port":0}"#,
            r#"{"kind":"tcp","addr":"x:443"}"#,
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn door_refuses_tcp_routes_and_listeners() {
        let e = box_routes(&cfg(
            r#"{"host":"api.bybit.com","port":443,"via":{"kind":"tcp","addr":"x:1"}}"#,
        ));
        assert!(matches!(e, Err(ConfigError::Invalid(m)) if m.contains("never runs on a door")));
        let bad = br#"{"listeners":{"keys_page":{"kind":"tcp","addr":"0.0.0.0:1"},"orders":{"kind":"vsock","port":2}},"outbound":[]}"#;
        assert!(matches!(box_routes(bad), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn door_refuses_duplicates_zero_ports_and_ip_literals() {
        let dup_port = r#"{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8000}},
                          {"host":"b.example.com","port":443,"via":{"kind":"vsock","port":8000}}"#;
        let dup_dest = r#"{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8000}},
                          {"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8001}}"#;
        let zero = r#"{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":0}}"#;
        let ip = r#"{"host":"10.0.0.1","port":443,"via":{"kind":"vsock","port":8000}}"#;
        let hex = r#"{"host":"0xa9.0xfe.0xa9.0xfe","port":443,"via":{"kind":"vsock","port":8000}}"#;
        let upper = r#"{"host":"API.bybit.com","port":443,"via":{"kind":"vsock","port":8000}}"#;
        for o in [dup_port, dup_dest, zero, ip, upper, hex, ""] {
            assert!(
                matches!(box_routes(&cfg(o)), Err(ConfigError::Invalid(_))),
                "{o}"
            );
        }
    }

    #[test]
    fn door_refuses_destination_port_zero_and_out_of_range_ports() {
        let dest_zero = r#"{"host":"a.example.com","port":0,"via":{"kind":"vsock","port":8000}}"#;
        assert!(
            matches!(box_routes(&cfg(dest_zero)), Err(ConfigError::Invalid(m)) if m.contains("port 0"))
        );
        let dest_big =
            r#"{"host":"a.example.com","port":65536,"via":{"kind":"vsock","port":8000}}"#;
        assert!(matches!(
            box_routes(&cfg(dest_big)),
            Err(ConfigError::Parse(_))
        ));
        let neg = r#"{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":-1}}"#;
        assert!(matches!(box_routes(&cfg(neg)), Err(ConfigError::Parse(_))));
        let listener_zero = br#"{"listeners":{"keys_page":{"kind":"vsock","port":0},"orders":{"kind":"vsock","port":2}},
            "outbound":[{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8000}}]}"#;
        assert!(matches!(
            box_routes(listener_zero),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn door_refuses_unknown_route_fields_and_missing_sections() {
        // An extra field in a route or its `via` could carry a destination the door would silently ignore.
        let extra_via =
            r#"{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8000,"cid":3}}"#;
        let extra_route = r#"{"host":"a.example.com","port":443,"ip":"10.0.0.1","via":{"kind":"vsock","port":8000}}"#;
        let bad_kind = r#"{"host":"a.example.com","port":443,"via":{"kind":"unix","path":"/x"}}"#;
        for o in [extra_via, extra_route, bad_kind] {
            assert!(
                matches!(box_routes(&cfg(o)), Err(ConfigError::Parse(_))),
                "{o}"
            );
        }
        let no_listeners = br#"{"outbound":[{"host":"a.example.com","port":443,"via":{"kind":"vsock","port":8000}}]}"#;
        let no_outbound = br#"{"listeners":{"keys_page":{"kind":"vsock","port":1},"orders":{"kind":"vsock","port":2}}}"#;
        for b in [&no_listeners[..], &no_outbound[..]] {
            assert!(matches!(box_routes(b), Err(ConfigError::Parse(_))));
        }
    }

    #[test]
    fn dns_name_rules() {
        for ok in ["api.bybit.com", "kms.eu-central-1.amazonaws.com", "a1.b2"] {
            assert!(is_dns_name(ok), "{ok}");
        }
        let long_label = format!("{}.com", "a".repeat(64));
        let too_long = format!("{}.com", vec!["a".repeat(63); 4].join("."));
        for bad in [
            "",
            "localhost",
            "example.com.",
            ".example.com",
            "a..com",
            "-a.example.com",
            "a-.example.com",
            "a_b.example.com",
            "a b.example.com",
            "192.0.2.4",
            "[::1]",
            "example.com:443",
            "*.example.com",
            long_label.as_str(),
            too_long.as_str(),
        ] {
            assert!(!is_dns_name(bad), "{bad}");
        }
    }

    #[test]
    fn s63_imds_is_the_one_ip_route_allowed_and_only_exactly() {
        let ok = box_routes(&cfg(
            r#"{"host":"169.254.169.254","port":80,"via":{"kind":"vsock","port":8002}},
               {"host":"api.bybit.com","port":443,"via":{"kind":"vsock","port":8000}}"#,
        ))
        .unwrap();
        assert!(ok
            .outbound
            .iter()
            .any(|r| r.host == IMDS_HOST && r.port == IMDS_PORT));
        for bad in [
            r#"{"host":"169.254.169.254","port":443,"via":{"kind":"vsock","port":8002}}"#,
            r#"{"host":"169.254.169.253","port":80,"via":{"kind":"vsock","port":8002}}"#,
            r#"{"host":"169.254.169.254.","port":80,"via":{"kind":"vsock","port":8002}}"#,
        ] {
            assert!(
                matches!(box_routes(&cfg(bad)), Err(ConfigError::Invalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn door_refuses_shared_listener_port_and_garbage() {
        let shared = br#"{"listeners":{"keys_page":{"kind":"vsock","port":5},"orders":{"kind":"vsock","port":5}},"outbound":[]}"#;
        assert!(matches!(box_routes(shared), Err(ConfigError::Invalid(_))));
        assert!(matches!(
            box_routes(b"not json"),
            Err(ConfigError::Parse(_))
        ));
    }
}

/// FORMATS §71.24 trust root: the hash from user-data (`expected`) must be 64 lowercase hex and equal the one baked
/// into the build. A door built without a baked root never runs.
pub fn check_trust_root(
    baked: Option<&str>,
    expected: &str,
) -> Result<pb_formats::common::Hash32, String> {
    use pb_formats::common::Hash32;
    let expected = Hash32(expected.trim().to_string());
    if !expected.is_valid() {
        return Err("DOOR_EXPECT_TRUST_ROOT is not 64 lowercase hex".into());
    }
    match baked {
        Some(b) if Hash32(b.trim().to_string()) == expected => Ok(expected),
        Some(_) => {
            Err("DOOR_EXPECT_TRUST_ROOT differs from the trust root built into this door".into())
        }
        None => Err("this door was built without CAPHUB_DOOR_TRUST_ROOT".into()),
    }
}

#[cfg(test)]
mod trust_root_tests {
    use super::check_trust_root;

    #[test]
    fn s71_24_trust_root_must_match_the_baked_one() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        assert!(check_trust_root(Some(&a), &format!("{a}\n")).is_ok());
        assert!(check_trust_root(Some(&a), &b).is_err());
        assert!(
            check_trust_root(None, &a).is_err(),
            "every door needs a baked root"
        );
        assert!(check_trust_root(Some(&a), &a.to_uppercase()).is_err());
        assert!(check_trust_root(Some(&a), "abc").is_err());
    }
}

#[cfg(test)]
mod released_config_tests {
    use super::*;

    /// The door must accept every released box config, or it refuses that box version at the next swap.
    #[test]
    fn released_dev_box_config_is_accepted() {
        let r = box_routes(include_bytes!("../../release/box-config.dev.json"))
            .expect("door accepts box-config.dev.json");
        assert!(r
            .outbound
            .iter()
            .any(|x| x.host == IMDS_HOST && x.port == IMDS_PORT));
        assert_eq!(r.exchange_proxy_vsock, Some(8001));
    }
}

/// PB's pinned host addresses (FORMATS: the :443 per-IP meter exempts exactly these, and they are the same list
/// the :8443 security group is rendered from). Given to the door as `DOOR_PB_HOST_CIDRS` (comma-separated), written by
/// infra from the same `pbHostCidrs` config. IPv4 only, at most /24 wide, at least one, like infra's check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbHosts(Vec<(std::net::Ipv4Addr, u8)>);

impl PbHosts {
    /// No exemption: everyone is metered (the fail-closed default for a missing or bad list).
    pub fn none() -> Self {
        PbHosts(Vec::new())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// From `DOOR_PB_HOST_CIDRS`. Missing, empty or unparseable: NO exemption, with the reason (never "exempt all").
    pub fn from_env_value(v: Option<&str>) -> (Self, Option<String>) {
        match v {
            None => (
                Self::none(),
                Some("DOOR_PB_HOST_CIDRS is not set; nobody is exempt from the :443 meter".into()),
            ),
            Some(s) => match Self::parse(s) {
                Ok(p) => (p, None),
                Err(e) => (
                    Self::none(),
                    Some(format!(
                        "DOOR_PB_HOST_CIDRS rejected ({e}); nobody is exempt from the :443 meter"
                    )),
                ),
            },
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let mut out: Vec<(std::net::Ipv4Addr, u8)> = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (ip, len) = part.split_once('/').ok_or(format!("{part}: not a CIDR"))?;
            let ip: std::net::Ipv4Addr = ip
                .parse()
                .map_err(|_| format!("{part}: not an IPv4 address"))?;
            let len: u8 = len
                .parse()
                .map_err(|_| format!("{part}: bad prefix length"))?;
            if !(24..=32).contains(&len) {
                return Err(format!("{part}: wider than /24 or invalid"));
            }
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            if u32::from(ip) & !mask != 0 {
                return Err(format!("{part}: host bits set"));
            }
            // No duplicates or overlaps: some nft versions refuse overlapping set intervals, which would stop the door.
            for (o_ip, o_len) in &out {
                let shorter = (*o_len).min(len);
                let m = u32::MAX.checked_shl(32 - u32::from(shorter)).unwrap_or(0);
                if u32::from(*o_ip) & m == u32::from(ip) & m {
                    return Err(format!("{part}: duplicates or overlaps {o_ip}/{o_len}"));
                }
            }
            out.push((ip, len));
        }
        if out.is_empty() {
            return Err("DOOR_PB_HOST_CIDRS has no addresses".into());
        }
        Ok(PbHosts(out))
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        let std::net::IpAddr::V4(v4) = ip else {
            return false;
        };
        self.0.iter().any(|(net, len)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(*len)).unwrap_or(0);
            u32::from(v4) & mask == u32::from(*net)
        })
    }

    /// The nftables set body, e.g. `198.51.100.243/32`.
    pub fn nft_set(&self) -> String {
        self.0
            .iter()
            .map(|(ip, len)| format!("{ip}/{len}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod pb_hosts_tests {
    use super::PbHosts;

    #[test]
    fn pb_host_list_is_strict_and_matches_exactly() {
        let p = PbHosts::parse("198.51.100.243/32, 10.0.0.0/24").unwrap();
        assert!(p.contains("198.51.100.243".parse().unwrap()));
        assert!(!p.contains("198.51.100.244".parse().unwrap()));
        assert!(p.contains("10.0.0.7".parse().unwrap()));
        assert!(!p.contains("::1".parse().unwrap()));
        assert_eq!(p.nft_set(), "198.51.100.243/32, 10.0.0.0/24");
        for bad in [
            "",
            " , ",
            "198.51.100.243",
            "10.0.0.0/16",
            "10.0.0.1/24",
            "::1/128",
            "x/32",
            "192.0.2.4/33",
        ] {
            assert!(PbHosts::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn missing_or_bad_list_fails_closed_to_no_exemption() {
        for v in [None, Some(""), Some("10.0.0.0/8"), Some("garbage")] {
            let (p, why) = PbHosts::from_env_value(v);
            assert!(p.is_empty(), "{v:?}");
            assert!(why.is_some_and(|w| w.contains("nobody is exempt")), "{v:?}");
            assert!(!p.contains("198.51.100.243".parse().unwrap()));
        }
        let (p, why) = PbHosts::from_env_value(Some("198.51.100.243/32"));
        assert!(why.is_none() && p.contains("198.51.100.243".parse().unwrap()));
    }
}
