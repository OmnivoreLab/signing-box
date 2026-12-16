//! caphub-door: `run` (installer + relays) or `nftables` (print the per-IP limit rules).
//!
//! Settings come from the environment (set by infra's instance setup); the release-log trust root is
//! baked in at build time (`CAPHUB_DOOR_TRUST_ROOT`) and must equal `DOOR_EXPECT_TRUST_ROOT` from user-data
//! (FORMATS §71.24). Every door runs the same code: there is no stand-in mode. The door has no shell path and takes
//! no commands: everything it does follows the release log.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use box_aws::client::Endpoint;
use box_aws::sigv4::Scope;
use box_freshness::{RefreshState, ReleaseLogFollower};
use caphub_door::credentials::{DoorCredentials, Imds};
use caphub_door::http::{DoorHttp, ImdsClient};
use caphub_door::installer::{Installer, Journal};
use caphub_door::nitro::{NitroCli, Resources};
use caphub_door::relay::{self, Admission, Limits, TargetCell};
use caphub_door::runtime::{ops_bucket, AttestationProbe, ProxyProcesses, S3Artifacts};
use pb_formats::common::Hash32;

const TICK: Duration = Duration::from_secs(60);

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn num<T: std::str::FromStr>(name: &str, default: &str) -> Result<T, String> {
    env_or(name, default)
        .parse()
        .map_err(|_| format!("{name} is not a number"))
}

/// Settings an earlier door read for a local stand-in mode. Every door is now the same: a set one is refused, so a
/// deployment still setting it learns that the setting is gone instead of being silently ignored.
const RETIRED_ENV: [&str; 3] = ["DOOR_BOX_CONFIG", "DOOR_AWS_PLAIN_ADDR", "DOOR_IMDS_ADDR"];

fn refuse_retired_env() -> Result<(), String> {
    match RETIRED_ENV.iter().find(|n| std::env::var_os(n).is_some()) {
        Some(n) => Err(format!(
            "{n} is no longer read: every door uses TLS to S3, IMDS at 169.254.169.254:80 and its baked trust root"
        )),
        None => Ok(()),
    }
}

/// FORMATS §71.24: the trust root baked into this build must equal `DOOR_EXPECT_TRUST_ROOT` from user-data.
fn trust_root() -> Result<Hash32, String> {
    caphub_door::config::check_trust_root(
        option_env!("CAPHUB_DOOR_TRUST_ROOT"),
        &env("DOOR_EXPECT_TRUST_ROOT")?,
    )
}

fn http() -> Result<DoorHttp, String> {
    let pem = std::fs::read(env("DOOR_ROOTS_PEM")?).map_err(|e| format!("DOOR_ROOTS_PEM: {e}"))?;
    DoorHttp::tls(&pem).map_err(|e| e.to_string())
}

/// :443 limits with PB's pinned hosts exempt (`DOOR_PB_HOST_CIDRS`, rendered by infra from the same `pbHostCidrs` as
/// the :8443 security group). A missing or bad list exempts nobody and raises an ALARM: fail closed, never "exempt all".
/// Used by both the relay and the nftables ruleset, so the two cannot disagree.
fn keys_page_limits() -> Limits {
    let v = std::env::var("DOOR_PB_HOST_CIDRS").ok();
    let (exempt, why) = caphub_door::config::PbHosts::from_env_value(v.as_deref());
    if let Some(why) = why {
        eprintln!("ALARM caphub-door: {why}");
    }
    Limits {
        exempt,
        ..Limits::default()
    }
}

fn now_ms() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

async fn run() -> Result<(), String> {
    // Retired settings and the trust root first, before any network call.
    refuse_retired_env()?;
    let trust_root = trust_root()?;
    let region = env_or("DOOR_REGION", "eu-central-1");
    let endpoint = Endpoint {
        host: env("DOOR_OPS_HOST")?,
        scope: Scope {
            region,
            service: "s3".into(),
        },
    };
    let path_style = std::env::var("DOOR_OPS_PATH_STYLE_BUCKET").ok();
    let owner = env("DOOR_OPS_ACCOUNT")?;
    let http = http()?;
    let log_store = ops_bucket(
        http.clone(),
        endpoint.clone(),
        path_style.clone(),
        owner.clone(),
    );
    // §71.30: eif/ is readable only by the door role; its IMDS credentials sign those reads.
    let imds = Imds {
        http: ImdsClient::new("169.254.169.254:80".to_string()),
        host: "169.254.169.254".into(),
        door_role_name: env("DOOR_ROLE_NAME")?,
    };
    let artifacts = S3Artifacts {
        bucket: ops_bucket(http, endpoint, path_style, owner),
        creds: DoorCredentials::new(imds),
        clock: now_ms,
    };
    let resources = Resources {
        cid: num("DOOR_ENCLAVE_CID", "16")?,
        cpus: num("DOOR_ENCLAVE_CPUS", "1")?,
        memory_mib: num("DOOR_ENCLAVE_MEMORY_MIB", "2048")?,
    };
    let eif_dir = PathBuf::from(env_or("DOOR_EIF_DIR", "/var/lib/caphub-door"));
    std::fs::create_dir_all(&eif_dir).map_err(|e| format!("DOOR_EIF_DIR: {e}"))?;

    let keys: TargetCell = Arc::new(RwLock::new(None));
    let orders: TargetCell = Arc::new(RwLock::new(None));
    // Separate admissions: 443 keeps the anonymous per-IP budget; 8443 (authenticated PB traffic)
    // has none, only the global cap, so PB bursts never consume or share a per-IP budget.
    for (port, cell, admission) in [
        (
            relay::KEYS_PAGE_PORT,
            keys.clone(),
            Admission::new(keys_page_limits()),
        ),
        (
            relay::ORDERS_PORT,
            orders.clone(),
            // Authenticated PB traffic (SG-locked + mTLS at the box): no per-IP budget, only the global cap.
            Admission::new(Limits::authenticated()),
        ),
    ] {
        let l = tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .map_err(|e| format!("bind {port}: {e}"))?;
        tokio::spawn(async move {
            if let Err(e) = relay::serve(l, cell, admission).await {
                eprintln!("ALARM caphub-door: relay {port} stopped: {e}");
                std::process::exit(1);
            }
        });
    }

    let mut installer = Installer::new(
        NitroCli {
            binary: env_or("DOOR_NITRO_CLI", "nitro-cli"),
        },
        artifacts,
        AttestationProbe,
        ProxyProcesses::new(
            env_or("DOOR_VSOCK_PROXY", "vsock-proxy"),
            PathBuf::from(env_or(
                "DOOR_ALLOWLIST",
                "/var/lib/caphub-door/vsock-proxy.yaml",
            )),
            resources.cid,
        ),
        Journal,
        trust_root.clone(),
        resources,
        eif_dir,
        keys,
        orders,
    );
    let follower = ReleaseLogFollower::new(trust_root);
    // §71.24: break-glass entries naming this door are alarms, never honoured.
    let server_id = env("DOOR_SERVER_ID")?.trim().to_string();
    if server_id.trim().is_empty() {
        return Err("DOOR_SERVER_ID is empty".into());
    }
    let mut break_glass_seen = caphub_door::breakglass::Seen::default();
    loop {
        let report = match follower.refresh(&log_store).await {
            RefreshState::Fresh { .. } => follower.report(),
            RefreshState::Paused(why) => {
                eprintln!("ALARM caphub-door: release log paused: {why}");
                None
            }
        };
        let drained = follower.drain_alarms();
        for a in drained.high.iter().chain(drained.ordinary.iter()) {
            eprintln!("ALARM caphub-door: release log: {a:?}");
        }
        if let Some(r) = report.as_ref() {
            let (alarms, seen) = caphub_door::breakglass::check(r, &server_id, &break_glass_seen);
            for a in alarms {
                eprintln!("ALARM caphub-door: {a}");
            }
            break_glass_seen = seen;
        }
        let outcome = installer.tick(report.as_ref(), now_ms()).await;
        eprintln!("caphub-door: {outcome:?}");
        tokio::time::sleep(TICK).await;
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["run"] => run().await,
        ["nftables"] => {
            print!("{}", relay::nftables_rules(&keys_page_limits()));
            Ok(())
        }
        _ => Err("usage: caphub-door run | nftables".into()),
    };
    if let Err(e) = r {
        eprintln!("caphub-door: {e}");
        std::process::exit(2);
    }
}
