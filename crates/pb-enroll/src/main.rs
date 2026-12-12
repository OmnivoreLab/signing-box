//! pb-enroll plan: prints the OpenBao writes that make the PKI and AppRole mounts match the release
//! log's enrolled set (FORMATS §71.26), one per line (see `Op::line`). pb-enroll.sh applies them.
//!
//! pb-enroll plan --listing FILE --trust-root HEX --cel-list FILE --approle-list FILE
//!                --pki-mount M --approle-mount M --sign-policy P [--dns-suffix pb.internal] [--max-ttl 3600] [--max-age 600]
//!
//! Exit 0: plan on stdout, the enrolled set and log alarms on stderr. Exit 1: nothing planned.

use std::collections::BTreeMap;

use pb_enroll::{list_keys, parse_trust_root, plan, report_from_listing, Config, Current};

fn run(args: &[String]) -> Result<(), String> {
    let mut it = args.iter();
    if it.next().map(String::as_str) != Some("plan") {
        return Err("usage: pb-enroll plan --listing FILE --trust-root HEX --cel-list FILE --approle-list FILE --pki-mount M --approle-mount M --sign-policy P [--dns-suffix D] [--max-ttl S] [--max-age S]".into());
    }
    let mut opt: BTreeMap<String, String> = BTreeMap::new();
    while let Some(k) = it.next() {
        let name = k
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {k}"))?;
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        if opt.insert(name.to_owned(), v.clone()).is_some() {
            return Err(format!("{k} given twice"));
        }
    }
    let mut take = |k: &str| opt.remove(k).ok_or_else(|| format!("--{k} is required"));
    let listing = take("listing")?;
    let trust_root = parse_trust_root(&take("trust-root")?)?;
    let cel_list = take("cel-list")?;
    let approle_list = take("approle-list")?;
    let cfg = Config {
        pki_mount: take("pki-mount")?,
        approle_mount: take("approle-mount")?,
        sign_policy: take("sign-policy")?,
        dns_suffix: opt
            .remove("dns-suffix")
            .unwrap_or_else(|| "pb.internal".into()),
        max_ttl_secs: opt
            .remove("max-ttl")
            .map(|s| {
                s.parse()
                    .map_err(|_| "--max-ttl must be a number".to_string())
            })
            .transpose()?
            .unwrap_or(3600),
    };
    // How old the listing may be (its fetched_at): a stale listing could hide a server_revoke.
    let max_age_secs: i64 = opt
        .remove("max-age")
        .map(|s| {
            s.parse()
                .map_err(|_| "--max-age must be a number".to_string())
        })
        .transpose()?
        .unwrap_or(600);
    if !(1..=86_400).contains(&max_age_secs) {
        return Err("--max-age must be 1..=86400".into());
    }
    if let Some(k) = opt.keys().next() {
        return Err(format!("unknown option --{k}"));
    }
    cfg.check()?;

    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let listing: serde_json::Value =
        serde_json::from_str(&read(&listing)?).map_err(|e| format!("listing: {e}"))?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock before 1970".to_string())?
        .as_millis() as i64;
    let rep = report_from_listing(&listing, &trust_root, now_ms, max_age_secs * 1000)?;
    let cur = Current {
        cel_roles: list_keys(&read(&cel_list)?)?,
        approles: list_keys(&read(&approle_list)?)?,
    };
    for a in &rep.alarms {
        eprintln!("alarm: {a}");
    }
    for (id, s) in &rep.enrolled_servers {
        eprintln!("enrolled: {id} ip={} seq={}", s.ip, s.seq);
    }
    eprintln!(
        "log head seq {} ({} enrolled, {} alarms)",
        rep.head_seq,
        rep.enrolled_servers.len(),
        rep.alarms_total
    );
    for op in plan(&cfg, &rep.enrolled_servers, &cur) {
        println!("{}", op.line());
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("pb-enroll: {e}");
        std::process::exit(1);
    }
}
