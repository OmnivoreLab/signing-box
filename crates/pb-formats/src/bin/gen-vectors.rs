//! Writes test vectors (object, canonical bytes, SHA-256) into crates/pb-formats/vectors/.
//! Other languages (PB in TypeScript, the ledger in Go) must reproduce these bytes exactly.
use pb_formats::canonical::{canonical_bytes, canonical_hash};
use pb_formats::*;
use std::collections::BTreeMap;
use std::fs;

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn write<T: serde::Serialize>(dir: &str, name: &str, v: &T) {
    let bytes = canonical_bytes(v).unwrap();
    let out = serde_json::json!({
        "object": serde_json::to_value(v).unwrap(),
        "canonical": String::from_utf8(bytes).unwrap(),
        "sha256": canonical_hash(v).unwrap().0,
    });
    fs::write(
        format!("{dir}/{name}.json"),
        serde_json::to_string_pretty(&out).unwrap() + "\n",
    )
    .unwrap();
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "crates/pb-formats/vectors".into());
    fs::create_dir_all(&dir).unwrap();
    let identity = h("example-identity");
    let tenant = h("example-tenant");
    let key_ref = h("arn:aws:kms:eu-central-1:111122223333:key/EXAMPLE");

    let st = statement::Statement {
        v: FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: "keys.example.com".into(),
        issued_at: 1_796_600_000_000,
        nonce: B64u::encode(&[7u8; 16]),
        body: statement::StatementBody::ConnectKey {
            canary_role: None,
            tenant: None,
            exchange_host: None,
            exchange: Exchange::Bybit,
            intake: statement::KeyIntake::BringYourOwn,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: Some("XBAPIKEY-EXAMPLE".into()),
            label: Some("Main account".into()),
        },
    };
    write(&dir, "statement.connect_key", &st);

    let rules = rulebook::AccountRules {
        markets: Some(vec!["linear:BTCUSDT".into(), "linear:ETHUSDT".into()]),
        max_order_notional_usd: Some(Decimal("50000".into())),
        max_leverage: Some(Decimal("3".into())),
        daily_turnover_usd: Some(Decimal("500000".into())),
        price_band_bps: Some(150),
    };
    let mut accounts = BTreeMap::new();
    accounts.insert(key_ref.0.clone(), rules.clone());
    let rb1 = rulebook::RuleBook {
        v: FORMAT_VERSION,
        tenant: None,
        version: 1,
        prev_hash: None,
        tenant_name: "Example Fund".into(),
        keys_host: "keys.example.com".into(),
        rulebook_kms_key_arn: None,
        approvers: rulebook::Approvers {
            threshold: 1,
            identities: vec![identity.clone()],
        },
        accept_fast_lane: false,
        defaults: rules.clone(),
        accounts,
        issued_at: 1_796_600_000_000,
    };
    write(&dir, "rulebook.v1", &rb1);

    // §71.121: the silent "no limits" genesis v1 and the one-approval first-key statement over it.
    let no_caps = rulebook::AccountRules {
        markets: None,
        max_order_notional_usd: None,
        max_leverage: None,
        daily_turnover_usd: None,
        price_band_bps: None,
    };
    let rb1_no_limits = rulebook::RuleBook {
        v: FORMAT_VERSION,
        tenant: None,
        version: 1,
        prev_hash: None,
        tenant_name: "Example Fund".into(),
        keys_host: "keys.example.com".into(),
        rulebook_kms_key_arn: None,
        approvers: rulebook::Approvers {
            threshold: 1,
            identities: vec![identity.clone()],
        },
        accept_fast_lane: true,
        defaults: no_caps,
        accounts: BTreeMap::new(),
        issued_at: 1_796_600_000_000,
    };
    write(&dir, "rulebook.v1_no_limits", &rb1_no_limits);
    let st_genesis = statement::Statement {
        v: FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: "keys.example.com".into(),
        issued_at: 1_796_600_000_000,
        nonce: B64u::encode(&[8u8; 16]),
        body: statement::StatementBody::ConnectKeyNewTenant {
            exchange: Exchange::Bybit,
            intake: statement::KeyIntake::Pasted,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: Some("XBAPIKEY-EXAMPLE".into()),
            label: Some("Main account".into()),
            rulebook_hash: canonical_hash(&rb1_no_limits).unwrap(),
            exchange_host: None,
        },
    };
    write(&dir, "statement.connect_key_new_tenant", &st_genesis);

    // FORMATS §71.125: the two-step bring-your-own. Step 1 connects with no exchange key id; step 2 sets it.
    let st_byo = statement::Statement {
        v: FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: "keys.example.com".into(),
        issued_at: 1_796_600_000_000,
        nonce: B64u::encode(&[9u8; 16]),
        body: statement::StatementBody::ConnectKey {
            canary_role: None,
            tenant: None,
            exchange_host: None,
            exchange: Exchange::Bybit,
            intake: statement::KeyIntake::BringYourOwn,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: None,
            label: Some("Main account".into()),
        },
    };
    write(&dir, "statement.connect_key_byo", &st_byo);
    let st_set_id = statement::Statement {
        v: FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: "keys.example.com".into(),
        issued_at: 1_796_600_060_000,
        nonce: B64u::encode(&[10u8; 16]),
        body: statement::StatementBody::SetExchangeKeyId {
            key_ref: key_ref.clone(),
            exchange_key_id: "XBAPIKEY-EXAMPLE".into(),
        },
    };
    write(&dir, "statement.set_exchange_key_id", &st_set_id);

    // Connects naming the exchange server the key uses: an existing tenant's, and a first key's.
    let mut st_host = st.clone();
    st_host.nonce = B64u::encode(&[11u8; 16]);
    if let statement::StatementBody::ConnectKey {
        tenant,
        exchange_host,
        ..
    } = &mut st_host.body
    {
        *tenant = Some(canonical_hash(&rb1).unwrap());
        *exchange_host = Some("api.eu.bybit.example".into());
    }
    write(&dir, "statement.connect_key_exchange_host", &st_host);
    let mut st_first = st_genesis.clone();
    st_first.nonce = B64u::encode(&[12u8; 16]);
    if let statement::StatementBody::ConnectKeyNewTenant { exchange_host, .. } = &mut st_first.body
    {
        *exchange_host = Some("api.eu.bybit.example".into());
    }
    write(
        &dir,
        "statement.connect_key_new_tenant_exchange_host",
        &st_first,
    );

    let entry = releaselog::LogEntry {
        v: FORMAT_VERSION,
        log_id: h("log-genesis-random"),
        seq: 57,
        prev_hash: Some(h("entry-56")),
        created_at: 1_796_600_000_000,
        body: releaselog::EntryBody::OffSwitch {
            scope: releaselog::SwitchScope::Exchange {
                exchange: Exchange::Okx,
            },
            reason_code: "advisory".into(),
        },
        signatures: vec![releaselog::EntrySignature {
            signer: "engineer-1".into(),
            alg: releaselog::SigAlg::MlDsa65,
            sig: B64u::encode(b"example"),
        }],
    };
    write(&dir, "releaselog.off_switch", &entry);
    let mut unsigned = entry.clone();
    unsigned.signatures.clear();
    write(&dir, "releaselog.off_switch.signing_input", &unsigned);

    let rec = record::BoxRecord {
        v: FORMAT_VERSION,
        at: 1_796_600_000_123,
        box_pcr0: "5a".repeat(48),
        boot_id: B64u::encode(&[0x11u8; 16]),
        seq: 7,
        record_key_id: Hash32(
            "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9".into(),
        ),
        tenant: Some(tenant.clone()),
        identity: None,
        body: record::RecordBody::KmsCall {
            op: record::KmsOp::GenerateMac,
            key_ref: Some(key_ref.clone()),
            aws_request_id: "11111111-2222-3333-4444-555555555555".into(),
            order_request_id: Some("pb-7f3a91".into()),
            statement_hash: None,
            kms_key_arn: None,
            client_nonce: "5f2b9c0e7a1d4e3f8b6a0c9d2e1f4a7b".into(),
        },
        sig: B64u(String::new()),
    };
    write(&dir, "record.kms_call.unsigned", &rec);

    let req = order::OrderRequest {
        v: FORMAT_VERSION,
        request_id: "019afc3e-0000-7000-8000-000000000001".into(),
        tenant,
        key_ref,
        rulebook_version_seen: 14,
        exchange: Exchange::Bybit,
        symbol: "linear:BTCUSDT".into(),
        side: order::Side::Buy,
        order_type: order::OrderType::Limit,
        qty: Decimal("0.01".into()),
        price: Some(Decimal("64000".into())),
        leverage: None,
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: None,
    };
    write(&dir, "order.request", &req);

    // FORMATS §31.5: Pcr0AllowList v2 (v1's vectors in crates/pb-releaselog/vectors keep their bytes).
    let allowed = |pcr0: &str, activation_seq| releaselog::Pcr0Allowed {
        pcr0: pcr0.repeat(48),
        activation_seq,
    };
    let mut allow_v2 = releaselog::Pcr0AllowListV2 {
        v: releaselog::PCR0_ALLOW_LIST_V2,
        log_id: h("log-genesis-random"),
        log_seq: 12,
        log_head_hash: h("entry-12"),
        attestation_root_sha256: h("attestation-root-der"),
        entries: vec![],
    };
    write(&dir, "releaselog.pcr0_allow_list_v2.empty", &allow_v2);
    allow_v2.entries = vec![allowed("5a", 4), allowed("a1", 7), allowed("c3", 12)];
    write(&dir, "releaselog.pcr0_allow_list_v2.multi", &allow_v2);
    eprintln!("wrote vectors to {dir}");
}
