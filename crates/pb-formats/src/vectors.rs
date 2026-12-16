//! The shared test vectors, embedded for consumers that depend on pb-formats through git (contracts-v0.27,
//! FORMATS §1). Opt in with the `vectors` feature, as a dev-dependency only; production builds never
//! embed them. Every file is public values only (§61.8).

/// `vectors/attestation.tls_spki_sha256.json`
pub const ATTESTATION_TLS_SPKI_SHA256: &str =
    include_str!("../vectors/attestation.tls_spki_sha256.json");
/// `vectors/attestation.vectors.json`
pub const ATTESTATION_VECTORS: &str = include_str!("../vectors/attestation.vectors.json");
/// `vectors/ledger.anchor.json`
pub const LEDGER_ANCHOR: &str = include_str!("../vectors/ledger.anchor.json");
/// `vectors/ledger.bundle-cases.json`
pub const LEDGER_BUNDLE_CASES: &str = include_str!("../vectors/ledger.bundle-cases.json");
/// `vectors/ledger.epoch_root.json`
pub const LEDGER_EPOCH_ROOT: &str = include_str!("../vectors/ledger.epoch_root.json");
/// `vectors/ledger.json-values.json`
pub const LEDGER_JSON_VALUES: &str = include_str!("../vectors/ledger.json-values.json");
/// `vectors/ledger.tagcommit.json`
pub const LEDGER_TAGCOMMIT: &str = include_str!("../vectors/ledger.tagcommit.json");
/// `vectors/ledger.vectors.json`
pub const LEDGER_VECTORS: &str = include_str!("../vectors/ledger.vectors.json");
/// `vectors/order.request.json`
pub const ORDER_REQUEST: &str = include_str!("../vectors/order.request.json");
/// `vectors/record.key_check.source_ip_refused.json`
pub const RECORD_KEY_CHECK_SOURCE_IP_REFUSED: &str =
    include_str!("../vectors/record.key_check.source_ip_refused.json");
/// `vectors/record.key_check_failing.internal_error.json`
pub const RECORD_KEY_CHECK_FAILING_INTERNAL: &str =
    include_str!("../vectors/record.key_check_failing.internal_error.json");
/// `vectors/record.key_check_failing.rejected.json`
pub const RECORD_KEY_CHECK_FAILING_REJECTED: &str =
    include_str!("../vectors/record.key_check_failing.rejected.json");
/// `vectors/record.key_check_failing.unavailable.json`
pub const RECORD_KEY_CHECK_FAILING_UNAVAILABLE: &str =
    include_str!("../vectors/record.key_check_failing.unavailable.json");
/// `vectors/record.read_grant.signed.json` (FORMATS §71.146)
pub const RECORD_READ_GRANT_SIGNED: &str = include_str!("../vectors/record.read_grant.signed.json");
/// `vectors/record.kms_call.signed.json`
pub const RECORD_KMS_CALL_SIGNED: &str = include_str!("../vectors/record.kms_call.signed.json");
/// `vectors/record.kms_call.unsigned.json`
pub const RECORD_KMS_CALL_UNSIGNED: &str = include_str!("../vectors/record.kms_call.unsigned.json");
/// `vectors/releaselog.off_switch.json`
pub const RELEASELOG_OFF_SWITCH: &str = include_str!("../vectors/releaselog.off_switch.json");
/// `vectors/releaselog.off_switch.signing_input.json`
pub const RELEASELOG_OFF_SWITCH_SIGNING_INPUT: &str =
    include_str!("../vectors/releaselog.off_switch.signing_input.json");
/// `vectors/releaselog.pcr0_allow_list_v2.empty.json`
pub const RELEASELOG_PCR0_ALLOW_LIST_V2_EMPTY: &str =
    include_str!("../vectors/releaselog.pcr0_allow_list_v2.empty.json");
/// `vectors/releaselog.pcr0_allow_list_v2.multi.json`
pub const RELEASELOG_PCR0_ALLOW_LIST_V2_MULTI: &str =
    include_str!("../vectors/releaselog.pcr0_allow_list_v2.multi.json");
/// `vectors/rulebook.v1.json`
pub const RULEBOOK_V1: &str = include_str!("../vectors/rulebook.v1.json");
/// `vectors/rulebook.v1_no_limits.json` (FORMATS §71.121)
pub const RULEBOOK_V1_NO_LIMITS: &str = include_str!("../vectors/rulebook.v1_no_limits.json");
/// `vectors/statement.connect_key_exchange_host.json`
pub const STATEMENT_CONNECT_KEY_EXCHANGE_HOST: &str =
    include_str!("../vectors/statement.connect_key_exchange_host.json");
/// `vectors/statement.connect_key_new_tenant_exchange_host.json`
pub const STATEMENT_CONNECT_KEY_NEW_TENANT_EXCHANGE_HOST: &str =
    include_str!("../vectors/statement.connect_key_new_tenant_exchange_host.json");
/// `vectors/statement.connect_key.json`
pub const STATEMENT_CONNECT_KEY: &str = include_str!("../vectors/statement.connect_key.json");
/// `vectors/statement.connect_key_byo.json` (FORMATS §71.125)
pub const STATEMENT_CONNECT_KEY_BYO: &str =
    include_str!("../vectors/statement.connect_key_byo.json");
/// `vectors/statement.connect_key_new_tenant.json` (FORMATS §71.121)
pub const STATEMENT_CONNECT_KEY_NEW_TENANT: &str =
    include_str!("../vectors/statement.connect_key_new_tenant.json");
/// `vectors/statement.set_exchange_key_id.json` (FORMATS §71.125)
pub const STATEMENT_SET_EXCHANGE_KEY_ID: &str =
    include_str!("../vectors/statement.set_exchange_key_id.json");

/// Every embedded vector, as (file name, contents).
pub const ALL: &[(&str, &str)] = &[
    (
        "attestation.tls_spki_sha256.json",
        ATTESTATION_TLS_SPKI_SHA256,
    ),
    ("attestation.vectors.json", ATTESTATION_VECTORS),
    ("ledger.anchor.json", LEDGER_ANCHOR),
    ("ledger.bundle-cases.json", LEDGER_BUNDLE_CASES),
    ("ledger.epoch_root.json", LEDGER_EPOCH_ROOT),
    ("ledger.json-values.json", LEDGER_JSON_VALUES),
    ("ledger.tagcommit.json", LEDGER_TAGCOMMIT),
    ("ledger.vectors.json", LEDGER_VECTORS),
    ("order.request.json", ORDER_REQUEST),
    (
        "record.key_check.source_ip_refused.json",
        RECORD_KEY_CHECK_SOURCE_IP_REFUSED,
    ),
    (
        "record.key_check_failing.internal_error.json",
        RECORD_KEY_CHECK_FAILING_INTERNAL,
    ),
    (
        "record.key_check_failing.rejected.json",
        RECORD_KEY_CHECK_FAILING_REJECTED,
    ),
    (
        "record.key_check_failing.unavailable.json",
        RECORD_KEY_CHECK_FAILING_UNAVAILABLE,
    ),
    ("record.kms_call.signed.json", RECORD_KMS_CALL_SIGNED),
    ("record.read_grant.signed.json", RECORD_READ_GRANT_SIGNED),
    ("record.kms_call.unsigned.json", RECORD_KMS_CALL_UNSIGNED),
    ("releaselog.off_switch.json", RELEASELOG_OFF_SWITCH),
    (
        "releaselog.off_switch.signing_input.json",
        RELEASELOG_OFF_SWITCH_SIGNING_INPUT,
    ),
    (
        "releaselog.pcr0_allow_list_v2.empty.json",
        RELEASELOG_PCR0_ALLOW_LIST_V2_EMPTY,
    ),
    (
        "releaselog.pcr0_allow_list_v2.multi.json",
        RELEASELOG_PCR0_ALLOW_LIST_V2_MULTI,
    ),
    ("rulebook.v1.json", RULEBOOK_V1),
    ("rulebook.v1_no_limits.json", RULEBOOK_V1_NO_LIMITS),
    (
        "statement.connect_key_exchange_host.json",
        STATEMENT_CONNECT_KEY_EXCHANGE_HOST,
    ),
    (
        "statement.connect_key_new_tenant_exchange_host.json",
        STATEMENT_CONNECT_KEY_NEW_TENANT_EXCHANGE_HOST,
    ),
    ("statement.connect_key.json", STATEMENT_CONNECT_KEY),
    ("statement.connect_key_byo.json", STATEMENT_CONNECT_KEY_BYO),
    (
        "statement.connect_key_new_tenant.json",
        STATEMENT_CONNECT_KEY_NEW_TENANT,
    ),
    (
        "statement.set_exchange_key_id.json",
        STATEMENT_SET_EXCHANGE_KEY_ID,
    ),
];
