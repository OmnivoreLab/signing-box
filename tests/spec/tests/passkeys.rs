//! level: stack
//! Passkeys and identity (S:Passkeys and identity) against the box's
//! HTTP API. Stack level: PENDING(box-main) until the box runs in the shared local stack.

use pb_formats::api::*;
use pb_formats::canonical::canonical_hash;
use pb_formats::identity::{IdentityRecord, IdentityRecordFile, RecoveryCode, RecoveryRequest};
use pb_formats::statement::{KeyIntake, SignedStatement, Statement, StatementBody};
use pb_formats::{B64u, Exchange, Hash32, KeySpec, FORMAT_VERSION};
use pb_spec_tests::fixtures::passkey::*;
use pb_spec_tests::fixtures::recovery::{normalise, recovery_code, recovery_code_hash};
use pb_spec_tests::fixtures::{now_ms, seed32, unique, MINUTE};
use pb_spec_tests::stack::s3::S3;
use pb_spec_tests::sut::boxapi::{fresh_bytes, BoxClient, Registered};
use pb_spec_tests::sut::pending;
use pb_spec_tests::sut::Outcome;
use pb_spec_tests::{assert_accepted, assert_refused};
use StatementRefusal as R;

const DOCS: &str = "https://docs.example.org";

fn parent_of(host: &str) -> String {
    host.split_once('.')
        .map(|(_, p)| p.to_string())
        .unwrap_or_default()
}

fn setup() -> (BoxClient, SoftPasskey, Registered) {
    let b = BoxClient::connect();
    let pk = SoftPasskey::es256(&unique("pk"));
    let r = b.register_new(&pk);
    (b, pk, r)
}

fn get(b: &BoxClient) -> Ceremony {
    Ceremony::get(&b.keys_host)
}

/// The signing bucket the box under test writes its identity records to (`identities/<identity>/<seq:012>.json`),
/// read over the local stack's S3 stand-in. There is no identity-record route on the box (`/v1/identities/{id}` is
/// gone from both listeners), so what the box wrote is read where it is STORED.
#[track_caller]
fn signing_bucket() -> (S3, String) {
    let Some(s3) = S3::from_env() else {
        pending(
            "local-stack",
            "AWS_* not set: eval \"$(local/stack.sh env spec-tests)\" (identity records are read from S3)",
        )
    };
    let Ok(bucket) = std::env::var("PB_S3_SIGNING_BUCKET") else {
        pending(
            "local-stack",
            "PB_S3_SIGNING_BUCKET not set (the box's signing bucket)",
        )
    };
    (s3, bucket)
}

/// Every object the box stored under `identities/<identity>/` (each key is written once, If-None-Match; every version
/// in the listing is read), as (key, bytes), oldest key first.
#[track_caller]
fn stored_identity_objects(identity: &Hash32) -> Vec<(String, Vec<u8>)> {
    let (s3, bucket) = signing_bucket();
    let prefix = format!("identities/{}/", identity.0);
    let list = s3.list_versions(&bucket, &prefix);
    assert_eq!(list.status, 200, "list {prefix}: {}", list.text());
    let xml = list.text();
    assert!(
        !xml.contains("<IsTruncated>true</IsTruncated>"),
        "{prefix}: listing truncated"
    );
    let mut keys: Vec<String> = xml
        .split("<Version>")
        .skip(1)
        .filter_map(|v| {
            let k = v.split_once("<Key>")?.1.split_once("</Key>")?.0;
            Some(k.to_string())
        })
        .collect();
    keys.sort();
    keys.dedup();
    assert!(
        keys.iter().all(|k| k.starts_with(&prefix)),
        "{prefix}: the listing has {keys:?}"
    );
    keys.into_iter()
        .map(|k| {
            let r = s3.get(&bucket, &k);
            assert_eq!(r.status, 200, "get {k}: {}", r.text());
            (k, r.body)
        })
        .collect()
}

/// The newest identity record the box STORED for `identity` (highest seq in the bucket).
#[track_caller]
fn stored_identity(identity: &Hash32) -> IdentityRecord {
    stored_identity_objects(identity)
        .iter()
        .map(|(k, bytes)| {
            serde_json::from_slice::<IdentityRecordFile>(bytes)
                .unwrap_or_else(|e| panic!("{k} is not an identity record file: {e}"))
                .record
        })
        .max_by_key(|r| r.seq)
        .unwrap_or_else(|| panic!("no identity record stored for {}", identity.0))
}

/// A connected key that belongs to another identity than the one under test. Connecting one takes an exchange that
/// passes the key checks, so it is given from outside: `PB_SPEC_FOREIGN_KEY_REF`, the `key_ref` of a throwaway key.
#[track_caller]
fn connected_key(b: &BoxClient, _owner_pk: &SoftPasskey, _owner: &Registered) -> Hash32 {
    let Ok(k) = std::env::var("PB_SPEC_FOREIGN_KEY_REF") else {
        pb_spec_tests::sut::pending(
            "keys-intake",
            "PB_SPEC_FOREIGN_KEY_REF not set (a connected key of another identity)",
        )
    };
    let rec = b.key(&Hash32(k));
    assert!(
        !matches!(rec.status, pb_formats::keys::KeyStatus::Removed),
        "the given key is already removed"
    );
    rec.key_ref
}

fn register_with(b: &BoxClient, pk: &SoftPasskey, opts: RegOpts) -> RegistrationOutcome {
    let (reg, _) = b.registration_for(pk, &opts);
    b.register(&reg)
}

/// An `AddPasskey` statement plus the new passkey that must co-sign it.
struct Add {
    st: Statement,
    new: SoftPasskey,
}

fn add(b: &BoxClient, id: &Hash32) -> Add {
    add_key(b, id, SoftPasskey::es256(&unique("new")))
}

fn add_key(b: &BoxClient, id: &Hash32, new: SoftPasskey) -> Add {
    let st = statement(
        id,
        &b.keys_host,
        StatementBody::AddPasskey {
            credential_id: new.credential_b64(),
            cose_public_key: B64u::encode(&new.cose_key()),
        },
    );
    Add { st, new }
}

/// Signs `a` with `signer` under ceremony `c`, co-signs with the new passkey, submits.
fn submit_add(b: &BoxClient, signer: &SoftPasskey, a: &Add, c: &Ceremony) -> StatementOutcome {
    b.submit_co(
        &signer.sign_statement(&a.st, c),
        Some(a.new.co_sign(&a.st, &b.keys_host)),
    )
}

/// Every statement kind, for "refused for every kind" rules.
/// Every statement kind, each with the passkey that must co-sign it (only `AddPasskey` has one), for
/// "refused for every kind" rules. The co-signer is the key the body names, so a box that checks the
/// co-signature first still reaches the check under test.
fn every_kind(pk: &SoftPasskey) -> Vec<(StatementBody, Option<SoftPasskey>)> {
    let new = SoftPasskey::es256(&unique("n"));
    let add = StatementBody::AddPasskey {
        credential_id: new.credential_b64(),
        cose_public_key: B64u::encode(&new.cose_key()),
    };
    let mut out = vec![(add, Some(new))];
    out.extend(other_kinds(pk).into_iter().map(|b| (b, None)));
    out
}

/// Submits `body` for `identity`, signed by `signer` under ceremony `c`, co-signed when `co` is given.
fn submit_kind(
    b: &BoxClient,
    identity: &Hash32,
    signer: &SoftPasskey,
    body: &StatementBody,
    co: &Option<SoftPasskey>,
    c: &Ceremony,
) -> StatementOutcome {
    let st = statement(identity, &b.keys_host, body.clone());
    b.submit_co(
        &signer.sign_statement(&st, c),
        co.as_ref().map(|n| n.co_sign(&st, &b.keys_host)),
    )
}

fn other_kinds(pk: &SoftPasskey) -> Vec<StatementBody> {
    let k = Hash32::of(unique("key").as_bytes());
    let t = Hash32::of(unique("tenant").as_bytes());
    vec![
        StatementBody::RemovePasskey {
            credential_id: pk.credential_b64(),
        },
        StatementBody::ConnectKey {
            canary_role: None,
            tenant: None,
            exchange_host: None,
            exchange: Exchange::Bybit,
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: Some("SPEC-NOT-REAL".into()),
            label: None,
        },
        StatementBody::ReplaceKey {
            key_ref: k.clone(),
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: Some("SPEC-NOT-REAL".into()),
        },
        StatementBody::RemoveKey { key_ref: k.clone() },
        StatementBody::AttachToTenant {
            key_ref: k.clone(),
            tenant: t.clone(),
        },
        StatementBody::DetachFromTenant {
            key_ref: k,
            tenant: t,
        },
    ]
}

// ---------- registration ----------

// covers: SPEC-PK-1, SPEC-PK-4, SPEC-PK-11, SPEC-PK-34, SPEC-PK-37
#[test]
#[ignore = "spec gate"]
fn registration_creates_identity_record_seq_1() {
    let b = BoxClient::connect();
    let pk = SoftPasskey::es256(&unique("pk"));
    let t = now_ms();
    let ch = b.challenge();
    assert_eq!(
        ch.challenge.decode().unwrap().len(),
        32,
        "32-byte challenge"
    );
    let ttl = ch.expires_at - t;
    assert!(
        (5 * MINUTE - 30_000..=5 * MINUTE + 30_000).contains(&ttl),
        "expires_at = issue + 5 min (got {ttl} ms)"
    );
    let code = recovery_code(&unique("c"));
    let reg = pk.registration(
        &b.keys_host,
        &ch.challenge.decode().unwrap(),
        recovery_code_hash(&code),
        &RegOpts::new(&b.keys_host),
    );
    assert!(reg.possession.is_some());
    let out = b.register(&reg);
    let RegistrationOutcome::Accepted { identity, .. } = &out else {
        panic!("refused: {out:?}")
    };
    assert_eq!(identity, &pk.identity(), "identity = SHA-256(COSE key)");
    let rec = stored_identity(identity);
    assert_eq!((rec.seq, rec.prev_hash.clone()), (1, None));
    assert_eq!(rec.identity, pk.identity());
    assert_eq!(rec.keys_host, b.keys_host);
    assert_eq!(rec.recovery_code_hash, recovery_code_hash(&code));
    assert_eq!(
        rec.cause,
        canonical_hash(&reg).unwrap(),
        "cause = canonical hash of the registration"
    );
    assert_eq!(rec.credentials.len(), 1);
    assert_eq!(
        rec.credentials[0].cose_public_key.decode().unwrap(),
        pk.cose_key()
    );
    assert_eq!(rec.credentials[0].credential_id, pk.credential_b64());
}

// covers: SPEC-PK-9
#[test]
#[ignore = "spec gate"]
fn registration_accepts_eddsa() {
    let b = BoxClient::connect();
    let pk = SoftPasskey::eddsa(&unique("ed"));
    assert_accepted!(register_with(&b, &pk, RegOpts::new(&b.keys_host)));
    assert_accepted!(
        submit_add(&b, &pk, &add(&b, &pk.identity()), &get(&b)),
        "EdDSA assertion"
    );
}

// covers: SPEC-PK-5
#[test]
#[ignore = "spec gate"]
fn registration_with_get_type_refused() {
    let b = BoxClient::connect();
    let o = RegOpts::new(&b.keys_host).ceremony(Ceremony::create(&b.keys_host).typ("webauthn.get"));
    assert_refused!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
        R::BadClientData
    );
}

// covers: SPEC-PK-6
#[test]
#[ignore = "spec gate"]
fn registration_with_unissued_challenge_refused() {
    let b = BoxClient::connect();
    let pk = SoftPasskey::es256(&unique("pk"));
    let never_issued = seed32(&unique("challenge"));
    let reg = pk.registration(
        &b.keys_host,
        &never_issued,
        recovery_code_hash("x"),
        &RegOpts::new(&b.keys_host),
    );
    // Unissued, spent and expired challenges are indistinguishable: challenge_expired.
    assert_refused!(b.register(&reg), R::ChallengeExpired);
    let o = RegOpts::new(&b.keys_host)
        .ceremony(Ceremony::create(&b.keys_host).challenge(&seed32(&unique("other"))));
    assert_refused!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
        R::ChallengeMismatch,
        "clientDataJSON signs a different challenge"
    );
}

// covers: SPEC-PK-6
#[test]
#[ignore = "spec gate"]
fn registration_challenge_is_single_use() {
    let b = BoxClient::connect();
    let ch = b.challenge().challenge.decode().unwrap();
    let opts = RegOpts::new(&b.keys_host);
    let first = SoftPasskey::es256(&unique("a")).registration(
        &b.keys_host,
        &ch,
        recovery_code_hash("a"),
        &opts,
    );
    assert_accepted!(b.register(&first));
    let second = SoftPasskey::es256(&unique("b")).registration(
        &b.keys_host,
        &ch,
        recovery_code_hash("b"),
        &opts,
    );
    // A spent challenge is indistinguishable from an unissued one: challenge_expired.
    assert_refused!(b.register(&second), R::ChallengeExpired);
}

// covers: SPEC-PK-6
#[test]
#[ignore = "spec gate (sleeps 5 minutes)"]
fn registration_challenge_expires_after_5_minutes() {
    let b = BoxClient::connect();
    let ch = b.challenge();
    // Expiry is judged in trusted time, which can lag wall time by ~11 s (box-transport): wait
    // 15 s past expires_at.
    std::thread::sleep(std::time::Duration::from_millis(
        (ch.expires_at - now_ms()).max(0) as u64 + 15_000,
    ));
    let reg = SoftPasskey::es256(&unique("late")).registration(
        &b.keys_host,
        &ch.challenge.decode().unwrap(),
        recovery_code_hash("x"),
        &RegOpts::new(&b.keys_host),
    );
    assert_refused!(b.register(&reg), R::ChallengeExpired);
}

// covers: SPEC-PK-7, SPEC-GEN-6
#[test]
#[ignore = "spec gate"]
fn registration_origin_must_be_exactly_the_keys_host() {
    let b = BoxClient::connect();
    let h = b.keys_host.clone();
    let p = parent_of(&h);
    for origin in [
        format!("http://{h}"),
        format!("https://{h}:443"),
        format!("https://{h}:8443"),
        format!("https://{p}"),
        format!("https://evil.{p}"),
        format!("https://{h}.evil.test"),
        DOCS.into(),
        "null".into(),
    ] {
        let o = RegOpts::new(&h).ceremony(Ceremony::create(&h).origin(&origin));
        assert_refused!(
            register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
            R::OriginMismatch,
            "origin {origin}"
        );
    }
}

// covers: SPEC-PK-7
#[test]
#[ignore = "spec gate"]
fn registration_cross_origin_refused() {
    let b = BoxClient::connect();
    let o = RegOpts::new(&b.keys_host)
        .ceremony(Ceremony::create(&b.keys_host).cross_origin(Some(true)));
    assert_refused!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
        R::OriginMismatch | R::BadClientData
    );
    let o = RegOpts::new(&b.keys_host).ceremony(Ceremony::create(&b.keys_host).cross_origin(None));
    assert_accepted!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
        "crossOrigin absent is allowed"
    );
}

// covers: SPEC-PK-8
#[test]
#[ignore = "spec gate"]
fn registration_rp_id_must_be_exactly_the_keys_host() {
    let b = BoxClient::connect();
    let h = b.keys_host.clone();
    for rp in [parent_of(&h), "docs.example.org".into(), format!("{h}.")] {
        let o = RegOpts::new(&h).ceremony(Ceremony::create(&h).rp_id(&rp));
        assert_refused!(
            register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
            R::RpIdMismatch,
            "rp id {rp}"
        );
    }
}

// covers: SPEC-PK-8
#[test]
#[ignore = "spec gate"]
fn registration_needs_user_presence_and_verification() {
    let b = BoxClient::connect();
    for flags in [FLAG_UP, FLAG_UV, 0] {
        let o = RegOpts::new(&b.keys_host).ceremony(Ceremony::create(&b.keys_host).flags(flags));
        assert_refused!(
            register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
            R::UserNotPresentOrVerified,
            "flags {flags:#04x}"
        );
    }
}

// covers: SPEC-PK-9
#[test]
#[ignore = "spec gate"]
fn registration_refuses_disallowed_keys() {
    let b = BoxClient::connect();
    let o = RegOpts::new(&b.keys_host).cose(cose_es384(&unique("p384")));
    assert_refused!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
        R::UnsupportedAlgorithm
    );
    let o = RegOpts::new(&b.keys_host).cose(cose_es256_off_curve());
    assert_refused!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o),
        R::UnsupportedAlgorithm | R::Malformed { .. },
        "P-256 point off the curve"
    );
    // The small-order key "signs" its own possession proof with R = identity, S = 0, which a lenient
    // Ed25519 verifier accepts for any message: only the key check can refuse it.
    let forged = SoftPasskey::small_order_ed25519(&unique("small"));
    assert_refused!(
        register_with(&b, &forged, RegOpts::new(&b.keys_host)),
        R::UnsupportedAlgorithm | R::Malformed { .. } | R::BadSignature,
        "Ed25519 small-order point with a lenient-verifier signature"
    );
}

// covers: SPEC-PK-39
#[test]
#[ignore = "spec gate"]
fn registration_refuses_non_canonical_cose_encodings() {
    let b = BoxClient::connect();
    for (what, f) in [
        (
            "map keys out of order",
            SoftPasskey::cose_key_noncanonical_order as fn(&SoftPasskey) -> Vec<u8>,
        ),
        (
            "non-shortest integer",
            SoftPasskey::cose_key_non_shortest_int,
        ),
    ] {
        let pk = SoftPasskey::es256(&unique("pk"));
        let o = RegOpts::new(&b.keys_host).cose(f(&pk));
        let out = register_with(&b, &pk, o);
        assert!(
            out.refusal().is_some(),
            "{what}: one key must have one encoding, got {out:?}"
        );
    }
}

// covers: SPEC-PK-10
#[test]
#[ignore = "spec gate"]
fn second_registration_of_an_identity_refused() {
    let (b, pk, _) = setup();
    assert_refused!(
        register_with(&b, &pk, RegOpts::new(&b.keys_host)),
        R::RegistrationExists
    );
}

// covers: SPEC-PK-33
#[test]
#[ignore = "spec gate"]
fn registration_accepts_only_attestation_none_with_empty_statement() {
    let b = BoxClient::connect();
    for att in [Attestation::Packed, Attestation::NoneWithStatement] {
        let o = RegOpts::new(&b.keys_host).attestation(att.clone());
        let out = register_with(&b, &SoftPasskey::es256(&unique("pk")), o);
        assert!(
            out.refusal().is_some(),
            "{att:?} must be refused, got {out:?}"
        );
    }
}

// covers: SPEC-PK-37
#[test]
#[ignore = "spec gate"]
fn registration_needs_proof_of_possession_by_the_new_key() {
    let b = BoxClient::connect();
    let h = b.keys_host.clone();
    let cases = [
        ("missing", Possession::Missing),
        (
            "signed by another key",
            Possession::ByOtherKey(unique("thief")),
        ),
        (
            "wrong challenge",
            Possession::Ceremony(Ceremony::get(&h).challenge(&seed32("not the registration"))),
        ),
        (
            "docs origin",
            Possession::Ceremony(Ceremony::get(&h).origin(DOCS)),
        ),
        (
            "create type",
            Possession::Ceremony(Ceremony::get(&h).typ("webauthn.create")),
        ),
        (
            "no user verification",
            Possession::Ceremony(Ceremony::get(&h).flags(FLAG_UP)),
        ),
    ];
    for (what, p) in cases {
        let out = register_with(
            &b,
            &SoftPasskey::es256(&unique("pk")),
            RegOpts::new(&h).possession(p),
        );
        assert!(
            out.refusal().is_some(),
            "possession {what}: must be refused, got {out:?}"
        );
    }
}

// covers: SPEC-PK-37, SPEC-PK-30
#[test]
#[ignore = "spec gate"]
fn a_victims_public_passkey_cannot_be_listed_in_an_attackers_identity() {
    // An attacker knows the victim's credential id and public key (identity records are public) but
    // cannot sign with it. The victim key is not registered anywhere, so the only thing that can
    // stop the attacker is the proof of possession.
    let (b, attacker_pk, attacker) = setup();
    let victim_pk = SoftPasskey::es256(&unique("victim"));
    // (a) Recover the attacker's own identity onto the victim's key.
    let mut reg = b
        .registration_for(
            &victim_pk,
            &RegOpts::new(&b.keys_host)
                .possession(Possession::Missing)
                .recovers(Some(attacker.identity.clone())),
        )
        .0;
    let mut forged = attacker_pk.assert_challenge(&possession_challenge(&reg), &get(&b));
    forged.credential_id = victim_pk.credential_b64();
    reg.possession = Some(forged);
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: attacker.identity.clone(),
        recovery_code: RecoveryCode(attacker.recovery_code.clone()),
        new_registration: reg,
    };
    assert!(
        b.recover(&req).refusal().is_some(),
        "recovery onto a key the attacker cannot sign with"
    );
    // (b) Add the victim's key to the attacker's identity.
    let a = add_key(&b, &attacker.identity, victim_pk);
    let mut co = attacker_pk.co_sign(&a.st, &b.keys_host);
    co.credential_id = a.new.credential_b64();
    assert!(
        b.submit_co(&attacker_pk.sign_statement(&a.st, &get(&b)), Some(co))
            .refusal()
            .is_some(),
        "AddPasskey of a key the attacker cannot sign with"
    );
    let rec = stored_identity(&attacker.identity);
    assert_eq!(
        (rec.seq, rec.credentials.len()),
        (1, 1),
        "the attacker's identity is unchanged"
    );
}

// covers: SPEC-GEN-7, SPEC-PK-34
#[test]
#[ignore = "spec gate"]
fn registration_for_an_unconfigured_keys_host_refused() {
    let b = BoxClient::connect();
    let other = if b.keys_host == "keys.caphub.app" {
        "keys.example.org"
    } else {
        "keys.caphub.app"
    };
    for host in [other, "keys.unknown.invalid"] {
        let r = b.challenge_reply(host);
        assert_ne!(
            r.status, 200,
            "challenge for unconfigured host {host} must not be issued"
        );
        let pk = SoftPasskey::es256(&unique("pk"));
        let ch = b.challenge().challenge.decode().unwrap();
        let reg = pk.registration(host, &ch, recovery_code_hash("x"), &RegOpts::new(host));
        assert_refused!(b.register(&reg), R::KeysHostMismatch, "host {host}");
    }
}

// covers: SPEC-FMT-5, SPEC-FMT-12, SPEC-FMT-9
#[test]
#[ignore = "spec gate"]
fn registration_with_unknown_version_or_field_is_400() {
    let b = BoxClient::connect();
    let (reg, _) = b.registration_for(
        &SoftPasskey::es256(&unique("pk")),
        &RegOpts::new(&b.keys_host),
    );
    let mut v = serde_json::to_value(&reg).unwrap();
    v["v"] = 2.into();
    assert_eq!(
        b.post("/v1/registration", &v).api_error(400).code,
        ApiErrorCode::UnsupportedVersion
    );
    let mut v = serde_json::to_value(&reg).unwrap();
    v["x_smuggled"] = "1".into();
    assert_eq!(
        b.post("/v1/registration", &v).api_error(400).code,
        ApiErrorCode::Malformed
    );
    assert_eq!(
        b.post_raw("/v1/registration", b"{\"v\":1,")
            .api_error(400)
            .code,
        ApiErrorCode::Malformed
    );
}

// ---------- statements ----------

// covers: SPEC-PK-28, SPEC-PK-4, SPEC-PK-17
#[test]
#[ignore = "spec gate"]
fn add_passkey_appends_a_credential_and_chains_the_record() {
    let (b, pk, r) = setup();
    let before = stored_identity(&r.identity);
    let a = add_key(&b, &r.identity, SoftPasskey::eddsa(&unique("second")));
    let out = submit_add(&b, &pk, &a, &get(&b).sign_count(0));
    let StatementOutcome::Accepted { statement_hash, .. } = &out else {
        panic!("refused: {out:?}")
    };
    assert_eq!(statement_hash, &a.st.hash().unwrap());
    let after = stored_identity(&r.identity);
    assert_eq!(after.seq, 2);
    assert_eq!(after.prev_hash, Some(canonical_hash(&before).unwrap()));
    assert_eq!(after.identity, r.identity, "identity never changes");
    assert_eq!(after.credentials.len(), 2);
    assert_eq!(
        after.credentials[1].cose_public_key.decode().unwrap(),
        a.new.cose_key()
    );
    assert_eq!(
        after.cause,
        a.st.hash().unwrap(),
        "cause = the statement's hash"
    );
}

// covers: SPEC-PK-38
#[test]
#[ignore = "spec gate"]
fn add_passkey_needs_the_new_keys_co_signature_and_only_add_passkey_takes_one() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    let signed = pk.sign_statement(&a.st, &get(&b));
    assert!(
        b.submit_co(&signed, None).refusal().is_some(),
        "missing co-signature"
    );
    let thief = SoftPasskey::es256(&unique("thief"));
    let mut forged = thief.co_sign(&a.st, &b.keys_host);
    forged.credential_id = a.new.credential_b64();
    assert!(
        b.submit_co(&signed, Some(forged)).refusal().is_some(),
        "co-signature by a key other than the one being added"
    );
    let wrong = a
        .new
        .assert_challenge(&seed32("another statement"), &get(&b));
    assert!(
        b.submit_co(&signed, Some(wrong)).refusal().is_some(),
        "co-signature over another challenge"
    );
    let undomained = a.new.co_sign_without_domain(&a.st, &b.keys_host);
    assert!(
        b.submit_co(&signed, Some(undomained)).refusal().is_some(),
        "a main-signature assertion by the new key is not a co-signature"
    );
    assert_eq!(stored_identity(&r.identity).seq, 1, "nothing added");
    // A co-signature on any other statement kind is refused: RemovePasskey of a second credential is
    // accepted without one, and refused with one.
    assert_accepted!(submit_add(&b, &pk, &a, &get(&b)));
    let rm = statement(
        &r.identity,
        &b.keys_host,
        StatementBody::RemovePasskey {
            credential_id: a.new.credential_b64(),
        },
    );
    let extra = a.new.co_sign(&rm, &b.keys_host);
    assert!(
        b.submit_co(&pk.sign_statement(&rm, &get(&b)), Some(extra))
            .refusal()
            .is_some(),
        "co-signature on a non-AddPasskey statement"
    );
    assert_accepted!(
        b.submit(&pk.sign_statement(&rm, &get(&b))),
        "the same RemovePasskey without a co-signature"
    );
}

// covers: SPEC-PK-1, SPEC-PK-13
#[test]
#[ignore = "spec gate"]
fn added_passkey_signs_for_the_same_identity() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    assert_accepted!(submit_add(&b, &pk, &a, &get(&b)));
    assert_accepted!(
        submit_add(&b, &a.new, &add(&b, &r.identity), &get(&b)),
        "second passkey acts for the original identity"
    );
    assert_eq!(stored_identity(&r.identity).identity, pk.identity());
}

// covers: SPEC-PK-12, SPEC-FMT-5
#[test]
#[ignore = "spec gate"]
fn statement_with_unknown_version_refused() {
    let (b, pk, r) = setup();
    let mut a = add(&b, &r.identity);
    a.st.v = 2;
    let reply = b.submit_full(&SubmitStatement {
        v: FORMAT_VERSION,
        signed: pk.sign_statement(&a.st, &get(&b)),
        pasted: None,
        co_signature: Some(a.new.co_sign(&a.st, &b.keys_host)),
        rulebook: None,
    });
    match reply.status {
        400 => assert_eq!(reply.api_error(400).code, ApiErrorCode::UnsupportedVersion),
        _ => assert!(
            reply.decided::<StatementOutcome>().refusal().is_some(),
            "statement v=2 must be refused"
        ),
    }
}

// covers: SPEC-PK-12
#[test]
#[ignore = "spec gate"]
fn statement_for_unknown_identity_refused() {
    let (b, pk, _) = setup();
    let a = add(&b, &Hash32::of(unique("nobody").as_bytes()));
    assert_refused!(submit_add(&b, &pk, &a, &get(&b)), R::UnknownIdentity);
}

// covers: SPEC-PK-12, SPEC-GEN-7
#[test]
#[ignore = "spec gate"]
fn statement_naming_another_keys_host_refused() {
    let (b, pk, r) = setup();
    let mut a = add(&b, &r.identity);
    a.st.keys_host = "keys.other.invalid".into();
    assert_refused!(submit_add(&b, &pk, &a, &get(&b)), R::KeysHostMismatch);
}

// covers: SPEC-PK-13
#[test]
#[ignore = "spec gate"]
fn statement_from_unknown_credential_refused() {
    let (b, _, r) = setup();
    let stranger = SoftPasskey::es256(&unique("stranger"));
    assert_refused!(
        submit_add(&b, &stranger, &add(&b, &r.identity), &get(&b)),
        R::UnknownCredential
    );
}

// covers: SPEC-PK-13, SPEC-PK-29
#[test]
#[ignore = "spec gate"]
fn removed_credential_can_no_longer_sign_and_last_cannot_be_removed() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    assert_accepted!(submit_add(&b, &pk, &a, &get(&b)));
    let rm = statement(
        &r.identity,
        &b.keys_host,
        StatementBody::RemovePasskey {
            credential_id: a.new.credential_b64(),
        },
    );
    assert_accepted!(b.submit(&pk.sign_statement(&rm, &get(&b))));
    assert_refused!(
        submit_add(&b, &a.new, &add(&b, &r.identity), &get(&b)),
        R::UnknownCredential
    );
    let rm_last = statement(
        &r.identity,
        &b.keys_host,
        StatementBody::RemovePasskey {
            credential_id: pk.credential_b64(),
        },
    );
    let out = b.submit(&pk.sign_statement(&rm_last, &get(&b)));
    assert!(
        out.refusal().is_some(),
        "removing the last credential must be refused: {out:?}"
    );
}

// covers: SPEC-PK-14
#[test]
#[ignore = "spec gate"]
fn statement_with_create_type_refused() {
    let (b, pk, r) = setup();
    assert_refused!(
        submit_add(
            &b,
            &pk,
            &add(&b, &r.identity),
            &get(&b).typ("webauthn.create")
        ),
        R::BadClientData
    );
}

// covers: SPEC-PK-15
#[test]
#[ignore = "spec gate"]
fn statement_changed_after_signing_refused() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    let signed = pk.sign_statement(&a.st, &get(&b));
    let co = a.new.co_sign(&a.st, &b.keys_host);
    type Mutation = fn(&mut Statement);
    let mutations: [(&str, Mutation); 3] = [
        ("body", |s| {
            s.body = StatementBody::AddPasskey {
                credential_id: fresh_bytes(16),
                cose_public_key: B64u::encode(&SoftPasskey::es256("swap").cose_key()),
            }
        }),
        ("issued_at", |s| s.issued_at += 1),
        ("nonce", |s| s.nonce = fresh_bytes(16)),
    ];
    for (what, m) in mutations {
        let mut t: SignedStatement = signed.clone();
        m(&mut t.statement);
        assert_refused!(
            b.submit_co(&t, Some(co.clone())),
            R::ChallengeMismatch,
            "changed {what}"
        );
    }
    let other = pk.sign_statement(&a.st, &get(&b).challenge(&seed32("not the statement")));
    assert_refused!(
        b.submit_co(&other, Some(co)),
        R::ChallengeMismatch,
        "clientDataJSON challenge is not SHA-256(statement)"
    );
}

// covers: SPEC-PK-16, SPEC-GEN-6
#[test]
#[ignore = "spec gate"]
fn statement_origin_must_be_exactly_the_keys_host() {
    let (b, pk, r) = setup();
    let h = b.keys_host.clone();
    let p = parent_of(&h);
    for origin in [
        DOCS.to_string(),
        format!("http://{h}"),
        format!("https://{h}:8443"),
        format!("https://{p}"),
        format!("https://a.{h}"),
    ] {
        assert_refused!(
            submit_add(&b, &pk, &add(&b, &r.identity), &get(&b).origin(&origin)),
            R::OriginMismatch,
            "origin {origin}"
        );
    }
    assert_refused!(
        submit_add(
            &b,
            &pk,
            &add(&b, &r.identity),
            &get(&b).cross_origin(Some(true))
        ),
        R::OriginMismatch | R::BadClientData
    );
}

// covers: SPEC-GEN-6
#[test]
#[ignore = "spec gate"]
fn docs_sign_in_never_authorises_any_statement_kind() {
    let (b, pk, r) = setup();
    for (body, co) in every_kind(&pk) {
        assert_refused!(
            submit_kind(&b, &r.identity, &pk, &body, &co, &get(&b).origin(DOCS)),
            R::OriginMismatch,
            "{body:?}"
        );
    }
}

// covers: SPEC-PK-17
#[test]
#[ignore = "spec gate"]
fn statement_rp_id_and_flags_checked_sign_count_not() {
    let (b, pk, r) = setup();
    assert_refused!(
        submit_add(
            &b,
            &pk,
            &add(&b, &r.identity),
            &get(&b).rp_id(&parent_of(&b.keys_host))
        ),
        R::RpIdMismatch
    );
    for flags in [FLAG_UP, FLAG_UV] {
        assert_refused!(
            submit_add(&b, &pk, &add(&b, &r.identity), &get(&b).flags(flags)),
            R::UserNotPresentOrVerified,
            "flags {flags:#04x}"
        );
    }
    for count in [7, 3, 0] {
        assert_accepted!(
            submit_add(&b, &pk, &add(&b, &r.identity), &get(&b).sign_count(count)),
            "signCount {count} (synced passkeys report 0; counts may go back)"
        );
    }
}

// covers: SPEC-PK-18
#[test]
#[ignore = "spec gate"]
fn statement_with_bad_signature_refused() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    let co = Some(a.new.co_sign(&a.st, &b.keys_host));
    let good = pk.sign_statement(&a.st, &get(&b));
    let mut flipped = good.clone();
    flipped.assertion.signature = flip_bit(&flipped.assertion.signature, 20);
    assert_refused!(
        b.submit_co(&flipped, co.clone()),
        R::BadSignature,
        "flipped bit"
    );
    let mut truncated = good.clone();
    let sig = truncated.assertion.signature.decode().unwrap();
    truncated.assertion.signature = B64u::encode(&sig[..sig.len() - 4]);
    assert_refused!(
        b.submit_co(&truncated, co.clone()),
        R::BadSignature | R::Malformed { .. },
        "truncated"
    );
    let mut foreign = SoftPasskey::es256(&unique("other")).sign_statement(&a.st, &get(&b));
    foreign.assertion.credential_id = pk.credential_b64();
    assert_refused!(
        b.submit_co(&foreign, co.clone()),
        R::BadSignature,
        "signed by another key under this credential id"
    );
    let mut ad_changed = good;
    ad_changed.assertion.authenticator_data =
        flip_bit(&ad_changed.assertion.authenticator_data, 34);
    assert_refused!(
        b.submit_co(&ad_changed, co),
        R::BadSignature,
        "authenticatorData changed after signing"
    );
}

// covers: SPEC-PK-19
#[test]
#[ignore = "spec gate"]
fn statement_issued_at_must_be_within_five_minutes() {
    let (b, pk, r) = setup();
    let at = |t: i64| {
        let new = SoftPasskey::es256(&unique("n"));
        let st = statement_at(
            &r.identity,
            &b.keys_host,
            StatementBody::AddPasskey {
                credential_id: new.credential_b64(),
                cose_public_key: B64u::encode(&new.cose_key()),
            },
            t,
        );
        Add { st, new }
    };
    for skew in [-6 * MINUTE, 6 * MINUTE, -60 * MINUTE] {
        assert_refused!(
            submit_add(&b, &pk, &at(now_ms() + skew), &get(&b)),
            R::StatementExpired,
            "skew {skew} ms"
        );
    }
    assert_accepted!(
        submit_add(&b, &pk, &at(now_ms() - 4 * MINUTE), &get(&b)),
        "4 minutes old is inside the window"
    );
    assert_accepted!(
        submit_add(&b, &pk, &at(now_ms() + 4 * MINUTE), &get(&b)),
        "4 minutes ahead is inside the window (±5 minutes)"
    );
}

// covers: SPEC-PK-20
#[test]
#[ignore = "spec gate"]
fn resubmitted_statement_is_never_applied_twice() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    let first = submit_add(&b, &pk, &a, &get(&b));
    assert_accepted!(first);
    let seq = stored_identity(&r.identity).seq;
    // A statement already in the chain returns the original outcome, and changes nothing.
    assert_eq!(
        submit_add(&b, &pk, &a, &get(&b)),
        first,
        "same signed statement again"
    );
    assert_eq!(
        submit_add(&b, &pk, &a, &get(&b).sign_count(9)),
        first,
        "fresh assertion over the same statement"
    );
    assert_eq!(stored_identity(&r.identity).seq, seq, "not applied twice");
}

// covers: SPEC-PK-21
#[test]
#[ignore = "spec gate"]
fn key_statements_for_keys_the_identity_does_not_own_refused() {
    let (b, pk, r) = setup();
    // A key that really exists and belongs to another identity (a nonexistent key would be refused
    // for that reason alone).
    let owner_pk = SoftPasskey::es256(&unique("owner"));
    let owner = b.register_new(&owner_pk);
    let k = connected_key(&b, &owner_pk, &owner);
    let t = Hash32::of(unique("tenant").as_bytes());
    for body in [
        StatementBody::RemoveKey { key_ref: k.clone() },
        StatementBody::AttachToTenant {
            key_ref: k.clone(),
            tenant: t.clone(),
        },
        StatementBody::DetachFromTenant {
            key_ref: k.clone(),
            tenant: t,
        },
        StatementBody::ReplaceKey {
            key_ref: k,
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Ed25519,
            exchange_key_id: Some("SPEC-NOT-REAL".into()),
        },
    ] {
        let st = statement(&r.identity, &b.keys_host, body.clone());
        assert_refused!(
            b.submit(&pk.sign_statement(&st, &get(&b))),
            R::NotAllowedForIdentity,
            "{body:?}"
        );
    }
}

// covers: SPEC-PK-30
#[test]
#[ignore = "spec gate"]
fn early_registration_by_an_attacker_gains_nothing() {
    let (b, victim_pk, victim) = setup();
    let attacker_pk = SoftPasskey::es256(&unique("attacker"));
    b.register_new(&attacker_pk);
    for (body, co) in every_kind(&victim_pk) {
        assert_refused!(
            submit_kind(&b, &victim.identity, &attacker_pk, &body, &co, &get(&b)),
            R::UnknownCredential,
            "{body:?}"
        );
    }
    let a = add_key(
        &b,
        &victim.identity,
        SoftPasskey::es256(&unique("attacker2")),
    );
    let mut forged = attacker_pk.sign_statement(&a.st, &get(&b));
    forged.assertion.credential_id = victim_pk.credential_b64();
    assert_refused!(
        b.submit_co(&forged, Some(a.new.co_sign(&a.st, &b.keys_host))),
        R::BadSignature,
        "attacker cannot borrow the victim's credential id"
    );
    assert_eq!(
        stored_identity(&victim.identity).credentials.len(),
        1,
        "victim identity unchanged"
    );
}

// covers: SPEC-PK-29, SPEC-PK-28
#[test]
#[ignore = "spec gate"]
fn at_most_twenty_credentials() {
    let (b, pk, r) = setup();
    for i in 2..=20 {
        assert_accepted!(
            submit_add(&b, &pk, &add(&b, &r.identity), &get(&b)),
            "credential {i}"
        );
    }
    assert_eq!(stored_identity(&r.identity).credentials.len(), 20);
    let out = submit_add(&b, &pk, &add(&b, &r.identity), &get(&b));
    assert!(
        out.refusal().is_some(),
        "21st credential must be refused: {out:?}"
    );
}

// covers: SPEC-PK-28, SPEC-PK-39
#[test]
#[ignore = "spec gate"]
fn add_passkey_with_invalid_key_or_reused_id_refused() {
    let (b, pk, r) = setup();
    let new = SoftPasskey::es256(&unique("n"));
    let bad = [
        ("ES384 key", fresh_bytes(16), cose_es384(&unique("p384"))),
        (
            "off-curve P-256 point",
            fresh_bytes(16),
            cose_es256_off_curve(),
        ),
        ("garbage COSE", fresh_bytes(16), b"not cbor".to_vec()),
        (
            "non-canonical COSE",
            new.credential_b64(),
            new.cose_key_noncanonical_order(),
        ),
        (
            "existing credential id",
            pk.credential_b64(),
            new.cose_key(),
        ),
    ];
    for (what, credential_id, cose) in bad {
        let st = statement(
            &r.identity,
            &b.keys_host,
            StatementBody::AddPasskey {
                credential_id: credential_id.clone(),
                cose_public_key: B64u::encode(&cose),
            },
        );
        // The co-signature is presented under the body's credential id, so only the key / id rule
        // under test can refuse it (not a credential-id mismatch).
        let out = b.submit_co(
            &pk.sign_statement(&st, &get(&b)),
            Some(new.co_sign_as(&st, &b.keys_host, &credential_id)),
        );
        assert!(out.refusal().is_some(), "{what} must be refused: {out:?}");
    }
    // Small-order Ed25519, co-signed with R = identity, S = 0 (valid under lenient Ed25519 checks):
    // only the key check can refuse it.
    let forged = add_key(
        &b,
        &r.identity,
        SoftPasskey::small_order_ed25519(&unique("small")),
    );
    let out = submit_add(&b, &pk, &forged, &get(&b));
    assert!(
        out.refusal().is_some(),
        "small-order Ed25519 with a lenient-verifier co-signature: {out:?}"
    );
    assert_eq!(stored_identity(&r.identity).seq, 1, "nothing was added");
    // Positive control: the same flow with a valid new key is accepted.
    assert_accepted!(
        submit_add(&b, &pk, &add(&b, &r.identity), &get(&b)),
        "a valid AddPasskey in the same setup"
    );
}

// ---------- recovery ----------

fn recovery_request(
    b: &BoxClient,
    r: &Registered,
    code: &str,
    new_pk: &SoftPasskey,
    opts: &RegOpts,
) -> RecoveryRequest {
    let opts = match opts.recovers {
        None => opts.clone().recovers(Some(r.identity.clone())),
        Some(_) => opts.clone(),
    };
    let (reg, _) = b.recovery_registration_for(new_pk, &opts, &r.identity);
    RecoveryRequest {
        v: FORMAT_VERSION,
        identity: r.identity.clone(),
        recovery_code: RecoveryCode(code.into()),
        new_registration: reg,
    }
}

// covers: SPEC-PK-24, SPEC-PK-25, SPEC-PK-26
#[test]
#[ignore = "spec gate"]
fn recovery_replaces_credentials_and_spends_the_code() {
    let (b, old_pk, r) = setup();
    let new_pk = SoftPasskey::es256(&unique("recovered"));
    let typed = r.recovery_code.to_uppercase().replace('-', " ");
    let req = recovery_request(&b, &r, &typed, &new_pk, &RegOpts::new(&b.keys_host));
    assert_accepted!(
        b.recover(&req),
        "code typed in upper case with spaces normalises"
    );
    let rec = stored_identity(&r.identity);
    assert_eq!(rec.seq, 2);
    assert_eq!(rec.identity, r.identity);
    assert_eq!(rec.credentials.len(), 1);
    assert_eq!(
        rec.credentials[0].cose_public_key.decode().unwrap(),
        new_pk.cose_key()
    );
    assert_eq!(
        rec.recovery_code_hash, req.new_registration.recovery_code_hash,
        "the new registration's code replaces the spent one"
    );
    let mut blanked = req.clone();
    blanked.recovery_code = RecoveryCode(String::new());
    assert_eq!(
        rec.cause,
        canonical_hash(&blanked).unwrap(),
        "cause = hash of the request with the code blanked"
    );
    assert_refused!(
        submit_add(&b, &old_pk, &add(&b, &r.identity), &get(&b)),
        R::UnknownCredential,
        "old passkey is gone"
    );
    assert_accepted!(submit_add(&b, &new_pk, &add(&b, &r.identity), &get(&b)));
    let again = recovery_request(
        &b,
        &r,
        &r.recovery_code,
        &SoftPasskey::es256(&unique("again")),
        &RegOpts::new(&b.keys_host),
    );
    assert_refused!(
        b.recover(&again),
        R::BadRecoveryCode,
        "the old code is spent"
    );
}

// covers: SPEC-PK-24, SPEC-PK-37
#[test]
#[ignore = "spec gate"]
fn recovery_with_wrong_code_or_bad_registration_refused() {
    let (b, _, r) = setup();
    let wrong = recovery_request(
        &b,
        &r,
        &recovery_code(&unique("wrong")),
        &SoftPasskey::es256(&unique("n")),
        &RegOpts::new(&b.keys_host),
    );
    assert_refused!(b.recover(&wrong), R::BadRecoveryCode);
    let docs = RegOpts::new(&b.keys_host).ceremony(Ceremony::create(&b.keys_host).origin(DOCS));
    let bad_origin = recovery_request(
        &b,
        &r,
        &r.recovery_code,
        &SoftPasskey::es256(&unique("n")),
        &docs,
    );
    assert_refused!(
        b.recover(&bad_origin),
        R::OriginMismatch,
        "new registration passes every registration check"
    );
    let no_possession = recovery_request(
        &b,
        &r,
        &r.recovery_code,
        &SoftPasskey::es256(&unique("n")),
        &RegOpts::new(&b.keys_host).possession(Possession::Missing),
    );
    assert!(
        b.recover(&no_possession).refusal().is_some(),
        "new registration needs its possession proof"
    );
    let other_pk = SoftPasskey::es256(&unique("n"));
    let mut other_host = recovery_request(
        &b,
        &r,
        &r.recovery_code,
        &other_pk,
        &RegOpts::new(&b.keys_host),
    );
    other_host.new_registration.keys_host = "keys.other.invalid".into();
    // Re-sign the possession proof over the changed registration, so only the host rule can refuse.
    other_host.new_registration.possession = None;
    let proof = other_pk.assert_challenge(
        &possession_challenge(&other_host.new_registration),
        &get(&b),
    );
    other_host.new_registration.possession = Some(proof);
    assert!(
        b.recover(&other_host).refusal().is_some(),
        "new_registration.keys_host must equal the record's"
    );
    let thief = recovery_request(
        &b,
        &r,
        &r.recovery_code,
        &SoftPasskey::es256(&unique("n")),
        &RegOpts::new(&b.keys_host).possession(Possession::ByOtherKey(unique("thief"))),
    );
    assert!(
        b.recover(&thief).refusal().is_some(),
        "possession proof signed by another key"
    );
    // Identity B's valid code does not recover identity A.
    let (_, _, other) = setup();
    let cross = recovery_request(
        &b,
        &r,
        &other.recovery_code,
        &SoftPasskey::es256(&unique("n")),
        &RegOpts::new(&b.keys_host),
    );
    assert_refused!(
        b.recover(&cross),
        R::BadRecoveryCode,
        "another identity's code"
    );
    assert_eq!(stored_identity(&r.identity).seq, 1, "nothing changed");
}

// covers: SPEC-PK-26, SPEC-PK-2
#[test]
#[ignore = "spec gate"]
fn live_recovery_code_is_never_stored() {
    // What the box STORED for this identity: every object under identities/<identity>/ in its signing bucket. (The
    // audit records are in the ledger, which this harness cannot read: box-main's
    // tests/recovery_code_never_stored.rs scans every stored object AND every ledger record over the in-memory store.)
    let (_, _, r) = setup();
    let stored = stored_identity_objects(&r.identity);
    let seq1 = format!("identities/{}/000000000001.json", r.identity.0);
    assert!(
        stored.iter().any(|(k, _)| *k == seq1),
        "the registration's record is stored: {:?}",
        stored.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    let code = r.recovery_code.to_lowercase();
    let norm = normalise(&r.recovery_code);
    for (key, bytes) in &stored {
        let text = String::from_utf8_lossy(bytes).to_lowercase();
        // The scan reads the real record: it holds the code's hash.
        assert!(
            text.contains(&recovery_code_hash(&r.recovery_code).0),
            "{key} does not hold the code's hash"
        );
        assert!(
            !text.contains(&norm) && !text.contains(&code),
            "{key}: the stored identity record holds only the code's hash"
        );
    }
}

// covers: SPEC-PK-27, SPEC-PK-23, SPEC-GEN-2
#[test]
#[ignore = "spec gate"]
fn no_recovery_or_change_route_outside_statements() {
    let (b, _, r) = setup();
    let id_path = format!("/v1/identities/{}", r.identity.0);
    for path in [
        "/v1/recovery/email",
        "/v1/recovery/sso",
        "/v1/identities",
        id_path.as_str(),
        "/v1/keys",
        "/v1/login",
    ] {
        let reply = b.post_raw(path, b"{}");
        assert!(
            matches!(reply.status, 404 | 405),
            "POST {path} must not exist (got {})",
            reply.status
        );
    }
    // No identity-record read on either listener: the keys host and the PB listener both answer not-found.
    assert_eq!(
        b.get(&id_path).api_error(404).code,
        ApiErrorCode::NotFound,
        "keys host GET {id_path}"
    );
    assert_eq!(
        b.pb_get(&id_path).api_error(404).code,
        ApiErrorCode::NotFound,
        "PB GET {id_path}"
    );
    for path in [
        "/admin",
        "/debug",
        "/metrics",
        "/v1/admin",
        "/.env",
        "/v1/config",
    ] {
        let reply = b.get(path);
        assert_eq!(reply.status, 404, "GET {path}");
        assert_eq!(reply.api_error(404).code, ApiErrorCode::NotFound);
    }
}

// covers: SPEC-GEN-4
#[test]
#[ignore = "spec gate"]
fn keys_host_lists_the_docs_site_as_a_related_origin() {
    let b = BoxClient::connect();
    let w = b.well_known_webauthn();
    assert!(w.origins.iter().any(|o| o == DOCS), "{:?}", w.origins);
    assert!(
        !w.origins
            .iter()
            .any(|o| o == &format!("https://{}", b.keys_host)),
        "the keys host itself is not a related origin"
    );
}

// ---------- contracts-v0.12 .. v0.18 ----------

// covers: SPEC-PK-40
#[test]
#[ignore = "spec gate"]
fn a_registration_names_what_it_is_for() {
    let b = BoxClient::connect();
    // A first registration that claims to recover something.
    let o = RegOpts::new(&b.keys_host).recovers(Some(Hash32::of(unique("someone").as_bytes())));
    assert!(
        register_with(&b, &SoftPasskey::es256(&unique("pk")), o)
            .refusal()
            .is_some(),
        "first registration with recovers = Some"
    );
    let (_, _, r) = setup();
    // A recovery whose registration does not name this identity.
    for recovers in [None, Some(Hash32::of(unique("other identity").as_bytes()))] {
        let (mut reg, _) = b.registration_for(
            &SoftPasskey::es256(&unique("n")),
            &RegOpts::new(&b.keys_host).recovers(recovers.clone()),
        );
        reg.recovers = recovers.clone();
        let req = RecoveryRequest {
            v: FORMAT_VERSION,
            identity: r.identity.clone(),
            recovery_code: RecoveryCode(r.recovery_code.clone()),
            new_registration: reg,
        };
        assert!(
            b.recover(&req).refusal().is_some(),
            "recovery registration with recovers = {recovers:?}"
        );
    }
    // A recovery that reuses a recovery_code_hash this identity chain already used.
    let new_pk = SoftPasskey::es256(&unique("n"));
    let mut req = recovery_request(
        &b,
        &r,
        &r.recovery_code,
        &new_pk,
        &RegOpts::new(&b.keys_host),
    );
    req.new_registration.recovery_code_hash = recovery_code_hash(&r.recovery_code);
    req.new_registration.possession = None;
    let proof = new_pk.assert_challenge(&possession_challenge(&req.new_registration), &get(&b));
    req.new_registration.possession = Some(proof);
    assert!(
        b.recover(&req).refusal().is_some(),
        "recovery setting an already-used recovery_code_hash"
    );
    assert_eq!(stored_identity(&r.identity).seq, 1, "nothing changed");
}

// covers: SPEC-RB-27
#[test]
#[ignore = "spec gate"]
fn rule_book_statements_are_routed_only_to_rulebooks() {
    let (b, pk, r) = setup();
    let st = statement(
        &r.identity,
        &b.keys_host,
        StatementBody::RuleBookVersion {
            tenant: None,
            version: 1,
            rulebook_hash: Hash32::of(b"rb"),
        },
    );
    for (what, c) in [
        ("valid", get(&b)),
        ("docs origin", get(&b).origin(DOCS)),
        ("bad signature", get(&b).challenge(&seed32("x"))),
    ] {
        let reply = b.submit_full(&SubmitStatement {
            v: FORMAT_VERSION,
            signed: pk.sign_statement(&st, &c),
            pasted: None,
            co_signature: None,
            rulebook: None,
        });
        assert_eq!(reply.api_error(400).code, ApiErrorCode::Malformed, "rule_book_version via /v1/statements ({what}): routing refuses before any signature or origin check");
    }
}

// ---------- further cases ----------

// covers: SPEC-PK-38, SPEC-GEN-6
#[test]
#[ignore = "spec gate"]
fn a_co_signature_passes_every_ceremony_check() {
    // A breached docs gate or PB could get the victim's passkey to sign at another origin with the
    // co-signature challenge; the co-signature must pass the same checks as any assertion.
    let (b, pk, r) = setup();
    let h = b.keys_host.clone();
    let bent = [
        ("docs origin", Ceremony::get(&h).origin(DOCS)),
        ("parent RP ID", Ceremony::get(&h).rp_id(&parent_of(&h))),
        (
            "crossOrigin true",
            Ceremony::get(&h).cross_origin(Some(true)),
        ),
        ("create type", Ceremony::get(&h).typ("webauthn.create")),
        ("UP only", Ceremony::get(&h).flags(FLAG_UP)),
        ("UV only", Ceremony::get(&h).flags(FLAG_UV)),
    ];
    for (what, c) in bent {
        let a = add(&b, &r.identity);
        let out = b.submit_co(
            &pk.sign_statement(&a.st, &get(&b)),
            Some(a.new.co_sign_with(&a.st, &c)),
        );
        assert!(out.refusal().is_some(), "co-signature with {what}: {out:?}");
    }
    assert_eq!(stored_identity(&r.identity).seq, 1, "nothing was added");
    assert_accepted!(
        submit_add(&b, &pk, &add(&b, &r.identity), &get(&b)),
        "positive control: an unbent co-signature"
    );
}

// covers: SPEC-PK-20
#[test]
#[ignore = "spec gate"]
fn replaying_an_add_after_the_device_was_removed_does_not_bring_it_back() {
    let (b, pk, r) = setup();
    let a = add(&b, &r.identity);
    let signed_add = pk.sign_statement(&a.st, &get(&b));
    let co = a.new.co_sign(&a.st, &b.keys_host);
    assert_accepted!(b.submit_co(&signed_add, Some(co.clone())));
    let rm = statement(
        &r.identity,
        &b.keys_host,
        StatementBody::RemovePasskey {
            credential_id: a.new.credential_b64(),
        },
    );
    assert_accepted!(b.submit(&pk.sign_statement(&rm, &get(&b))));
    let seq = stored_identity(&r.identity).seq;
    let _ = b.submit_co(&signed_add, Some(co));
    let rec = stored_identity(&r.identity);
    assert_eq!(rec.seq, seq, "the replayed add changed nothing");
    assert!(
        !rec.credentials
            .iter()
            .any(|c| c.credential_id == a.new.credential_b64()),
        "a removed (possibly compromised) device never comes back by replay"
    );
}

// covers: SPEC-PK-30, SPEC-PK-13
#[test]
#[ignore = "spec gate"]
fn a_credential_id_collision_never_lets_another_key_sign() {
    // The attacker registers its own key under the victim's (public) credential id, then signs for
    // the victim's identity under that id.
    let (b, victim_pk, victim) = setup();
    let mut attacker = SoftPasskey::es256(&unique("collider"));
    attacker.credential_id = victim_pk.credential_id.clone();
    let _ = register_with(&b, &attacker, RegOpts::new(&b.keys_host));
    let a = add_key(&b, &victim.identity, SoftPasskey::es256(&unique("n")));
    let out = b.submit_co(
        &attacker.sign_statement(&a.st, &get(&b)),
        Some(a.new.co_sign(&a.st, &b.keys_host)),
    );
    assert_refused!(
        out,
        R::BadSignature | R::UnknownCredential,
        "a colliding credential id never selects the attacker's key"
    );
    assert_eq!(stored_identity(&victim.identity).seq, 1, "victim unchanged");
}

// covers: SPEC-GEN-4
#[test]
#[ignore = "spec gate"]
fn the_related_origins_are_exactly_the_docs_site() {
    let b = BoxClient::connect();
    assert_eq!(b.well_known_webauthn().origins, vec![DOCS.to_string()]);
}
