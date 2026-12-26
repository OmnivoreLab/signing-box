//! Refusals. Each variant names the format rule that refused ([`Refusal::rule`]) and maps to
//! the contract's `api::StatementRefusal`, or to an `api::ApiErrorCode` for a 4xx/5xx ([`Refusal::to_api`]).

use pb_formats::api::{ApiErrorCode, StatementRefusal};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// Input is not decodable (bad base64url, JSON, CBOR, size), or a field has the wrong shape.
    Malformed(&'static str),
    /// `v` is not `FORMAT_VERSION`.
    UnsupportedVersion,
    /// The keys host is not one this box serves.
    KeysHostNotServed,

    // clientDataJSON
    /// `type` is not `webauthn.create` / `webauthn.get` as required.
    WrongCeremonyType,
    /// clientDataJSON's challenge (or the registration's `challenge` field) differs from the expected one.
    ChallengeMismatch,
    /// The registration challenge was never issued, was already used, has expired, or was issued for another keys host.
    ChallengeUnknownOrExpired,
    /// A first registration against a challenge not issued on the PB listener.
    ChallengeNotFromPb,
    /// A challenge of another kind (a link challenge for a registration or recovery, or any other
    /// challenge for a link).
    ChallengeWrongKind,
    /// Another recovery of this identity is in flight (409 RecoveryInFlight).
    RecoveryInFlight,
    /// The recovery challenge was issued for another identity (PB names its user's linked identity).
    RecoveryNotForIdentity,
    /// `origin` is not exactly `https://<keys_host>`, for example a `docs.example.org` sign-in.
    WrongOrigin,
    /// `crossOrigin` is present and not `false`, or `topOrigin` is present.
    CrossOrigin,

    // authenticatorData
    /// `rpIdHash` is not SHA-256 of the exact keys host.
    RpIdHashMismatch,
    /// The UP flag is not set.
    UserNotPresent,
    /// The UV flag is not set.
    UserNotVerified,
    /// BS (backup state) is set without BE (backup eligible).
    InvalidBackupFlags,
    /// Registration without attested credential data, or an assertion that carries it.
    AttestedCredentialData,
    /// The credential id in authenticator data differs from the one submitted.
    CredentialIdMismatch,
    /// Attestation format other than `none`, or `none` with a non-empty `attStmt`.
    UnsupportedAttestation,

    // COSE key
    /// The COSE key is not ES256 (P-256 point on curve), EdDSA (Ed25519) or RS256 (RSA 2048-4096, e = 65537), or is not canonical COSE.
    UnsupportedKey,
    /// An identity with this COSE key already exists.
    IdentityExists,

    // statements
    /// There is no IdentityRecord for this identity, or the record given is not this identity's.
    UnknownIdentity,
    /// `statement.keys_host` differs from the identity record's.
    KeysHostMismatch,
    /// The assertion's credential is not in the identity's newest record.
    UnknownCredential,
    /// The signature does not verify.
    BadSignature,
    /// `issued_at` is more than 5 minutes away from box time.
    StatementTime,
    /// A statement with this canonical hash was already accepted.
    NonceReused,
    /// The box cannot tell whether the statement was already accepted (ledger unreachable).
    ReplayCheckUnavailable,
    /// The statement body is not allowed for this identity.
    NotAllowed(String),

    // identity records and recovery
    /// SHA-256 of the normalised recovery code does not match the record.
    RecoveryCodeMismatch,
    /// The statement would remove the identity's last credential.
    LastCredential,
    /// The credential id is already on this identity.
    DuplicateCredential,
    /// The identity would hold more than [`crate::MAX_CREDENTIALS`] credentials.
    TooManyCredentials,
    /// An identity record does not follow its predecessor (seq, prev_hash, identity, keys host).
    BrokenRecordChain(&'static str),
    /// A registration without `possession`, an `AddPasskey` without `co_signature`, or a
    /// `co_signature` on any other kind. (A possession or co-signature assertion that is present but
    /// wrong is refused by the clientDataJSON, authenticatorData or signature refusal for what is wrong with it.)
    ProofOfPossession(&'static str),
    /// The registration names another purpose: `recovers` must be `None` for a first
    /// registration and `Some(identity)` inside that identity's recovery.
    RegistrationPurpose,
    /// The box could not complete the check (no randomness, hashing failed).
    Internal(&'static str),
}

impl Refusal {
    /// The short name of the rule this refusal enforces.
    pub fn rule(&self) -> &'static str {
        use Refusal::*;
        match self {
            Malformed(_) | UnsupportedVersion => "encoding",
            KeysHostNotServed => "keys-host",
            WrongCeremonyType | ChallengeMismatch | WrongOrigin | CrossOrigin => "client-data",
            ChallengeUnknownOrExpired => "challenge",
            ChallengeNotFromPb => "first-registration-at-pb",
            ChallengeWrongKind => "challenge-kind",
            RecoveryInFlight => "recovery-at-pb",
            RecoveryNotForIdentity => "recovery-at-pb",
            RpIdHashMismatch | UserNotPresent | UserNotVerified | InvalidBackupFlags => {
                "authenticator-data"
            }
            AttestedCredentialData | CredentialIdMismatch => "attested-credential",
            UnsupportedAttestation => "attestation-format",
            UnsupportedKey | IdentityExists => "registration-key",
            UnknownIdentity | KeysHostMismatch => "identity-record",
            UnknownCredential => "credential",
            BadSignature => "signature",
            StatementTime => "statement-time",
            NonceReused | ReplayCheckUnavailable => "replay",
            NotAllowed(_) => "statement-allowed",
            RecoveryCodeMismatch => "recovery-code",
            LastCredential | DuplicateCredential | TooManyCredentials => "credential-set",
            BrokenRecordChain(_) => "record-chain",
            ProofOfPossession(_) => "proof-of-possession",
            RegistrationPurpose => "registration-purpose",
            Internal(_) => "internal",
        }
    }

    /// Contract form: `Ok` = a decided refusal (HTTP 200, `outcome: refused`); `Err` = an API error
    /// (400 for unsupported versions, 503 when the ledger cannot answer the replay check).
    pub fn to_api(&self) -> Result<StatementRefusal, ApiErrorCode> {
        use Refusal::*;
        let detail = |d: &str| StatementRefusal::Malformed {
            detail: d.to_string(),
        };
        Ok(match self {
            Malformed(d) => detail(d),
            UnsupportedVersion => return Err(ApiErrorCode::UnsupportedVersion),
            KeysHostNotServed | KeysHostMismatch => StatementRefusal::KeysHostMismatch,
            WrongCeremonyType => StatementRefusal::BadClientData,
            ChallengeMismatch => StatementRefusal::ChallengeMismatch,
            ChallengeUnknownOrExpired => StatementRefusal::ChallengeExpired,
            ChallengeNotFromPb => StatementRefusal::ChallengeMismatch,
            ChallengeWrongKind => StatementRefusal::ChallengeMismatch,
            RecoveryInFlight => return Err(ApiErrorCode::RecoveryInFlight),
            RecoveryNotForIdentity => StatementRefusal::ChallengeMismatch,
            WrongOrigin | CrossOrigin => StatementRefusal::OriginMismatch,
            RpIdHashMismatch => StatementRefusal::RpIdMismatch,
            UserNotPresent | UserNotVerified => StatementRefusal::UserNotPresentOrVerified,
            InvalidBackupFlags => detail("backup flags"),
            AttestedCredentialData => detail("attested credential data"),
            CredentialIdMismatch => detail("credential id"),
            UnsupportedAttestation => detail("attestation format must be none"),
            UnsupportedKey => StatementRefusal::UnsupportedAlgorithm,
            IdentityExists => StatementRefusal::RegistrationExists,
            UnknownIdentity => StatementRefusal::UnknownIdentity,
            UnknownCredential => StatementRefusal::UnknownCredential,
            BadSignature => StatementRefusal::BadSignature,
            StatementTime => StatementRefusal::StatementExpired,
            NonceReused => StatementRefusal::NonceReused,
            ReplayCheckUnavailable => return Err(ApiErrorCode::LedgerUnavailable),
            NotAllowed(_) | LastCredential | DuplicateCredential | TooManyCredentials => {
                StatementRefusal::NotAllowedForIdentity
            }
            RecoveryCodeMismatch => StatementRefusal::BadRecoveryCode,
            ProofOfPossession(d) => detail(d),
            RegistrationPurpose => detail("registration names another identity"),
            BrokenRecordChain(_) | Internal(_) => StatementRefusal::Internal,
        })
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Malformed(what) => write!(f, "{}: malformed {what}", self.rule()),
            Refusal::NotAllowed(why) => write!(f, "{}: not allowed: {why}", self.rule()),
            Refusal::BrokenRecordChain(why) => {
                write!(f, "{}: broken identity record chain: {why}", self.rule())
            }
            other => write!(f, "{}: {other:?}", other.rule()),
        }
    }
}

impl std::error::Error for Refusal {}
