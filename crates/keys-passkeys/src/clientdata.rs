//! clientDataJSON checks (FORMATS 4.1 / 5.3): `type`, `challenge` and `origin` are compared
//! exactly. `crossOrigin` must be absent or `false`; `topOrigin` must be absent. Duplicate members
//! are refused. Unknown members are ignored, as WebAuthn requires.

use crate::config::KeysHost;
use crate::error::Refusal;
use serde::{Deserialize, Deserializer};

pub const TYPE_CREATE: &str = "webauthn.create";
pub const TYPE_GET: &str = "webauthn.get";

/// Present-or-absent wrapper: `null` counts as present (`Some(Value::Null)`), not as absent.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default, deserialize_with = "present")]
    cross_origin: Option<serde_json::Value>,
    #[serde(rename = "topOrigin", default, deserialize_with = "present")]
    top_origin: Option<serde_json::Value>,
}

/// Checks `client_data_json` for a ceremony of `expected_type` over `expected_challenge` (raw
/// bytes; the JSON carries them as base64url without padding) at exactly `https://<host>`.
pub fn check(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge: &[u8],
    host: &KeysHost,
) -> Result<(), Refusal> {
    check_origin(
        client_data_json,
        expected_type,
        expected_challenge,
        &host.origin(),
    )
}

/// [`check`] with the expected origin given exactly (FORMATS 71.42: a related origin's assertion).
pub(crate) fn check_origin(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge: &[u8],
    expected_origin: &str,
) -> Result<(), Refusal> {
    if client_data_json.len() > crate::MAX_CLIENT_DATA_JSON {
        return Err(Refusal::Malformed("clientDataJSON too large"));
    }
    // A JSON object only: a derived struct would also accept the positional array form.
    if client_data_json.first() != Some(&b'{') {
        return Err(Refusal::Malformed("clientDataJSON"));
    }
    // serde's derived struct visitor refuses duplicate members ("duplicate field").
    let cd: ClientData = serde_json::from_slice(client_data_json)
        .map_err(|_| Refusal::Malformed("clientDataJSON"))?;
    if cd.typ != expected_type {
        return Err(Refusal::WrongCeremonyType);
    }
    if cd.challenge != pb_formats::B64u::encode(expected_challenge).0 {
        return Err(Refusal::ChallengeMismatch);
    }
    if cd.origin != expected_origin {
        return Err(Refusal::WrongOrigin);
    }
    match cd.cross_origin {
        None | Some(serde_json::Value::Bool(false)) => {}
        Some(_) => return Err(Refusal::CrossOrigin),
    }
    if cd.top_origin.is_some() {
        return Err(Refusal::CrossOrigin);
    }
    Ok(())
}
