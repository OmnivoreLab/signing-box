//! The exchange client order id (FORMATS §23.4): derived from PB's request id, a lowercase canonical
//! UUID (FORMATS §40.2). Most exchanges get its 32 hex digits without dashes; Coinbase gets the
//! canonical UUID itself.

use crate::error::{malformed, AdapterError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientIdForm {
    /// 32 lowercase hex digits (Bybit orderLinkId, OKX clOrdId, Binance newClientOrderId, Deribit label).
    Hex32,
    /// The canonical 8-4-4-4-12 UUID (Coinbase client_order_id).
    CanonicalUuid,
}

/// Validates the request id and derives the client order id in the exchange's form.
pub fn client_order_id(request_id: &str, form: ClientIdForm) -> Result<String, AdapterError> {
    let b = request_id.as_bytes();
    let canonical = b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        });
    if !canonical {
        return Err(malformed(format!(
            "request id {request_id:?} is not a lowercase canonical UUID"
        )));
    }
    Ok(match form {
        ClientIdForm::Hex32 => request_id.replace('-', ""),
        ClientIdForm::CanonicalUuid => request_id.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FORMATS §23.4: 32 hex digits, or the canonical UUID on Coinbase; anything else is Malformed.
    #[test]
    fn derives_the_client_order_id() {
        let id = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        assert_eq!(
            client_order_id(id, ClientIdForm::Hex32).unwrap(),
            "0190a1b2c3d47e5f8a9b0c1d2e3f4a5b"
        );
        assert_eq!(
            client_order_id(id, ClientIdForm::CanonicalUuid).unwrap(),
            id
        );
        for bad in [
            "0190A1B2-C3D4-7E5F-8A9B-0C1D2E3F4A5B",
            "0190a1b2c3d47e5f8a9b0c1d2e3f4a5b",
            "x",
            "",
        ] {
            assert!(client_order_id(bad, ClientIdForm::Hex32).is_err(), "{bad}");
        }
    }

    /// FORMATS §23.4 / §40.2: near-misses of the lowercase canonical UUID are Malformed in both forms
    /// (one uppercase digit, a moved or extra dash, a non-hex digit, wrong length, wrappers, whitespace,
    /// a non-ASCII byte at a hex position).
    #[test]
    fn refuses_near_miss_request_ids_in_both_forms() {
        let bad = [
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5B",
            "0190A1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "0190a1b-2c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "0190a1b2c-3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "0190a1b2-c3d4-7e5f-8a9b0-c1d2e3f4a5b",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a-b",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5g",
            "0190a1b2_c3d4_7e5f_8a9b_0c1d2e3f4a5b",
            "000000000000000000000000000000000000",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b0",
            "{0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b}",
            "urn:uuid:0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            " 0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\n",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a\u{e9}", // 36 bytes, the last two non-ASCII
        ];
        for b in bad {
            for form in [ClientIdForm::Hex32, ClientIdForm::CanonicalUuid] {
                assert!(
                    matches!(client_order_id(b, form), Err(AdapterError::Malformed(_))),
                    "{b:?} {form:?}"
                );
            }
        }
        let hex =
            client_order_id("ffffffff-0000-7abc-9def-0123456789ab", ClientIdForm::Hex32).unwrap();
        assert_eq!(hex, "ffffffff00007abc9def0123456789ab");
        assert!(hex.len() == 32 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    }
}
