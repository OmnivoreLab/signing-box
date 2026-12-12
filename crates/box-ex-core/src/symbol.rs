//! Category-qualified instruments (FORMATS §57.4): `<category>:<native symbol>`, e.g. `linear:BTCUSDT`,
//! `spot:BTC-USDT`, `future:BTC-PERPETUAL`. Each adapter lists the categories it supports; any other is
//! `Malformed`. Native symbols are ASCII letters, digits, `-` and `_` only: none of the five exchanges
//! uses anything else, and `.` or `/` could turn a symbol placed in a URL path into another endpoint.

use crate::error::{malformed, AdapterError};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Instrument {
    pub category: String,
    /// The symbol exactly as the exchange names it.
    pub native: String,
}

impl Instrument {
    pub fn parse(symbol: &str, categories: &[&str]) -> Result<Instrument, AdapterError> {
        let (category, native) = symbol.split_once(':').ok_or_else(|| {
            malformed(format!(
                "symbol {symbol:?} is not <category>:<native symbol>"
            ))
        })?;
        if !categories.contains(&category) {
            return Err(malformed(format!(
                "category {category:?} is not supported here (supported: {})",
                categories.join(", ")
            )));
        }
        let ok = !native.is_empty()
            && native.len() <= 64
            && native
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return Err(malformed(format!("native symbol {native:?} is not valid")));
        }
        Ok(Instrument {
            category: category.to_string(),
            native: native.to_string(),
        })
    }

    pub fn qualified(&self) -> String {
        format!("{}:{}", self.category, self.native)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FORMATS §57.4: category-qualified symbols; unknown categories and bare symbols are Malformed.
    #[test]
    fn parses_category_qualified_symbols() {
        let cats = ["spot", "linear"];
        let i = Instrument::parse("linear:BTCUSDT", &cats).unwrap();
        assert_eq!(
            (i.category.as_str(), i.native.as_str()),
            ("linear", "BTCUSDT")
        );
        assert_eq!(i.qualified(), "linear:BTCUSDT");
        for bad in [
            "BTCUSDT",
            "inverse:BTCUSD",
            "linear:",
            "linear:BTC USDT",
            ":BTCUSDT",
        ] {
            assert!(
                matches!(
                    Instrument::parse(bad, &cats),
                    Err(AdapterError::Malformed(_))
                ),
                "{bad}"
            );
        }
    }

    /// FORMATS §57.4: the documented native forms round-trip; the native part is at most 64 bytes; a
    /// second colon, a category in another case, and URL-significant or non-ASCII characters are
    /// Malformed (the native symbol ends up in exchange URLs and query strings).
    #[test]
    fn native_symbol_shapes() {
        let cats = ["spot", "linear", "usdm", "swap", "future", "option"];
        for ok in [
            "spot:BTC-USDT",
            "usdm:BTCUSDT",
            "usdm:BTCUSDT_241227",
            "swap:BTC-USDT-SWAP",
            "future:BTC-PERPETUAL",
            "future:BTC_USDC-PERPETUAL",
            "option:BTC-27DEC24-100000-C",
        ] {
            assert_eq!(Instrument::parse(ok, &cats).unwrap().qualified(), ok);
        }
        let at_limit = format!("spot:{}", "A".repeat(64));
        assert_eq!(
            Instrument::parse(&at_limit, &cats).unwrap().native.len(),
            64
        );
        let over = format!("spot:{}", "A".repeat(65));
        assert!(Instrument::parse(&over, &cats).is_err());
        for bad in [
            "linear:BTC:USDT",
            "LINEAR:BTCUSDT",
            " linear:BTCUSDT",
            "linear :BTCUSDT",
            "linear:BTCUSDT?category=spot",
            "linear:BTC&USDT",
            "linear:BTC#USDT",
            "linear:BTC%2FUSDT",
            "linear:BTC+USDT",
            "linear:BTC=USDT",
            "linear:BTC\"USDT",
            "linear:BTC\\USDT",
            "linear:BTCUSDT\n",
            "linear:BTC\tUSDT",
            "linear:BTC\u{dc}SDT",
            "linear:..",
            "linear:.",
            "linear:../../api/v5/asset",
            "linear:BTC/USDT",
            "linear:BTC.USDT",
            ":",
            "",
        ] {
            assert!(
                matches!(
                    Instrument::parse(bad, &cats),
                    Err(AdapterError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
        assert!(
            Instrument::parse("spot:BTCUSDT", &[]).is_err(),
            "no categories"
        );
    }
}
