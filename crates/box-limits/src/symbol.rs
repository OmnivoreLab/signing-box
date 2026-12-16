//! Order symbols name their category (FORMATS §57.4): `<category>:<native symbol>`. The supported
//! categories are listed per exchange (§61.7); anything else is `Malformed`.

use crate::exact::malformed;
use pb_formats::order::RefusalReason;
use pb_formats::Exchange;

/// Longest native symbol accepted.
pub const MAX_NATIVE_LEN: usize = 64;

/// The supported categories of each exchange (FORMATS §61.7).
pub fn supported_categories(exchange: Exchange) -> &'static [&'static str] {
    match exchange {
        Exchange::Bybit => &["spot", "linear", "inverse", "option"],
        Exchange::Deribit => &["future", "option"],
        Exchange::Okx => &["spot", "swap", "future", "option"],
        Exchange::Binance => &["spot", "usdm"],
        Exchange::Coinbase => &["spot"],
    }
}

/// Split and check `symbol` for `exchange`: (category, native symbol).
pub fn parse(exchange: Exchange, symbol: &str) -> Result<(&str, &str), RefusalReason> {
    let (category, native) = symbol
        .split_once(':')
        .ok_or_else(|| malformed("symbol must be <category>:<native symbol>"))?;
    // Exchange symbols are short and plain; nothing that could change an adapter's query or path.
    if native.is_empty()
        || native.len() > MAX_NATIVE_LEN
        || !native
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(malformed("bad native symbol"));
    }
    if !supported_categories(exchange).contains(&category) {
        return Err(malformed(format!(
            "category {category} is not supported on this exchange"
        )));
    }
    Ok((category, native))
}
