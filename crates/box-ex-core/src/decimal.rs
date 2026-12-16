//! Exact decimal arithmetic (FORMATS §56: anything that would round is an error, never rounded).
//! The one deliberate rounding is the band-edge limit price onto the exchange's tick, always *inside*
//! the band (buy down, sell up; FORMATS §57.5), and the result is checked to be on the tick and on the
//! right side of the edge.

use crate::error::{malformed, AdapterError};
use rust_decimal::Decimal as D;

/// A decimal in the contract form (`pb_formats::Decimal::is_valid`), exactly.
pub fn parse(d: &pb_formats::Decimal) -> Result<D, AdapterError> {
    if !d.is_valid() {
        return Err(malformed(format!("{:?} is not a plain decimal", d.0)));
    }
    D::from_str_exact(&d.0).map_err(|_| malformed(format!("{:?} is not an exact decimal", d.0)))
}

/// A decimal string in the contract form (also used for exchange answers).
pub fn parse_str(s: &str) -> Result<D, AdapterError> {
    parse(&pb_formats::Decimal(s.to_string()))
}

/// A positive decimal (quantities, prices).
pub fn positive(d: &pb_formats::Decimal, what: &str) -> Result<D, AdapterError> {
    let v = parse(d)?;
    if v <= D::ZERO {
        return Err(malformed(format!("{what} must be positive, got {}", d.0)));
    }
    Ok(v)
}

/// A positive decimal from an exchange answer (tick, lot step, prices).
pub fn positive_str(s: &str, what: &str) -> Result<D, AdapterError> {
    positive(&pb_formats::Decimal(s.to_string()), what)
}

/// The contract form: plain digits, no exponent, no trailing zeros.
pub fn to_pb(d: D) -> pb_formats::Decimal {
    pb_formats::Decimal(plain(d))
}

/// Plain decimal string for exchange requests (no exponent, trailing zeros removed).
pub fn plain(d: D) -> String {
    d.normalize().to_string()
}

/// a × b, refused unless the product is exact. rust_decimal rescales (rounds) a product whose digits
/// do not fit its 96-bit mantissa, so a product with fewer decimal places than its factors together is
/// refused.
pub fn mul_exact(a: D, b: D) -> Result<D, AdapterError> {
    let scale = a.scale() + b.scale();
    if scale > 28 {
        return Err(malformed(format!("{a} × {b} would need rounding")));
    }
    let r = a
        .checked_mul(b)
        .ok_or_else(|| malformed(format!("{a} × {b} overflows")))?;
    if !r.is_zero() && r.scale() != scale {
        return Err(malformed(format!("{a} × {b} would need rounding")));
    }
    Ok(r)
}

/// The band's edge (FORMATS §35.5): reference × (1 + band) for the upper one (`buy`), reference × (1 − band) for the
/// lower one, exactly. A band of 100 % or more has no lower edge (refused); its upper edge is as good as any.
pub fn band_edge(reference: D, band_bps: u32, buy: bool) -> Result<D, AdapterError> {
    if reference <= D::ZERO {
        return Err(malformed("reference price must be positive"));
    }
    if !buy && band_bps >= 10_000 {
        return Err(malformed(format!(
            "band of {band_bps} bps leaves no sell price"
        )));
    }
    let factor = if buy {
        10_000 + u64::from(band_bps)
    } else {
        10_000 - u64::from(band_bps)
    };
    let mut x = mul_exact(reference, D::from(factor))?;
    let scale = x.scale() + 4;
    if scale > 28 {
        return Err(malformed("band edge would need rounding"));
    }
    x.set_scale(scale)
        .map_err(|_| malformed("band edge would need rounding"))?;
    Ok(x)
}

/// The band-edge price moved onto the tick, inside the band: buys round down, sells round up. The
/// result is checked: positive, on the tick, on the inner side of the edge and less than a tick away.
pub fn round_into_band(edge: D, tick: D, buy: bool) -> Result<D, AdapterError> {
    if tick <= D::ZERO {
        return Err(malformed("tick size must be positive"));
    }
    if edge <= D::ZERO {
        return Err(malformed("band edge must be positive"));
    }
    let inexact = || {
        malformed(format!(
            "band edge {edge} cannot be put on the tick {tick} exactly"
        ))
    };
    let rem = edge.checked_rem(tick).ok_or_else(inexact)?;
    let p = if rem.is_zero() {
        edge
    } else if buy {
        edge.checked_sub(rem).ok_or_else(inexact)?
    } else {
        edge.checked_sub(rem)
            .and_then(|x| x.checked_add(tick))
            .ok_or_else(inexact)?
    };
    if p <= D::ZERO {
        return Err(malformed(format!(
            "band edge {edge} is below one tick ({tick})"
        )));
    }
    let gap = if buy {
        edge.checked_sub(p)
    } else {
        p.checked_sub(edge)
    }
    .ok_or_else(inexact)?;
    if !on_tick(p, tick) || gap < D::ZERO || gap >= tick {
        return Err(inexact());
    }
    Ok(p)
}

/// Is `price` on the tick grid?
pub fn on_tick(price: D, tick: D) -> bool {
    tick > D::ZERO && price.checked_rem(tick).is_some_and(|r| r.is_zero())
}

/// The quantity must already be a multiple of the lot step and at least the minimum: it is never
/// changed (FORMATS §57.5). Rules that are not positive are refused (fail closed).
pub fn check_lot(qty: D, step: D, min: D) -> Result<(), AdapterError> {
    if step <= D::ZERO || min <= D::ZERO {
        return Err(malformed(format!(
            "instrument rules invalid: lot step {step}, minimum {min}"
        )));
    }
    if !qty.checked_rem(step).is_some_and(|r| r.is_zero()) {
        return Err(malformed(format!(
            "quantity {qty} is not a multiple of the lot step {step}"
        )));
    }
    if qty < min {
        return Err(malformed(format!(
            "quantity {qty} is below the minimum {min}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> D {
        parse_str(s).unwrap()
    }

    /// FORMATS §35.5: the band edge is exact (spec-tests' numbers: 64 000 ± 150 bps).
    #[test]
    fn band_edge_is_exact() {
        assert_eq!(band_edge(d("64000"), 150, true).unwrap(), d("64960"));
        assert_eq!(band_edge(d("64000"), 150, false).unwrap(), d("63040"));
        assert_eq!(band_edge(d("0.123"), 1, true).unwrap(), d("0.1230123"));
        assert!(band_edge(d("1"), 10_000, false).is_err());
        assert!(band_edge(d("0"), 10, true).is_err());
    }

    /// FORMATS §57.5: rounding stays inside the band (buy down, sell up), on the tick.
    #[test]
    fn rounding_stays_inside_the_band() {
        assert_eq!(
            round_into_band(d("64960.37"), d("0.5"), true).unwrap(),
            d("64960")
        );
        assert_eq!(
            round_into_band(d("63040.37"), d("0.5"), false).unwrap(),
            d("63040.5")
        );
        assert_eq!(
            round_into_band(d("64960"), d("0.1"), true).unwrap(),
            d("64960")
        );
        assert!(
            round_into_band(d("0.4"), d("0.5"), true).is_err(),
            "below one tick"
        );
        assert!(on_tick(d("64960.5"), d("0.5")) && !on_tick(d("64960.3"), d("0.5")));
    }

    /// FORMATS §56 / §57.5: quantities are never changed; off-lot or below-minimum is Malformed.
    #[test]
    fn lots_are_checked_not_adjusted() {
        assert!(check_lot(d("0.003"), d("0.001"), d("0.001")).is_ok());
        assert!(matches!(
            check_lot(d("0.0035"), d("0.001"), d("0.001")),
            Err(AdapterError::Malformed(_))
        ));
        assert!(matches!(
            check_lot(d("0.0005"), d("0.0001"), d("0.001")),
            Err(AdapterError::Malformed(_))
        ));
    }

    /// FORMATS §56: products that would round are refused, not rounded.
    #[test]
    fn multiplication_is_exact_or_refused() {
        assert_eq!(mul_exact(d("0.001"), d("64960")).unwrap(), d("64.96"));
        let tiny = d("0.00000000000000000000000001"); // scale 26
        assert!(mul_exact(tiny, d("0.001")).is_err());
        assert_eq!(plain(d("64.9600")), "64.96");
        assert!(parse_str("1e3").is_err() && parse_str("").is_err() && parse_str("1,5").is_err());
    }

    fn is_malformed<T: std::fmt::Debug>(r: Result<T, AdapterError>) -> bool {
        matches!(r, Err(AdapterError::Malformed(_)))
    }

    /// FORMATS §35.5 at the limits of the band setting: 0 bps is the reference itself, 9 999 bps the
    /// smallest lower edge; from 10 000 bps on there is no lower edge (refused), while the upper one is still exact, up
    /// to the largest band a rule book can carry (`10_000 + bps` must not overflow).
    #[test]
    fn band_edge_at_the_band_limits() {
        let r = d("64000");
        assert_eq!(band_edge(r, 0, true).unwrap(), r);
        assert_eq!(band_edge(r, 0, false).unwrap(), r);
        assert_eq!(band_edge(r, 9_999, false).unwrap(), d("6.4"));
        assert_eq!(band_edge(r, 9_999, true).unwrap(), d("127993.6"));
        for (bps, upper) in [
            (10_000, "128000"),
            (10_001, "128006.4"),
            (999_999, "6463993.6"),
            (u32::MAX, "27487854688"),
        ] {
            assert!(is_malformed(band_edge(r, bps, false)), "lower {bps}");
            assert_eq!(band_edge(r, bps, true).unwrap(), d(upper), "upper {bps}");
        }
        assert!(is_malformed(band_edge(d("-64000"), 150, true)));
        assert!(is_malformed(band_edge(d("-64000"), 150, false)));
    }

    /// The edge keeps every digit of a high-scale reference up to 28 places; one that would need more
    /// is refused, never rounded (FORMATS §56).
    #[test]
    fn band_edge_with_a_high_scale_reference() {
        assert_eq!(
            band_edge(d("64000.123456789"), 150, true).unwrap(),
            d("64960.125308640835")
        );
        assert_eq!(
            band_edge(d("64000.123456789"), 150, false).unwrap(),
            d("63040.121604937165")
        );
        let scale24 = D::new(1, 24); // the edge needs scale 28
        assert_eq!(band_edge(scale24, 150, true).unwrap(), D::new(1015, 27));
        assert_eq!(band_edge(scale24, 150, false).unwrap(), D::new(985, 27));
        let scale25 = D::new(1, 25); // the edge would need scale 29
        assert!(is_malformed(band_edge(scale25, 150, true)));
        assert!(
            is_malformed(band_edge(D::MAX, 150, true)),
            "mantissa overflow"
        );
    }

    /// Property over a grid: buy edge ≥ reference ≥ sell edge, and each edge is exactly
    /// reference × bps / 10 000 away from the reference.
    #[test]
    fn band_edge_is_exact_over_a_grid() {
        let refs = [
            "64000",
            "0.123",
            "1",
            "0.00000001",
            "123456789.123456789",
            "3.14159265358979",
        ];
        for r in refs.map(d) {
            for bps in [0u32, 1, 7, 150, 2_500, 9_999] {
                let buy = band_edge(r, bps, true).unwrap();
                let sell = band_edge(r, bps, false).unwrap();
                let moved = r * D::from(bps);
                assert!(sell <= r && r <= buy, "{r} {bps}");
                assert_eq!((buy - r) * D::from(10_000), moved, "buy {r} {bps}");
                assert_eq!((r - sell) * D::from(10_000), moved, "sell {r} {bps}");
            }
        }
    }

    /// FORMATS §57.5 as a property: the rounded price is on the tick and inside the band, less than one
    /// tick from the edge (buy at or below it, sell at or above it); an edge already on the tick is kept.
    /// Covers ticks larger than the price and very small ticks.
    #[test]
    fn rounding_into_the_band_over_a_grid() {
        let edges = [
            "64960",
            "64960.37",
            "63040.2955",
            "0.1230123",
            "1",
            "99999.99999",
            "64960.123456789",
            "0.00001234",
            "0.4",
        ];
        let ticks = [
            "0.5",
            "0.1",
            "0.01",
            "1",
            "5",
            "25",
            "100",
            "0.25",
            "0.00000001",
            "0.000000000001",
            "0.0000000000000000000000000001",
        ];
        for e in edges.map(d) {
            for t in ticks.map(d) {
                match round_into_band(e, t, true) {
                    Ok(p) => assert!(on_tick(p, t) && p <= e && e - p < t, "buy {e} on {t}: {p}"),
                    Err(err) => assert!(e < t, "buy {e} on {t} refused although ≥ one tick: {err}"),
                }
                let p = round_into_band(e, t, false).unwrap();
                assert!(on_tick(p, t) && p >= e && p - e < t, "sell {e} on {t}: {p}");
                if on_tick(e, t) {
                    assert_eq!(round_into_band(e, t, true).unwrap(), e);
                    assert_eq!(p, e);
                }
            }
        }
        // A tick larger than the price: a buy would round to zero (refused), a sell rounds up to one tick.
        assert!(is_malformed(round_into_band(d("0.4"), d("0.5"), true)));
        assert_eq!(
            round_into_band(d("0.4"), d("0.5"), false).unwrap(),
            d("0.5")
        );
        assert_eq!(
            round_into_band(d("64960.37"), d("100"), true).unwrap(),
            d("64900")
        );
        assert_eq!(
            round_into_band(d("64960.37"), d("100"), false).unwrap(),
            d("65000")
        );
        assert_eq!(
            round_into_band(d("64960.123456789"), d("0.00000001"), true).unwrap(),
            d("64960.12345678")
        );
        assert_eq!(
            round_into_band(d("64960.123456789"), d("0.00000001"), false).unwrap(),
            d("64960.12345679")
        );
        for t in ["0", "-0.5"].map(d) {
            assert!(is_malformed(round_into_band(d("64960"), t, true)), "{t}");
            assert!(is_malformed(round_into_band(d("64960"), t, false)), "{t}");
            assert!(!on_tick(d("64960"), t), "{t}");
        }
    }

    /// A band edge at or below zero is never a price. Today a negative sell edge whose remainder is
    /// negative comes back as one positive tick.
    #[test]
    fn round_into_band_refuses_non_positive_edges() {
        for e in ["0", "-0.3", "-0.7", "-1"].map(d) {
            for buy in [true, false] {
                assert!(
                    is_malformed(round_into_band(e, d("0.5"), buy)),
                    "{e} buy={buy}: {:?}",
                    round_into_band(e, d("0.5"), buy)
                );
            }
        }
    }

    /// FORMATS §57.5: exactly the minimum, integer and tiny lot steps, trailing zeros; a minimum that is
    /// not positive is refused like a non-positive step (fail closed).
    #[test]
    fn lot_check_edges() {
        assert!(check_lot(d("0.001"), d("0.001"), d("0.001")).is_ok());
        assert!(check_lot(d("123.456"), d("0.001"), d("0.001")).is_ok());
        assert!(check_lot(d("0.0030000"), d("0.0010"), d("0.001")).is_ok());
        assert!(
            is_malformed(check_lot(d("0.002"), d("0.001"), D::ZERO)),
            "min 0"
        );
        assert!(
            is_malformed(check_lot(d("0.002"), d("0.001"), d("-1"))),
            "min < 0"
        );
        assert!(is_malformed(check_lot(d("0.0021"), d("0.001"), d("0.001"))));
        assert!(check_lot(d("0.00000003"), d("0.00000001"), d("0.00000001")).is_ok());
        assert!(is_malformed(check_lot(
            d("0.000000035"),
            d("0.00000001"),
            d("0.00000001")
        )));
        assert!(check_lot(d("10"), d("5"), d("5")).is_ok());
        assert!(
            is_malformed(check_lot(d("7"), d("5"), d("5"))),
            "off an integer step"
        );
        assert!(
            is_malformed(check_lot(d("5"), d("5"), d("10"))),
            "on the step, below min"
        );
    }

    /// A lot step that is not positive cannot say a quantity is on the lot; like a non-positive tick it
    /// must refuse. Today `step > 0` gates the check, so any quantity passes (fail-open).
    #[test]
    fn a_non_positive_lot_step_is_refused() {
        for step in ["0", "-0.001"].map(d) {
            assert!(
                is_malformed(check_lot(d("0.00123"), step, d("0.001"))),
                "step {step}"
            );
        }
    }

    /// FORMATS §56: the scale limit is 28 (inclusive), and mantissa overflow is refused.
    #[test]
    fn multiplication_limits() {
        let s14 = D::new(1, 14);
        assert_eq!(mul_exact(s14, s14).unwrap(), D::new(1, 28));
        assert!(is_malformed(mul_exact(s14, D::new(1, 15))), "scale 29");
        assert!(is_malformed(mul_exact(D::MAX, D::from(2))));
        assert!(is_malformed(mul_exact(D::MAX, D::from(-2))));
        assert_eq!(mul_exact(D::MAX, D::ONE).unwrap(), D::MAX);
        assert_eq!(mul_exact(d("0.001"), d("63040.5")).unwrap(), d("63.0405"));
        assert_eq!(mul_exact(d("7"), d("10")).unwrap(), d("70"));
    }

    /// FORMATS §56: a product whose exact value needs more than 96 bits of mantissa must be refused.
    /// rust_decimal's checked_mul instead drops scale and rounds when the scale is above 0.
    #[test]
    fn products_that_lose_digits_are_refused() {
        // exact 2376844875427930127806318510.05 (30 digits); returned ...510.0 today
        assert!(mul_exact(d("7922816251426433759354395033.5"), d("0.3")).is_err());
        // a quantity on a 0.001 lot × a price on a 0.1 tick; returned rounded to 2 places today
        assert!(mul_exact(d("7922816251426433759354.395"), d("64960.5")).is_err());
        // exact edge 8041658495197830265744.7109590025 (32 digits); returned ...744.710959 today
        assert!(band_edge(d("7922816251426433759354.3950335"), 150, true).is_err());
    }

    /// Exact parsing: anything that would round or overflow is refused; signs, spaces, separators,
    /// exponents and words are refused; zero (also `-0`) is not positive.
    #[test]
    fn parsing_is_exact() {
        assert!(
            is_malformed(parse_str("0.12345678901234567890123456789")),
            "29 places"
        );
        assert!(
            is_malformed(parse_str("79228162514264337593543950336")),
            "2^96"
        );
        assert_eq!(parse_str("79228162514264337593543950335").unwrap(), D::MAX);
        assert_eq!(
            parse_str("0.0000000000000000000000000001").unwrap(),
            D::new(1, 28)
        );
        for bad in [
            "-", "--1", "1-2", "1.2.3", "+1", " 1", "1 ", "1_000", "0x10", "NaN", "inf", "1E3",
        ] {
            assert!(is_malformed(parse_str(bad)), "{bad:?}");
        }
        for z in ["0", "-0", "0.000", "-1"] {
            assert!(
                is_malformed(positive(&pb_formats::Decimal(z.into()), "qty")),
                "{z}"
            );
        }
        assert_eq!(
            plain(d("64000")),
            "64000",
            "no exponent for trailing integer zeros"
        );
        assert_eq!(plain(d("64960.000")), "64960");
        assert_eq!(plain(D::new(1, 28)), "0.0000000000000000000000000001");
    }

    /// The contract form is `^-?[0-9]+(\.[0-9]+)?$` (pb_formats::Decimal::is_valid). The adapter's
    /// parser should accept exactly that form.
    #[test]
    fn parsing_accepts_exactly_the_contract_form() {
        for s in [
            "0", "64000", "0.01", "-3.5", ".5", "5.", "-.5", "", "1e5", "1,5", "abc", "--1",
        ] {
            assert_eq!(
                parse_str(s).is_ok(),
                pb_formats::Decimal(s.into()).is_valid(),
                "{s:?}"
            );
        }
    }
}
