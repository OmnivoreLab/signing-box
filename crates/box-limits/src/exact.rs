//! Exact decimal arithmetic (FORMATS §56.1): every operation either gives the exact result or
//! refuses the order with `Malformed`. No rounding rule exists to keep aligned across crates.

use pb_formats::order::RefusalReason;
use rust_decimal::Decimal as D;

pub(crate) fn malformed(detail: impl Into<String>) -> RefusalReason {
    RefusalReason::Malformed {
        detail: detail.into(),
    }
}

/// Parse a contract `Decimal` exactly (no rounding, no exponent, no float).
pub fn parse(field: &str, d: &pb_formats::Decimal) -> Result<D, RefusalReason> {
    if !d.is_valid() {
        return Err(malformed(format!("{field} is not a decimal")));
    }
    D::from_str_exact(&d.0).map_err(|_| malformed(format!("{field} cannot be represented exactly")))
}

/// Render as a contract `Decimal` (normalised: no trailing zeros, "0" for zero).
pub fn render(d: D) -> pb_formats::Decimal {
    pb_formats::Decimal(d.normalize().to_string())
}

/// a × b, exact: refused if the product would need more than 28 decimal places or overflow.
pub fn mul(a: D, b: D) -> Result<D, RefusalReason> {
    // Trailing zeros carry no value: drop them so an exact product is not refused for scale.
    let (a, b) = (a.normalize(), b.normalize());
    let scale = a.scale() + b.scale();
    match a.checked_mul(b) {
        Some(p) if scale <= 28 && p.scale() == scale => Ok(p),
        // rust_decimal rescales (rounds) silently when the mantissa or scale overflows; a true zero
        // product is exact whatever the scales.
        Some(p) if a.is_zero() || b.is_zero() => Ok(p),
        _ => Err(malformed("multiplication would round or overflow")),
    }
}

/// a + b, exact.
pub fn add(a: D, b: D) -> Result<D, RefusalReason> {
    // A zero operand is exact (rust_decimal may keep the other operand's scale).
    if a.is_zero() {
        return Ok(b);
    }
    if b.is_zero() {
        return Ok(a);
    }
    let scale = a.scale().max(b.scale());
    match a.checked_add(b) {
        // A sum only rounds when its mantissa overflows (a huge magnitude), so a zero sum is exact.
        Some(s) if s.scale() == scale || s.is_zero() => Ok(s),
        _ => Err(malformed("addition would round or overflow")),
    }
}

/// a − b, exact.
pub fn sub(a: D, b: D) -> Result<D, RefusalReason> {
    add(a, -b)
}

/// The largest multiple of `step` ≤ `x` (x, step > 0), exact.
pub fn floor_to(x: D, step: D) -> Result<D, RefusalReason> {
    if step <= D::ZERO {
        return Err(malformed("tick must be positive"));
    }
    // checked_rem truncates toward zero: only defined here for positive prices.
    if x <= D::ZERO {
        return Err(malformed("price must be positive"));
    }
    let r = x
        .checked_rem(step)
        .ok_or_else(|| malformed("tick remainder"))?;
    sub(x, r)
}

/// The smallest multiple of `step` ≥ `x` (x, step > 0), exact.
pub fn ceil_to(x: D, step: D) -> Result<D, RefusalReason> {
    let f = floor_to(x, step)?;
    if f == x {
        Ok(f)
    } else {
        add(f, step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> D {
        D::from_str_exact(s).unwrap()
    }

    #[test]
    fn exact_operations_and_refusals() {
        // FORMATS §56.1: exact or refused
        assert_eq!(mul(d("0.78125"), d("64000")).unwrap(), d("50000"));
        assert_eq!(add(d("0.1"), d("0.2")).unwrap(), d("0.3"));
        assert!(
            mul(d("0.00000000000001"), d("0.000000000000001")).is_err(),
            "29 decimal places"
        );
        assert!(mul(D::MAX, d("2")).is_err(), "overflow");
        assert!(add(D::MAX, d("1")).is_err());
        assert!(parse("qty", &pb_formats::Decimal("1e5".into())).is_err());
        assert!(
            parse(
                "qty",
                &pb_formats::Decimal("0.00000000000000000000000000001".into())
            )
            .is_err(),
            "29 dp cannot parse exactly"
        );
        assert_eq!(floor_to(d("64960.37"), d("0.5")).unwrap(), d("64960"));
        assert_eq!(ceil_to(d("63039.62"), d("0.5")).unwrap(), d("63040"));
        assert_eq!(ceil_to(d("63040"), d("0.5")).unwrap(), d("63040"));
        assert_eq!(add(d("1.5"), d("-1.5")).unwrap(), D::ZERO);
        assert_eq!(sub(d("63040"), d("0.0")).unwrap(), d("63040"));
        assert!(
            add(d("79228162514264337593543950335"), d("0.5")).is_err(),
            "would round"
        );
        assert_eq!(
            mul(d("0"), d("0.0000000000000000000000000001")).unwrap(),
            D::ZERO,
            "a true zero is exact"
        );
    }
}
