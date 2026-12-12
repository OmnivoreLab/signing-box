//! PB-side test client, with no box crates: deterministic fixtures (passkeys, CBOR, recovery codes,
//! rule books), the box's HTTP API over TLS 1.3 / X25519MLKEM768 (`sut::boxapi`, `sut::box_https`) and
//! the mock exchange's admin API (`stack::mock_exchange`). Shared by tests/spec (pb-spec-tests) and
//! tests/e2e. `no_box_crates` keeps it free of box-* and keys-* dependencies.

pub mod fixtures;
pub mod http;
pub mod stack;
pub mod sut;

#[cfg(test)]
mod tests {
    /// This crate must link without any box-side crate:no dependency named box-* or keys-*.
    #[test]
    fn no_box_crates() {
        let toml = include_str!("../Cargo.toml");
        let bad: Vec<&str> = toml
            .lines()
            .map(str::trim)
            .filter(|l| {
                l.starts_with("box-")
                    || l.starts_with("keys-")
                    || l.contains("crates/box-")
                    || l.contains("crates/keys-")
            })
            .collect();
        assert!(
            bad.is_empty(),
            "pb-test-client must not depend on box/keys crates: {bad:?}"
        );
    }
}
