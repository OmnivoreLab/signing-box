//! The box as PB reaches it, plus the PENDING convention the spec gate reads.

pub mod box_https;
pub mod boxapi;

/// Marks a test as waiting on `blocker` (another session's work or the stack): the spec gate reports it
/// PENDING(blocker) instead of failing.
#[track_caller]
pub fn pending(blocker: &str, what: &str) -> ! {
    panic!("PENDING({blocker}): {what}")
}

/// Stack tests run only with `PB_SPEC_STACK=1` (spec-test.sh --stack).
pub fn stack_enabled() -> bool {
    std::env::var("PB_SPEC_STACK").is_ok_and(|v| v == "1")
}
