//! Ports to the system under test.
//!
//! The tests are written once, against these ports. Each port is wired to the real component as it
//! lands on `integration` (an in-process adapter for a crate, or the box's HTTP API in the shared local
//! stack). Until then it calls [`pending`], so the test fails with `PENDING(<blocker>)` and
//! COVERAGE.md reports it as pending, not as a real failure.

pub mod attestation;
pub mod exchange;
pub mod ledger_port;
pub mod limits;
pub mod release_log;

use pb_formats::api::{RegistrationOutcome, RuleBookOutcome, StatementOutcome, StatementRefusal};

// The box client and the PENDING convention are shared with tests/e2e (pb-test-client).
pub use pb_test_client::sut::{box_https, boxapi, pending, stack_enabled};

/// Common view of the three outcome types that carry a `StatementRefusal`.
pub trait Outcome: std::fmt::Debug {
    fn refusal(&self) -> Option<&StatementRefusal>;
    fn is_accepted(&self) -> bool {
        self.refusal().is_none()
    }
}

impl Outcome for StatementOutcome {
    fn refusal(&self) -> Option<&StatementRefusal> {
        match self {
            StatementOutcome::Refused { refusal } => Some(refusal),
            StatementOutcome::Accepted { .. } => None,
        }
    }
}

impl Outcome for RegistrationOutcome {
    fn refusal(&self) -> Option<&StatementRefusal> {
        match self {
            RegistrationOutcome::Refused { refusal } => Some(refusal),
            RegistrationOutcome::Accepted { .. } => None,
        }
    }
}

impl Outcome for RuleBookOutcome {
    fn refusal(&self) -> Option<&StatementRefusal> {
        match self {
            RuleBookOutcome::Refused { refusal } => Some(refusal),
            RuleBookOutcome::Accepted { .. } => None,
        }
    }
}

/// `assert_refused!(outcome, StatementRefusal::OriginMismatch)`: the outcome is a refusal matching the pattern.
#[macro_export]
macro_rules! assert_refused {
    ($outcome:expr, $pat:pat $(,)?) => {{
        let o = &$outcome;
        match $crate::sut::Outcome::refusal(o) {
            Some(r) if matches!(r, $pat) => {}
            _ => panic!("expected refusal `{}`, got {:?}", stringify!($pat), o),
        }
    }};
    ($outcome:expr, $pat:pat, $($ctx:tt)+) => {{
        let o = &$outcome;
        match $crate::sut::Outcome::refusal(o) {
            Some(r) if matches!(r, $pat) => {}
            _ => panic!("expected refusal `{}`, got {:?} ({})", stringify!($pat), o, format!($($ctx)+)),
        }
    }};
}

/// The outcome is accepted.
#[macro_export]
macro_rules! assert_accepted {
    ($outcome:expr $(, $($ctx:tt)+)?) => {{
        let o = &$outcome;
        if !$crate::sut::Outcome::is_accepted(o) {
            panic!("expected acceptance, got {:?} {}", o, String::new() $(+ &format!($($ctx)+))?);
        }
    }};
}
