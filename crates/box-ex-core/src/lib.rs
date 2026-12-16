//! box-ex-core — the shared contract of the box's exchange adapters (FORMATS §23, §35.5, §52, §55–57).
//!
//! The adapters are the box gate: they build the exact exchange request, sign it (KMS, or for a
//! pasted secret that is being verified before any key exists, the plaintext in enclave memory),
//! send it through a port and parse the answer. No ledger, no business logic, no transport:
//! - [`ports::KmsSigner`]: KMS `Sign` / `GenerateMac`; every call yields a [`ports::KmsReceipt`] that
//!   the caller records (box-main for orders, keys-intake for key checks; FORMATS §57.1).
//! - [`ports::ExchangeHttp`]: one HTTPS request, implemented by box-main over box-transport
//!   (FORMATS §57.3). Its error says whether the bytes may have left (`MaybeSent`) or not (`NotSent`).
//! - [`ports::SigningKey::Plaintext`]: the pasted-secret check of FORMATS §52.2.
//!
//! Instruments are category-qualified: `<category>:<native symbol>` (FORMATS §57.4). Amounts are exact
//! decimals; anything that would need rounding is an error, except the band-edge limit price, which is
//! rounded *inside* the band onto the exchange's tick (FORMATS §57.5). Quantities are never changed.

pub mod adapter;
pub mod client_id;
pub mod clock;
pub mod decimal;
pub mod error;
pub mod host;
pub mod ports;
pub mod rules_cache;
pub mod symbol;

pub use adapter::{
    check_exchange_order_id, counted_notional, plan_cancel, ContractKind, ExchangeAdapter, Fill,
    InstrumentRules, LeverageMode, OrderPlan, OrderState, OrderStatus, OrderTerms, Prepared, Sent,
};
pub use clock::{request_time_ms, Clock, FnClock, NoClock, TRUSTED_SLACK_MS};
pub use error::AdapterError;
pub use ports::{
    new_client_nonce, Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind,
    KmsError, KmsReceipt, KmsSigner, MacAlg, PlainKey, SignAlg, SigningKey,
};
pub use rules_cache::RulesCache;
pub use rust_decimal::Decimal as Amount;
pub use symbol::Instrument;
