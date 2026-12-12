//! The one exchange adapter per boot, shared by the order path and key intake (box-ex: "build exactly one per boot
//! and share it: the never-resend guard lives in it"). keys-intake's `ExchangePort` is implemented on the adapter
//! itself, and `Arc<_>` of it can't carry a foreign trait here (orphan rule), so this newtype forwards every call.

use std::future::Future;
use std::sync::Arc;

use keys_intake::ports::{
    ExchangeError, ExchangePort, ExchangeProfile, KeyCheckRequest, PastedCheckRequest,
};
use pb_formats::keys::KeyVerification;
use pb_formats::{Exchange, KeySpec};
use zeroize::Zeroizing;

/// `Arc` handle to the order path's exchange adapter, usable as keys-intake's `ExchangePort`.
pub struct SharedExchange<X>(pub Arc<X>);

impl<X: ExchangePort> ExchangePort for SharedExchange<X> {
    fn profile(&self, exchange: Exchange) -> ExchangeProfile {
        self.0.profile(exchange)
    }
    fn key_material(
        &self,
        exchange: Exchange,
        spec: KeySpec,
        secret: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.0.key_material(exchange, spec, secret)
    }
    fn check_pasted(
        &self,
        req: &PastedCheckRequest,
        material: &[u8],
        passphrase: Option<&str>,
    ) -> impl Future<Output = Result<KeyVerification, ExchangeError>> + Send {
        self.0.check_pasted(req, material, passphrase)
    }
    fn check_key(
        &self,
        req: &KeyCheckRequest,
    ) -> impl Future<Output = Result<KeyVerification, ExchangeError>> + Send {
        self.0.check_key(req)
    }
}
