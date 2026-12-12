//! The route table of pb-formats `api.rs` (contracts-v0.2), split by surface: keys-host routes exist only on the
//! browser listener, the order API only on the mutual-TLS listener.

use pb_formats::Hash32;

/// Which listener a request arrived on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// Browsers on the keys host (TLS 1.3, X25519MLKEM768 only, no client certificate).
    KeysHost,
    /// Enrolled PB servers (mutual TLS).
    Pb,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `GET /` and the keys page's static assets.
    Static(String),
    Attestation,
    /// §37.3 + §63.6: served from the moment the keys page has its certificate, before the box is ready (first boot
    /// waits on it for the trust anchor's registration).
    LoginAuthority,
    /// FORMATS §43.6: the attested read-out of the box's AWS settings.
    AwsSettings,
    /// SPEC-TLS-11 1-lite: the keys host's CSR over the attested TLS key.
    KeysCsr,
    /// SPEC-TLS-11 1-lite: a CA-issued chain for that CSR (checked, then installed as the keys-page certificate).
    KeysCert,
    /// FORMATS 71.84: a tls-alpn-01 key authorization for the pinned ACME account. (Option B, PB-only: move this route
    /// to the `Surface::Pb` table.)
    AcmeChallenge,
    WellKnownWebauthn,
    /// The keys page's own settings from the image config (PB callback URLs for the link handoff).
    KeysPageConfig,
    /// PB mTLS listener only (§71.43): a registration challenge issued for a PB user.
    RegistrationChallenge,
    /// PB mTLS listener only (§71.44): which identity consumed a PB-issued challenge.
    RegistrationChallengeStatus,
    /// PB mTLS listener only (§71.45): a link challenge.
    LinkChallenge,
    /// §71.52: PB mTLS listener only, for the PB user's linked identity.
    RecoveryChallenge,
    /// Keys host (§71.45): an existing passkey proves itself against a link challenge.
    Link,
    Registration,
    /// FORMATS 71.146: keys host, a read challenge.
    MyEventsChallenge,
    /// FORMATS 71.146: keys host, the signed read; only `read_my_events` statements.
    MyEvents,
    Statements,
    RuleBooks,
    Recovery,
    Identity(Hash32),
    Key(Hash32),
    Enforced(Hash32),
    Orders,
    /// FORMATS §5 item 5: PB mTLS listener only, `BoxConfig.keys_hosts` in config order.
    KeysHosts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    NotFound,
    MethodNotAllowed,
}

fn hash_param(s: &str) -> Result<Hash32, RouteError> {
    let h = Hash32(s.to_owned());
    if h.is_valid() {
        Ok(h)
    } else {
        Err(RouteError::NotFound)
    }
}

fn want(method: &str, expected: &str, r: Route) -> Result<Route, RouteError> {
    if method == expected {
        Ok(r)
    } else {
        Err(RouteError::MethodNotAllowed)
    }
}

/// Route a request. `path` excludes the query string.
pub fn route(surface: Surface, method: &str, path: &str) -> Result<Route, RouteError> {
    match surface {
        Surface::Pb => match path {
            "/v1/orders" => want(method, "POST", Route::Orders),
            // §71.43–§71.45: challenges are issued, and their status read, only for a verified PB caller.
            "/v1/registration/challenge" => want(method, "POST", Route::RegistrationChallenge),
            "/v1/registration/challenge/status" => {
                want(method, "POST", Route::RegistrationChallengeStatus)
            }
            "/v1/link/challenge" => want(method, "POST", Route::LinkChallenge),
            "/v1/recovery/challenge" => want(method, "POST", Route::RecoveryChallenge),
            // FORMATS §5 item 5: "`GET /v1/keys-hosts` is served on the PB mTLS listener only. It answers
            // `api::KeysHostsResponse { keys_hosts: [string] }`, exactly `BoxConfig.keys_hosts` in config order, with
            // no other field (unknown fields are refused, as everywhere). The same path on the keys-host surface
            // answers 404, any other method 405, and a non-PB client certificate is refused by the listener. There is
            // no write route."
            "/v1/keys-hosts" => want(method, "GET", Route::KeysHosts),
            // PB's rule-book flow learns acceptance from the attested box (via its sidecar), not the
            // browser. Read-only, the same answer as on the keys host.
            p => match p
                .strip_prefix("/v1/tenants/")
                .and_then(|r| r.strip_suffix("/enforced"))
            {
                Some(t) if !t.contains('/') => want(method, "GET", Route::Enforced(hash_param(t)?)),
                _ => Err(RouteError::NotFound),
            },
        },
        Surface::KeysHost => {
            let segs: Vec<&str> = path
                .strip_prefix('/')
                .ok_or(RouteError::NotFound)?
                .split('/')
                .collect();
            match segs.as_slice() {
                [".well-known", "attestation"] => want(method, "GET", Route::Attestation),
                [".well-known", "attestation", "login-authority"] => {
                    want(method, "GET", Route::LoginAuthority)
                }
                [".well-known", "aws-settings"] => want(method, "GET", Route::AwsSettings),
                [".well-known", "keys-csr"] => want(method, "GET", Route::KeysCsr),
                [".well-known", "keys-cert"] => want(method, "POST", Route::KeysCert),
                [".well-known", "acme-challenge"] => want(method, "POST", Route::AcmeChallenge),
                [".well-known", "webauthn"] => want(method, "GET", Route::WellKnownWebauthn),
                [".well-known", "keys-page"] => want(method, "GET", Route::KeysPageConfig),
                ["v1", "registration"] => want(method, "POST", Route::Registration),
                ["v1", "link"] => want(method, "POST", Route::Link),
                ["v1", "statements"] => want(method, "POST", Route::Statements),
                ["v1", "my-events", "challenge"] => want(method, "POST", Route::MyEventsChallenge),
                ["v1", "my-events"] => want(method, "POST", Route::MyEvents),
                ["v1", "rulebooks"] => want(method, "POST", Route::RuleBooks),
                ["v1", "recovery"] => want(method, "POST", Route::Recovery),
                ["v1", "identities", id] => want(method, "GET", Route::Identity(hash_param(id)?)),
                ["v1", "keys", k] => want(method, "GET", Route::Key(hash_param(k)?)),
                ["v1", "tenants", t, "enforced"] => {
                    want(method, "GET", Route::Enforced(hash_param(t)?))
                }
                ["v1", ..] | [".well-known", ..] => Err(RouteError::NotFound),
                _ => want(method, "GET", Route::Static(path.to_owned())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const H: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // §71.43–§71.45: challenges and their status exist only on the PB mTLS listener; /v1/registration and /v1/link
    // only on the keys host.
    #[test]
    fn challenges_only_on_the_pb_listener() {
        use Route::*;
        let (pb, k) = (Surface::Pb, Surface::KeysHost);
        for (path, r) in [
            ("/v1/registration/challenge", RegistrationChallenge),
            (
                "/v1/registration/challenge/status",
                RegistrationChallengeStatus,
            ),
            ("/v1/link/challenge", LinkChallenge),
            ("/v1/recovery/challenge", RecoveryChallenge),
        ] {
            assert_eq!(route(pb, "POST", path), Ok(r), "{path}");
            assert_eq!(route(k, "POST", path), Err(RouteError::NotFound), "{path}");
        }
        for path in ["/v1/registration", "/v1/link", "/v1/recovery"] {
            assert_eq!(route(pb, "POST", path), Err(RouteError::NotFound), "{path}");
        }
    }

    #[test]
    fn keys_host_routes() {
        use Route::*;
        let k = Surface::KeysHost;
        assert_eq!(route(k, "GET", "/.well-known/attestation"), Ok(Attestation));
        // §37.3: the login authority's attestation is on the keys host only.
        assert_eq!(
            route(k, "GET", "/.well-known/attestation/login-authority"),
            Ok(LoginAuthority)
        );
        assert_eq!(
            route(
                Surface::Pb,
                "GET",
                "/.well-known/attestation/login-authority"
            ),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "GET", "/.well-known/aws-settings"),
            Ok(AwsSettings)
        );
        assert_eq!(
            route(Surface::Pb, "GET", "/.well-known/aws-settings"),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "GET", "/.well-known/webauthn"),
            Ok(WellKnownWebauthn)
        );
        assert_eq!(route(k, "POST", "/v1/registration"), Ok(Registration));
        assert_eq!(route(k, "POST", "/v1/link"), Ok(Link));
        assert_eq!(route(k, "POST", "/v1/statements"), Ok(Statements));
        // FORMATS 71.146: the read routes live on the keys host only.
        assert_eq!(
            route(k, "POST", "/v1/my-events/challenge"),
            Ok(MyEventsChallenge)
        );
        assert_eq!(route(k, "POST", "/v1/my-events"), Ok(MyEvents));
        assert_eq!(
            route(k, "GET", "/v1/my-events"),
            Err(RouteError::MethodNotAllowed)
        );
        for p in ["/v1/my-events", "/v1/my-events/challenge"] {
            assert_eq!(route(Surface::Pb, "POST", p), Err(RouteError::NotFound));
        }
        assert_eq!(route(k, "POST", "/v1/rulebooks"), Ok(RuleBooks));
        assert_eq!(route(k, "POST", "/v1/recovery"), Ok(Recovery));
        assert_eq!(
            route(k, "GET", &format!("/v1/identities/{H}")),
            Ok(Identity(Hash32(H.into())))
        );
        assert_eq!(
            route(k, "GET", &format!("/v1/keys/{H}")),
            Ok(Key(Hash32(H.into())))
        );
        assert_eq!(
            route(k, "GET", &format!("/v1/tenants/{H}/enforced")),
            Ok(Enforced(Hash32(H.into())))
        );
        // The PB listener serves the same read (GET only; a bad hash or extra segment is not a route).
        let pb = Surface::Pb;
        assert_eq!(
            route(pb, "GET", &format!("/v1/tenants/{H}/enforced")),
            Ok(Enforced(Hash32(H.into())))
        );
        assert!(route(pb, "POST", &format!("/v1/tenants/{H}/enforced")).is_err());
        assert!(route(pb, "GET", "/v1/tenants/xyz/enforced").is_err());
        assert_eq!(
            route(pb, "GET", &format!("/v1/tenants/{H}/x/enforced")),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(pb, "GET", &format!("/v1/keys/{H}")),
            Err(RouteError::NotFound),
            "no other keys-host read on the PB listener"
        );
        assert_eq!(route(k, "GET", "/"), Ok(Static("/".into())));
    }

    // Surface separation: the order API is never reachable from the browser listener, and keys-host routes never
    // from the PB listener.
    #[test]
    fn surfaces_are_separate() {
        assert_eq!(
            route(Surface::KeysHost, "POST", "/v1/orders"),
            Err(RouteError::NotFound)
        );
        assert_eq!(route(Surface::Pb, "POST", "/v1/orders"), Ok(Route::Orders));
        for p in ["/", "/.well-known/attestation", "/v1/statements"] {
            assert_eq!(
                route(Surface::Pb, "GET", p),
                Err(RouteError::NotFound),
                "{p}"
            );
        }
    }

    // FORMATS §5 item 5: GET on the PB listener; any other method 405 there; 404 for every method on the keys host.
    #[test]
    fn formats_5_5_keys_hosts_only_get_on_the_pb_listener() {
        let (pb, k) = (Surface::Pb, Surface::KeysHost);
        assert_eq!(route(pb, "GET", "/v1/keys-hosts"), Ok(Route::KeysHosts));
        for m in ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
            assert_eq!(
                route(pb, m, "/v1/keys-hosts"),
                Err(RouteError::MethodNotAllowed),
                "{m}"
            );
        }
        for m in ["GET", "POST", "PUT", "DELETE"] {
            assert_eq!(
                route(k, m, "/v1/keys-hosts"),
                Err(RouteError::NotFound),
                "{m}"
            );
        }
        for p in ["/v1/keys-hosts/", "/v1/keys-hosts/x", "/v1/keys-host"] {
            assert_eq!(route(pb, "GET", p), Err(RouteError::NotFound), "{p}");
        }
    }

    // The keys host answers 404 for every /v1 path it does not serve, whatever the method.
    #[test]
    fn formats_5_5_keys_host_404s_unknown_v1_paths() {
        let k = Surface::KeysHost;
        for p in [
            "/v1/keys-hosts",
            "/v1/orders",
            "/v1/nope",
            "/v1/keys-hosts/x",
        ] {
            for m in ["GET", "POST"] {
                assert_eq!(route(k, m, p), Err(RouteError::NotFound), "{m} {p}");
            }
        }
    }

    #[test]
    fn bad_params_and_methods() {
        let k = Surface::KeysHost;
        assert_eq!(
            route(k, "GET", "/v1/identities/ABC"),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "GET", &format!("/v1/identities/{}", H.to_uppercase())),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "GET", &format!("/v1/identities/{H}/x")),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "GET", "/v1/statements"),
            Err(RouteError::MethodNotAllowed)
        );
        assert_eq!(route(k, "POST", "/"), Err(RouteError::MethodNotAllowed));
        assert_eq!(
            route(Surface::Pb, "GET", "/v1/orders"),
            Err(RouteError::MethodNotAllowed)
        );
        assert_eq!(route(k, "GET", "no-slash"), Err(RouteError::NotFound));
    }
}
