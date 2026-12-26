//! The route table of pb-formats `api.rs` (contracts-v0.2), split by surface: keys-host routes exist only on the
//! browser listener, the order API only on the mutual-TLS listener.

use pb_formats::statement::{KeyIntake, StatementBody};
use pb_formats::Hash32;

/// Which listener a request arrived on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// Browsers on the keys host (TLS 1.3, X25519MLKEM768 only, no client certificate).
    KeysHost,
    /// Enrolled PB servers (mutual TLS).
    Pb,
    /// The canary client: the same mutual-TLS listener, its own certificate name and its own route table.
    Canary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `GET /` and the keys page's static assets.
    Static(String),
    Attestation,
    /// Served from the moment the keys page has its certificate, before the box is ready (first boot
    /// waits on it for the trust anchor's registration).
    LoginAuthority,
    /// The attested read-out of the box's AWS settings.
    AwsSettings,
    /// SPEC-TLS-11 1-lite: the keys host's CSR over the attested TLS key.
    KeysCsr,
    /// SPEC-TLS-11 1-lite: a CA-issued chain for that CSR (checked, then installed as the keys-page certificate).
    KeysCert,
    /// A tls-alpn-01 key authorization for the pinned ACME account. (Option B, PB-only: move this route
    /// to the `Surface::Pb` table.)
    AcmeChallenge,
    WellKnownWebauthn,
    /// The keys page's own settings from the image config (PB callback URLs for the link handoff).
    KeysPageConfig,
    /// PB mTLS listener only: a registration challenge issued for a PB user.
    RegistrationChallenge,
    /// PB mTLS listener only: which identity consumed a PB-issued challenge.
    RegistrationChallengeStatus,
    /// PB mTLS listener only: a link challenge.
    LinkChallenge,
    /// PB mTLS listener only, for the PB user's linked identity.
    RecoveryChallenge,
    /// Keys host: an existing passkey proves itself against a link challenge.
    Link,
    Registration,
    /// Keys host only: a read challenge.
    MyEventsChallenge,
    /// Keys host only: the signed read; only `read_my_events` statements.
    MyEvents,
    Statements,
    RuleBooks,
    Recovery,
    /// Unreachable: `GET /v1/identities/{id}` is gone from the box. No surface's table routes to it (PB, canary and
    /// keys host all answer 404 for that path, every method); the variant stays only so the dispatch and the
    /// `BoxApi::identity` port need no change in this release.
    Identity(Hash32),
    Key(Hash32),
    /// Keys host only, inside a live visit: the account name PB gave with that visit's ticket (display only).
    VisitAccount,
    /// Keys host only, inside a live visit: whether a hand-over fragment's hash is the one PB announced for this
    /// visit; asked once.
    VisitFragment,
    Enforced(Hash32),
    Orders,
    /// PB mTLS listener only, like orders.
    OrdersCancel,
    /// PB mTLS listener only, like orders.
    OrdersAmend,
    /// PB mTLS listener only, `BoxConfig.keys_hosts` in config order.
    KeysHosts,
    /// PB mTLS listener only: the exchanges a fund can be served at now.
    Integrations,
    /// PB mTLS listener only: a ticket that lets one browser load the keys page (`entry.rs`).
    PageEntry,
    /// Keys host: the browser comes back from PB; an empty page whose script hands over the ticket.
    Enter,
    EnterScript,
    /// Keys host: that hand-over.
    EnterTicket,
    /// Keys host: PB's sign-out sends the browser through here; its visit ends.
    Leave,
}

impl Route {
    /// The keys-host writes a server makes, not the page: the certificate helper's challenge answer and chain. Every
    /// other non-GET on the keys host is the page's own, a new one included, and needs the page's request headers.
    pub fn server_called(&self) -> bool {
        matches!(self, Route::KeysCert | Route::AcmeChallenge)
    }

    /// Keys-host routes a request may reach without a visit (`entry.rs`): what anyone needs to verify the box, its
    /// public settings, the certificate routes, and the entry itself. None
    /// carries page content (`Enter` is an empty page). Every other route, a new one included, needs a visit.
    pub fn open_without_visit(&self) -> bool {
        matches!(
            self,
            Route::Attestation
                | Route::LoginAuthority
                | Route::AwsSettings
                | Route::KeysCsr
                | Route::KeysCert
                | Route::AcmeChallenge
                | Route::WellKnownWebauthn
                | Route::KeysPageConfig
                | Route::Enter
                | Route::EnterScript
                | Route::EnterTicket
                | Route::Leave
        )
    }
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

/// The statements the canary client may send: connect a pasted key, remove a key. Every other kind, one added later
/// included, is refused.
pub fn canary_may_send(body: &StatementBody) -> bool {
    matches!(
        body,
        StatementBody::ConnectKey {
            intake: KeyIntake::Pasted,
            ..
        } | StatementBody::RemoveKey { .. }
    )
}

/// Route a request. `path` excludes the query string.
pub fn route(surface: Surface, method: &str, path: &str) -> Result<Route, RouteError> {
    match surface {
        Surface::Pb => match path {
            "/v1/orders" => want(method, "POST", Route::Orders),
            "/v1/orders/cancel" => want(method, "POST", Route::OrdersCancel),
            "/v1/orders/amend" => want(method, "POST", Route::OrdersAmend),
            // Challenges are issued, and their status read, only for a verified PB caller.
            "/v1/registration/challenge" => want(method, "POST", Route::RegistrationChallenge),
            "/v1/registration/challenge/status" => {
                want(method, "POST", Route::RegistrationChallengeStatus)
            }
            "/v1/link/challenge" => want(method, "POST", Route::LinkChallenge),
            "/v1/recovery/challenge" => want(method, "POST", Route::RecoveryChallenge),
            // "`GET /v1/keys-hosts` is served on the PB mTLS listener only. It answers
            // `api::KeysHostsResponse { keys_hosts: [string] }`, exactly `BoxConfig.keys_hosts` in config order, with
            // no other field (unknown fields are refused, as everywhere). The same path on the keys-host surface
            // answers 404, any other method 405, and a non-PB client certificate is refused by the listener. There is
            // no write route."
            "/v1/keys-hosts" => want(method, "GET", Route::KeysHosts),
            "/v1/integrations" => want(method, "GET", Route::Integrations),
            "/v1/page-entry" => want(method, "POST", Route::PageEntry),
            p if p.starts_with("/v1/keys/") => match p.strip_prefix("/v1/keys/") {
                Some(k) if !k.contains('/') => want(method, "GET", Route::Key(hash_param(k)?)),
                _ => Err(RouteError::NotFound),
            },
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
        // The canary's whole allow-list. A route added to another table is not served here until it is listed.
        Surface::Canary => match path {
            "/v1/statements" => want(method, "POST", Route::Statements),
            _ => Err(RouteError::NotFound),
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
                ["enter"] if method == "POST" => Ok(Route::EnterTicket),
                ["enter"] => want(method, "GET", Route::Enter),
                ["enter.js"] => want(method, "GET", Route::EnterScript),
                ["leave"] => want(method, "GET", Route::Leave),
                ["v1", "registration"] => want(method, "POST", Route::Registration),
                ["v1", "link"] => want(method, "POST", Route::Link),
                ["v1", "statements"] => want(method, "POST", Route::Statements),
                ["v1", "my-events", "challenge"] => want(method, "POST", Route::MyEventsChallenge),
                ["v1", "my-events"] => want(method, "POST", Route::MyEvents),
                ["v1", "rulebooks"] => want(method, "POST", Route::RuleBooks),
                ["v1", "recovery"] => want(method, "POST", Route::Recovery),
                // Identity records and the enforced rule book are not on the keys host (the page reads neither): an
                // unknown path here, like every other. PB reads the enforced rule book over its mutual-TLS listener;
                // `/v1/identities/{id}` is no route on any listener.
                ["v1", "keys", k] => want(method, "GET", Route::Key(hash_param(k)?)),
                ["v1", "visit", "account"] => want(method, "GET", Route::VisitAccount),
                ["v1", "visit", "fragment"] => want(method, "POST", Route::VisitFragment),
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

    // Challenges and their status exist only on the PB mTLS listener; /v1/registration and /v1/link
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
        // The login authority's attestation is on the keys host only.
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
        // The read routes live on the keys host only.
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
            route(k, "GET", &format!("/v1/keys/{H}")),
            Ok(Key(Hash32(H.into())))
        );
        // Identity records and the enforced rule book are not keys-host routes: 404 for every method, like any
        // unknown /v1 path.
        for p in [
            format!("/v1/identities/{H}"),
            format!("/v1/tenants/{H}/enforced"),
        ] {
            for m in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"] {
                assert_eq!(route(k, m, &p), Err(RouteError::NotFound), "{m} {p}");
            }
        }
        // The visit's own two reads: GET account, POST fragment (the hand-over check); no other method.
        assert_eq!(route(k, "GET", "/v1/visit/account"), Ok(VisitAccount));
        assert_eq!(route(k, "POST", "/v1/visit/fragment"), Ok(VisitFragment));
        assert_eq!(
            route(k, "POST", "/v1/visit/account"),
            Err(RouteError::MethodNotAllowed)
        );
        assert_eq!(
            route(k, "GET", "/v1/visit/fragment"),
            Err(RouteError::MethodNotAllowed)
        );
        // Nor on the PB listener.
        for p in ["/v1/visit/account", "/v1/visit/fragment"] {
            for m in ["GET", "POST"] {
                assert_eq!(
                    route(Surface::Pb, m, p),
                    Err(RouteError::NotFound),
                    "{m} {p}"
                );
            }
        }
        // The PB listener serves the enforced read (GET only; a bad hash or extra segment is not a route).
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
        // PB's own key read moved here: the keys host now serves it only to a visiting browser.
        assert_eq!(
            route(pb, "GET", &format!("/v1/keys/{H}")),
            Ok(Key(Hash32(H.into())))
        );
        assert!(route(pb, "GET", &format!("/v1/keys/{H}/x")).is_err());
        assert!(route(pb, "POST", &format!("/v1/keys/{H}")).is_err());
        assert_eq!(
            route(pb, "GET", &format!("/v1/identities/{H}")),
            Err(RouteError::NotFound),
            "no other keys-host read on the PB listener"
        );
        assert_eq!(route(pb, "POST", "/v1/page-entry"), Ok(PageEntry));
        assert!(route(k, "POST", "/v1/page-entry").is_err());
        assert_eq!(route(k, "GET", "/enter"), Ok(Enter));
        assert_eq!(route(k, "POST", "/enter"), Ok(EnterTicket));
        assert_eq!(route(k, "GET", "/enter.js"), Ok(EnterScript));
        assert_eq!(route(k, "GET", "/leave"), Ok(Leave));
        assert!(route(pb, "GET", "/leave").is_err());
        assert!(route(k, "PUT", "/enter").is_err());
        assert!(route(pb, "POST", "/enter").is_err());
        assert!(route(pb, "GET", "/enter").is_err());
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
        for (p, r) in [
            ("/v1/orders/cancel", Route::OrdersCancel),
            ("/v1/orders/amend", Route::OrdersAmend),
        ] {
            assert_eq!(route(Surface::Pb, "POST", p), Ok(r), "{p}");
            for m in ["GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
                assert_eq!(
                    route(Surface::Pb, m, p),
                    Err(RouteError::MethodNotAllowed),
                    "{m} {p}"
                );
            }
            for m in ["GET", "POST"] {
                assert_eq!(
                    route(Surface::KeysHost, m, p),
                    Err(RouteError::NotFound),
                    "{m} {p}"
                );
            }
        }
        for p in ["/", "/.well-known/attestation", "/v1/statements"] {
            assert_eq!(
                route(Surface::Pb, "GET", p),
                Err(RouteError::NotFound),
                "{p}"
            );
        }
    }

    // The canary reaches one route; every route of the other two tables is refused for it, and PB never reaches its one.
    #[test]
    fn canary_reaches_only_statements() {
        let c = Surface::Canary;
        assert_eq!(route(c, "POST", "/v1/statements"), Ok(Route::Statements));
        assert_eq!(
            route(Surface::Pb, "POST", "/v1/statements"),
            Err(RouteError::NotFound)
        );
        for m in ["GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
            assert_eq!(
                route(c, m, "/v1/statements"),
                Err(RouteError::MethodNotAllowed),
                "{m}"
            );
        }
        let (id, key, enforced) = (
            format!("/v1/identities/{H}"),
            format!("/v1/keys/{H}"),
            format!("/v1/tenants/{H}/enforced"),
        );
        for p in [
            "/v1/orders",
            "/v1/orders/cancel",
            "/v1/orders/amend",
            "/v1/registration/challenge",
            "/v1/registration/challenge/status",
            "/v1/link/challenge",
            "/v1/recovery/challenge",
            "/v1/keys-hosts",
            "/v1/integrations",
            "/v1/registration",
            "/v1/link",
            "/v1/recovery",
            "/v1/rulebooks",
            "/v1/my-events",
            "/v1/my-events/challenge",
            "/.well-known/attestation",
            "/.well-known/attestation/login-authority",
            "/.well-known/aws-settings",
            "/.well-known/keys-csr",
            "/.well-known/keys-cert",
            "/.well-known/acme-challenge",
            "/.well-known/webauthn",
            "/.well-known/keys-page",
            "/",
            "/index.html",
            "/v1/statements/",
            "/v1/statements/x",
            "/v1/not-a-route-yet",
            id.as_str(),
            key.as_str(),
            enforced.as_str(),
        ] {
            for m in ["GET", "POST"] {
                assert_eq!(route(c, m, p), Err(RouteError::NotFound), "{m} {p}");
            }
        }
    }

    // Of the statement kinds only a pasted connect and a removal are the canary's.
    #[test]
    fn canary_sends_only_pasted_connects_and_removals() {
        use pb_formats::{B64u, Exchange, KeySpec};
        let h = || Hash32(H.into());
        let connect = |intake| StatementBody::ConnectKey {
            exchange: Exchange::Bybit,
            intake,
            key_spec: KeySpec::HmacSha256,
            exchange_key_id: Some("id".into()),
            label: None,
            canary_role: None,
            tenant: Some(h()),
            exchange_host: Some("api.bybit.com".into()),
        };
        assert!(canary_may_send(&connect(KeyIntake::Pasted)));
        assert!(canary_may_send(&StatementBody::RemoveKey { key_ref: h() }));
        for body in [
            connect(KeyIntake::BringYourOwn),
            StatementBody::AddPasskey {
                credential_id: B64u::encode(b"c"),
                cose_public_key: B64u::encode(b"k"),
            },
            StatementBody::RemovePasskey {
                credential_id: B64u::encode(b"c"),
            },
            StatementBody::ReplaceKey {
                key_ref: h(),
                intake: KeyIntake::Pasted,
                key_spec: KeySpec::HmacSha256,
                exchange_key_id: Some("id".into()),
            },
            StatementBody::AttachToTenant {
                key_ref: h(),
                tenant: h(),
            },
            StatementBody::DetachFromTenant {
                key_ref: h(),
                tenant: h(),
            },
            StatementBody::ConnectKeyNewTenant {
                exchange: Exchange::Bybit,
                intake: KeyIntake::Pasted,
                key_spec: KeySpec::HmacSha256,
                exchange_key_id: Some("id".into()),
                label: None,
                rulebook_hash: h(),
                exchange_host: Some("api.bybit.com".into()),
            },
            StatementBody::SetExchangeKeyId {
                key_ref: h(),
                exchange_key_id: "id".into(),
            },
            StatementBody::RuleBookVersion {
                tenant: Some(h()),
                version: 2,
                rulebook_hash: h(),
            },
            StatementBody::ReadMyEvents {
                challenge: B64u::encode(&[1; 32]),
                reader_pub: B64u::encode(&[2; 32]),
                before: None,
            },
        ] {
            assert!(!canary_may_send(&body), "{body:?}");
        }
    }

    // GET on the PB listener; any other method 405 there; 404 for every method on the keys host.
    #[test]
    fn keys_hosts_only_get_on_the_pb_listener() {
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

    #[test]
    fn integrations_only_get_on_the_pb_listener() {
        let (pb, p) = (Surface::Pb, "/v1/integrations");
        assert_eq!(route(pb, "GET", p), Ok(Route::Integrations));
        for m in ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
            assert_eq!(route(pb, m, p), Err(RouteError::MethodNotAllowed), "{m}");
        }
        for s in [Surface::KeysHost, Surface::Canary] {
            for m in ["GET", "POST"] {
                assert_eq!(route(s, m, p), Err(RouteError::NotFound), "{s:?} {m}");
            }
        }
        for p in [
            "/v1/integrations/",
            "/v1/integrations/bybit",
            "/v1/integration",
        ] {
            assert_eq!(route(pb, "GET", p), Err(RouteError::NotFound), "{p}");
        }
    }

    // The keys host answers 404 for every /v1 path it does not serve, whatever the method.
    #[test]
    fn keys_host_404s_unknown_v1_paths() {
        let k = Surface::KeysHost;
        let (id, enforced) = (
            format!("/v1/identities/{H}"),
            format!("/v1/tenants/{H}/enforced"),
        );
        for p in [
            "/v1/keys-hosts",
            "/v1/orders",
            "/v1/nope",
            "/v1/keys-hosts/x",
            id.as_str(),
            enforced.as_str(),
        ] {
            for m in ["GET", "POST"] {
                assert_eq!(route(k, m, p), Err(RouteError::NotFound), "{m} {p}");
            }
        }
    }

    // Without a visit the keys host opens only what anyone needs to verify the box and to enter; the enforced rule
    // book is no longer one of them (it is not a keys-host route at all), and the visit's own routes need a visit.
    #[test]
    fn open_without_visit_is_only_verification_and_entry() {
        let h = || Hash32(H.into());
        for r in [
            Route::Enforced(h()),
            Route::Identity(h()),
            Route::Key(h()),
            Route::VisitAccount,
            Route::VisitFragment,
            Route::Statements,
            Route::MyEvents,
            Route::Static("/".into()),
        ] {
            assert!(!r.open_without_visit(), "{r:?}");
        }
        for r in [
            Route::Attestation,
            Route::Enter,
            Route::EnterTicket,
            Route::Leave,
        ] {
            assert!(r.open_without_visit(), "{r:?}");
        }
    }

    #[test]
    fn bad_params_and_methods() {
        let k = Surface::KeysHost;
        // A bad hash parameter or an extra segment is not a route (the key read is the keys host's one hash route).
        assert_eq!(route(k, "GET", "/v1/keys/ABC"), Err(RouteError::NotFound));
        assert_eq!(
            route(k, "GET", &format!("/v1/keys/{}", H.to_uppercase())),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "GET", &format!("/v1/keys/{H}/x")),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            route(k, "POST", &format!("/v1/keys/{H}")),
            Err(RouteError::MethodNotAllowed)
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
