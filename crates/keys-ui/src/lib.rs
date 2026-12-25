//! The keys page for exchange keys: one static page the box serves on its keys host, built
//! into the image. No framework and no build step: `index.html`, `style.css`, `app.js` (the DOM)
//! and `core.js` (the protocol: canonical JSON, challenges, the recovery code). The page creates
//! the passkey, connects exchange keys and shows every
//! statement field by field before the passkey signs it. It talks only to the box that
//! served it. `core.js` is tested against pb-formats' vectors with `tests/run-js.sh`.
//!
//! box-main answers `GET` on its keys surface with [`asset`].

/// One static file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asset {
    pub content_type: &'static str,
    pub body: &'static [u8],
}

const INDEX: Asset = Asset {
    content_type: "text/html; charset=utf-8",
    body: include_bytes!("../assets/index.html"),
};

/// The page a browser comes back to from PB, and its script: they hand the ticket in the fragment to the box and show
/// nothing. Served before a visit exists, so kept apart from the page's own files ([`asset`]).
pub const ENTER: Asset = Asset {
    content_type: "text/html; charset=utf-8",
    body: include_bytes!("../assets/enter.html"),
};
pub const ENTER_SCRIPT: Asset = Asset {
    content_type: "text/javascript; charset=utf-8",
    body: include_bytes!("../assets/enter.js"),
};

/// The asset served at `path`, or `None` (404).
pub fn asset(path: &str) -> Option<Asset> {
    let (content_type, body): (&str, &[u8]) = match path {
        "/" | "/index.html" => return Some(INDEX),
        "/brand.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/brand.css"),
        ),
        // The Caphub logo, byte-exact from PB's frontend (sha256 pinned in tests/assets.rs).
        "/logo.png" => ("image/png", include_bytes!("../assets/logo.png")),
        // JetBrains Mono, PB's own variable file, 400 to 700 (SIL OFL 1.1, see assets/fonts/LICENSE-NOTE.md); sha256
        // pinned in tests/assets.rs.
        "/fonts/jetbrains-mono-latin-variable.woff2" => (
            "font/woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-latin-variable.woff2"),
        ),
        "/style.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/style.css"),
        ),
        "/light.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/light.css"),
        ),
        "/app.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/app.js"),
        ),
        "/core.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/core.js"),
        ),
        // PB's toasts, self-contained (the ledger's pages use the same two files).
        "/toast.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/toast.css"),
        ),
        "/toast.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/toast.js"),
        ),
        // PB's sidebar with the box's version, dot and checks popup, self-contained (the ledger's pages and the docs use
        // the same two files).
        "/sidebar.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/sidebar.css"),
        ),
        "/sidebar.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/sidebar.js"),
        ),
        // The theme chosen in the Caphub app's Settings (its cookie), the same file on every Caphub page.
        "/theme.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/theme.js"),
        ),
        // The My events checks (pb-ledger's code, vendored; built by verify/build.sh).
        "/verify.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/verify.js"),
        ),
        _ => return None,
    };
    Some(Asset { content_type, body })
}

/// Every path [`asset`] serves.
pub const PATHS: [&str; 15] = [
    "/",
    "/index.html",
    "/brand.css",
    "/logo.png",
    "/fonts/jetbrains-mono-latin-variable.woff2",
    "/style.css",
    "/light.css",
    "/app.js",
    "/core.js",
    "/verify.js",
    "/toast.css",
    "/toast.js",
    "/sidebar.css",
    "/sidebar.js",
    "/theme.js",
];

/// The Content-Security-Policy the page works under: its own files only, no inline script or
/// style, no framing. box-main sends it with every asset.
pub const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; script-src 'self'; style-src 'self'; \
connect-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Each environment's ledger host (sidebar.js LEDGER_HOST_ENVIRONMENT, the same table; production's isn't written down yet): the page's CSP names a status URL only
/// on one of these, so a page can never fetch another environment's file.
pub const LEDGER_HOSTS: &[&str] = &["ledger.capcore.dev", "ledger-staging.caphub.app"];

/// The one file the page may fetch from elsewhere: the ledger's status of this box, `https://<host>/box/status.json` for the
/// measured config's `ledger.explorer_base`. The same rule as core.js ledgerOrigin: https, exactly a known ledger host
/// written in lower case, no user, no port, then "/" or the end. Anything else gives None (the page fetches nothing).
pub fn status_url(explorer_base: &str) -> Option<String> {
    let rest = explorer_base.strip_prefix("https://")?;
    let host = LEDGER_HOSTS.iter().find(|h| {
        rest.strip_prefix(**h)
            .is_some_and(|t| t.is_empty() || t.starts_with('/'))
    })?;
    Some(format!("https://{host}/box/status.json"))
}

/// The page's policy with the status file's one URL added to `connect-src` (exactly that URL, nothing else); without
/// one, exactly [`CONTENT_SECURITY_POLICY`].
pub fn content_security_policy(status: Option<&str>) -> String {
    match status {
        None => CONTENT_SECURITY_POLICY.to_string(),
        Some(u) => CONTENT_SECURITY_POLICY.replacen(
            "connect-src 'self';",
            &format!("connect-src 'self' {u};"),
            1,
        ),
    }
}

/// box-main sends `Referrer-Policy` with this value on every asset (the page also sets the meta tag),
/// so a link's fragment-borne challenge and state never leave in a Referer.
pub const REFERRER_POLICY: &str = "no-referrer";
