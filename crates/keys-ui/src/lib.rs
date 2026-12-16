//! The keys page (SPEC "Exchange keys"): one static page the box serves on its keys host, built
//! into the image. No framework and no build step: `index.html`, `style.css`, `app.js` (the DOM)
//! and `core.js` (the protocol: canonical JSON, challenges, the recovery code). The page creates
//! the passkey (FORMATS 4, 13.3, 20.1), connects exchange keys (52, 65.1) and shows every
//! statement field by field before the passkey signs it (5, 28.2). It talks only to the box that
//! served it. `core.js` is tested against pb-formats' vectors with `tests/run-js.sh`.
//!
//! box-main answers `GET` on its keys surface with [`asset`].

use std::sync::LazyLock;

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

/// The theme a visitor already uses in PB. Display only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

/// When `light.css` applies: in a browser set to light.
const LIGHT_MEDIA: &str = r#"media="(prefers-color-scheme: light)""#;

/// `index.html` in exactly `theme`, whatever the browser's own setting. Nothing else in it differs.
pub fn index_in(theme: Theme) -> Asset {
    static LIGHT: LazyLock<String> = LazyLock::new(|| index_with(r#"media="all""#));
    static DARK: LazyLock<String> = LazyLock::new(|| index_with(r#"media="not all""#));
    Asset {
        content_type: INDEX.content_type,
        body: match theme {
            Theme::Light => LIGHT.as_bytes(),
            Theme::Dark => DARK.as_bytes(),
        },
    }
}

fn index_with(media: &str) -> String {
    std::str::from_utf8(INDEX.body)
        .expect("index.html is UTF-8")
        .replacen(LIGHT_MEDIA, media, 1)
}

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
        // JetBrains Mono (SIL OFL 1.1, see assets/fonts/LICENSE-NOTE.md); sha256 pinned in tests/assets.rs.
        "/fonts/JetBrainsMono-Regular.woff2" => (
            "font/woff2",
            include_bytes!("../assets/fonts/JetBrainsMono-Regular.woff2"),
        ),
        "/fonts/JetBrainsMono-Bold.woff2" => (
            "font/woff2",
            include_bytes!("../assets/fonts/JetBrainsMono-Bold.woff2"),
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
        // FORMATS 71.146: the My events checks (pb-ledger's code, vendored; built by verify/build.sh).
        "/verify.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/verify.js"),
        ),
        _ => return None,
    };
    Some(Asset { content_type, body })
}

/// Every path [`asset`] serves.
pub const PATHS: [&str; 11] = [
    "/",
    "/index.html",
    "/brand.css",
    "/logo.png",
    "/fonts/JetBrainsMono-Regular.woff2",
    "/fonts/JetBrainsMono-Bold.woff2",
    "/style.css",
    "/light.css",
    "/app.js",
    "/core.js",
    "/verify.js",
];

/// The Content-Security-Policy the page works under: its own files only, no inline script or
/// style, no framing. box-main sends it with every asset.
pub const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; script-src 'self'; style-src 'self'; \
connect-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// FORMATS 71.44: box-main sends `Referrer-Policy` with this value on every asset (the page also sets the meta tag),
/// so a link's fragment-borne challenge and state never leave in a Referer.
pub const REFERRER_POLICY: &str = "no-referrer";
