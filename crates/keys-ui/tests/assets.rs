//! The keys page is self-contained and static (SPEC "Exchange keys": static assets only, no
//! framework runtime in the enclave). Test names carry the rule they cover.

use keys_ui::{asset, index_in, Theme, CONTENT_SECURITY_POLICY, PATHS};

fn text(path: &str) -> &'static str {
    std::str::from_utf8(asset(path).unwrap().body).unwrap()
}

#[test]
fn spec_keys_page_serves_exactly_its_assets_with_their_types() {
    for p in PATHS {
        let a = asset(p).unwrap_or_else(|| panic!("{p}"));
        assert!(!a.body.is_empty(), "{p}");
        let want = match p.rsplit('.').next() {
            Some("css") => "text/css",
            Some("js") => "text/javascript",
            Some("png") => "image/png",
            Some("woff2") => "font/woff2",
            _ => "text/html",
        };
        assert!(a.content_type.starts_with(want), "{p}: {}", a.content_type);
    }
    for p in [
        "/x.js",
        "/../Cargo.toml",
        "/assets/app.js",
        "",
        "/index.htm",
        "/APP.JS",
    ] {
        assert_eq!(asset(p), None, "{p}");
    }
}

#[test]
fn spec_keys_page_loads_nothing_from_elsewhere() {
    // No absolute URL anywhere: PB's callbacks come only from the box's config (FORMATS 71.41).
    for p in PATHS
        .into_iter()
        .filter(|p| !p.ends_with(".png") && !p.ends_with(".woff2"))
    {
        let mut t = text(p).to_owned();
        // The only url(): brand.css's two fonts, served by the page itself.
        if p == "/brand.css" {
            for f in ["Regular", "Bold"] {
                let u = format!("url(\"/fonts/JetBrainsMono-{f}.woff2\")");
                assert_eq!(t.matches(&u).count(), 1, "{u}");
                t = t.replacen(&u, "", 1);
            }
        }
        for bad in ["http://", "https://", "//cdn", "@import", "url("] {
            assert!(!t.contains(bad), "{p} contains {bad}");
        }
    }
    // Every file the page references is one it serves.
    let index = text("/");
    for r in ["/brand.css", "/style.css", "/light.css", "/app.js"] {
        assert!(index.contains(&format!("\"{r}\"")), "{r}");
    }
    assert!(text("/app.js").contains("from \"./core.js\""));
}

/// An attribute like ` onclick=`: whitespace, `on`, letters, `=`.
fn has_handler_attribute(html: &str) -> bool {
    let b = html.as_bytes();
    (1..b.len().saturating_sub(3)).any(|i| {
        b[i - 1].is_ascii_whitespace() && b[i..].starts_with(b"on") && {
            let rest = &b[i + 2..];
            let n = rest.iter().take_while(|c| c.is_ascii_lowercase()).count();
            n > 0 && rest.get(n) == Some(&b'=')
        }
    })
}

#[test]
fn spec_keys_page_works_under_a_strict_csp() {
    let index = text("/");
    // No inline script or style, no handlers in attributes.
    assert_eq!(index.matches("<script").count(), 1);
    assert!(index.contains("<script type=\"module\" src=\"/app.js\"></script>"));
    assert!(!index.contains("<style") && !index.contains(" style="));
    assert!(!has_handler_attribute(index), "inline event handlers");
    for p in ["/app.js", "/core.js"] {
        let t = text(p);
        for bad in [
            "eval(",
            "new Function",
            "innerHTML",
            "outerHTML",
            "document.write",
            "insertAdjacentHTML",
        ] {
            assert!(!t.contains(bad), "{p} uses {bad}");
        }
    }
    assert!(CONTENT_SECURITY_POLICY.contains("script-src 'self'"));
    assert!(!CONTENT_SECURITY_POLICY.contains("unsafe"));
}

#[test]
fn formats_65_1_the_page_never_sends_a_label_and_never_stores_a_secret() {
    let core = text("/core.js");
    assert!(core.contains("label: null"));
    let app = text("/app.js");
    // Only credential id -> identity hints are kept in the browser (never a "current" identity).
    assert_eq!(app.matches("localStorage.setItem").count(), 1);
    // A statement from a link is flagged on the review screen.
    assert!(app.contains("$(\"review-link\").hidden = !fromLink"));
    assert!(app.contains("saveKnown(core.addKnown(known(), reg.credential_id, out.identity));"));
    // The box answers only a browser on a visit, so its cookie goes with every request, and to this host only.
    assert_eq!(
        app.matches("credentials: \"same-origin\"").count(),
        app.matches("fetch(").count()
    );
    assert!(!app.contains("credentials: \"include\""));
    assert!(!app.contains("document.cookie"), "no script ever reads it");
}

#[test]
fn formats_71_44_referrer_policy() {
    assert_eq!(keys_ui::REFERRER_POLICY, "no-referrer");
    assert!(text("/").contains("<meta name=\"referrer\" content=\"no-referrer\">"));
}

/// Firefox opens a passkey prompt only from a user gesture: each ceremony starts synchronously in its own click
/// handler (nothing awaited before `create` / `get`), with its options prepared beforehand.
#[test]
fn webauthn_ceremonies_start_synchronously_in_their_click_handlers() {
    let app = text("/app.js");
    for (handler, call) in [
        ("function register() {", "navigator.credentials.create("),
        (
            "function confirmRegistration() {",
            "navigator.credentials.get(",
        ),
        ("function usePasskey() {", "navigator.credentials.get("),
    ] {
        let start = app.find(handler).unwrap_or_else(|| panic!("{handler}"));
        assert!(
            !app[..start].ends_with("async "),
            "{handler} must not be async"
        );
        let body = &app[start..];
        let at = body
            .find(call)
            .unwrap_or_else(|| panic!("{call} in {handler}"));
        assert!(
            !body[..at].contains("await"),
            "nothing awaited before {call} in {handler}"
        );
    }
    assert!(app.contains(r#"$("register").addEventListener("click", register);"#));
    assert!(
        app.contains(r#"$("register-confirm").addEventListener("click", confirmRegistration);"#)
    );
}

/// The recovery code can be copied or downloaded (it is shown once).
#[test]
fn the_recovery_code_can_be_copied_or_downloaded() {
    let html = text("/");
    for id in ["copy-code", "download-code", "register-confirm"] {
        assert!(html.contains(&format!(r#"id="{id}""#)), "{id}");
    }
    let app = text("/app.js");
    assert!(app.contains("navigator.clipboard.writeText(pendingCode)"));
    assert!(app.contains(r#"a.download = "caphub-recovery-code.txt";"#));
    assert!(app.contains(r#"$("copy-code").addEventListener("click", copyCode);"#));
    assert!(app.contains(r#"$("download-code").addEventListener("click", downloadCode);"#));
}

/// FORMATS 71.41: the page loads PB's callback URLs only from the box (/.well-known/keys-page), before it reads a
/// link. It has no list of its own: none from the box refuses every link.
#[test]
fn link_callbacks_come_from_the_box_before_start() {
    let app = text("/app.js");
    assert!(app.contains(r#"fetch("/.well-known/keys-page""#));
    assert!(app.contains("linkCallbacks = core.configCallbacks(j && j.link_callbacks);"));
    assert!(app.contains("let linkCallbacks = [];"));
    let core = text("/core.js");
    assert!(!core.contains("LINK_CALLBACKS") && !core.contains("linkCallbacks("));
    assert!(app.contains("core.parseLink(location.hash, linkCallbacks)"));
    assert!(app
        .trim_end()
        .ends_with("loadLinkCallbacks().finally(start);"));
}

/// The page never treats a
/// stored identity as "yours". It offers exactly one thing: a known account "Use your trading key", a new one creating
/// it, never a choice of the two; an identity is shown, filled or sent only once a passkey was asserted
/// in this visit (`proven`, memory only).
#[test]
fn a_stored_identity_is_never_preselected() {
    let app = text("/app.js");
    let html = text("/");
    for id in ["choose", "use-passkey", "choose-msg"] {
        assert!(html.contains(&format!(r#"id="{id}""#)), "{id}");
    }
    assert!(html.contains("Use your trading key"));
    for gone in ["new-passkey", "already have", "Create a new"] {
        assert!(!html.contains(gone) && !app.contains(gone), "{gone}");
    }
    // The old "Send my identity to PB" (sent the stored identity) is gone, and so is the stored "current identity".
    assert!(!html.contains("link-identity") && !app.contains("link-identity"));
    assert!(!app.contains("mine("));
    assert!(!app.contains("localStorage.getItem(STORE)"));
    // The only allowCredentials in the page's own code is the registration's possession proof of the passkey just
    // created; statements and rule books go through core.provenGet (the passkey proved in this visit).
    assert_eq!(app.matches("allowCredentials").count(), 1);
    assert!(app.contains("allowCredentials: [{ type: \"public-key\", id: cred.rawId }]"));
    assert_eq!(app.matches("core.provenGet(").count(), 2); // a statement and a rule book (My events is gone)
    assert!(app.contains("core.discoverableGet("));
    // Every identity use reads `proven`, set only after an assertion in this visit.
    assert_eq!(app.matches("proven = {").count(), 2);
    assert!(app.contains("let proven = null;"));
    assert!(!app.contains("sessionStorage.setItem(KNOWN"));
}

/// "← Back to PB" on every screen, a plain link to PB's root. It sits in the
/// header, outside every `main > section`, so no screen (choose, connect, review, done, …) hides it; the
/// static HTML carries no address (core.pbHome sets the root of the configured PB origin), and the CSP is unchanged.
#[test]
fn back_to_pb_is_a_plain_link_in_the_header_on_every_screen() {
    let index = text("/");
    let header =
        &index[index.find("<header>").expect("header")..index.find("</header>").expect("/header")];
    assert!(header.contains(
        r#"<p id="pb-home-bar" hidden><a id="pb-home" rel="noreferrer">← Back to PB</a></p>"#
    ));
    assert_eq!(index.matches("id=\"pb-home\"").count(), 1);
    let main = &index[index.find("<main>").expect("main")..];
    assert!(!main.contains("pb-home"));
    let app = text("/app.js");
    assert!(app.contains("const home = core.pbHome(linkCallbacks, link);"));
    assert!(app.contains("$(\"pb-home\").href = home;"));
    assert!(app.contains("  showLink();\n  showPbHome();\n"));
    assert_eq!(
        CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
}

/// Security pass (LOW): "← Back to PB" ends any link kept in the tab, so a later visit never resumes it.
#[test]
fn back_to_pb_ends_the_kept_link() {
    let app = text("/app.js");
    assert!(app.contains(
        "$(\"pb-home\").addEventListener(\"click\", () => {\n  // Going back to PB ends any link in this tab: a later visit never resumes its state or challenge.\n  sessionStorage.removeItem(LINK_STORE);\n});"
    ));
}

/// "Lock this key to exactly this IP: <door IP>" on the connect form, from the box's measured
/// config (`/.well-known/keys-page` `door_ips`), never from PB or a link; hidden when none is configured; a copy button.
#[test]
fn the_connect_form_shows_the_door_ip_from_the_box_config_only() {
    let index = text("/");
    let form = &index[index
        .find("<form id=\"connect-form\"")
        .expect("connect form")..];
    let form = &form[..form.find("</form>").expect("/form")];
    assert!(form.contains(
        r#"<p id="door-ip-bar" hidden><span id="door-ip"></span> <button type="button" id="copy-door-ip" class="quiet">Copy</button></p>"#
    ));
    let app = text("/app.js");
    assert!(app.contains("doorIps = core.configDoorIps(j && j.door_ips);"));
    // One source: the declaration (empty) and the config read, nothing else assigns it.
    assert!(app.contains("let doorIps = [];"));
    assert_eq!(
        app.matches("doorIps = ").count(),
        2,
        "door_ips has one source"
    );
    assert!(app.contains("$(\"door-ip\").textContent = line;"));
    assert!(app.contains("$(\"copy-door-ip\").addEventListener(\"click\", copyDoorIps);"));
}

/// The page offers no "My events" and no "Back to PB without a change" (keys-page ruling): neither the
/// elements, nor their handlers, nor the #my-events route. "← Back to PB" stays the one way back.
#[test]
fn no_my_events_and_no_back_without_a_change() {
    let index = text("/");
    let app = text("/app.js");
    for gone in [
        "events-open",
        "id=\"events",
        "events-list",
        "My events",
        "link-back",
        "without a change",
    ] {
        assert!(!index.contains(gone), "index.html still has {gone}");
    }
    for gone in [
        "events-open",
        "eventsOpen",
        "eventsSign",
        "isMyEventsRoute",
        "My events",
        "link-back",
        "linkBack",
        "./verify.js",
    ] {
        assert!(!app.contains(gone), "app.js still has {gone}");
    }
    assert!(index.contains(r#"<a id="pb-home" rel="noreferrer">← Back to PB</a>"#));
}

/// No password field anywhere (keys-page ruling): secrets are text fields shown as dots, never offered for saving
/// by the browser, never spell-checked or auto-capitalised.
#[test]
fn no_password_inputs_and_secrets_are_masked_text() {
    let index = text("/");
    assert!(
        !index.to_lowercase().contains("type=\"password\""),
        "a password input"
    );
    assert!(
        !index.to_lowercase().contains("type=password"),
        "a password input"
    );
    for id in ["old-code", "connect-secret", "connect-passphrase"] {
        let field = format!(
            r#"<input id="{id}" type="text" class="masked" autocomplete="off" spellcheck="false" autocapitalize="off">"#
        );
        assert!(index.contains(&field), "{id}");
    }
    assert!(text("/style.css")
        .contains("input.masked { -webkit-text-security: disc; text-security: disc; }"));
    assert!(!text("/app.js").contains("\"password\""));
}

/// The name is "Caphub keys" everywhere the person sees it; the passkey's RP id stays the keys host.
#[test]
fn caphub_keys_naming_and_rp_id_unchanged() {
    let index = text("/");
    let app = text("/app.js");
    let core = text("/core.js");
    assert!(index.contains("<title>Caphub keys</title>"));
    assert!(index.contains("<h1><img src=\"/logo.png\" alt=\"\" width=\"24\" height=\"24\" class=\"logo\"> Caphub keys</h1>"));
    assert!(app.contains(r#"rp: { id: KEYS_HOST, name: "Caphub keys" },"#));
    assert!(app.contains(r#""Caphub keys recovery code\n\n""#));
    assert!(core.contains(r#"displayName: "Caphub trading key, " + tag"#));
    for (name, body) in [("index.html", &index), ("app.js", &app), ("core.js", &core)] {
        assert!(!body.contains("CapHub"), "{name} still says CapHub");
    }
    assert_eq!(app.matches("rp: {").count(), 1);
}

/// Registration shows which of three steps the person is on, in exactly these words; the confirm button is the one
/// primary action at step 3 and gets the focus.
#[test]
fn registration_steps_are_labelled_one_to_three() {
    let index = text("/");
    let app = text("/app.js");
    assert!(index.contains(
        r#"<h2 id="register-title">Trading key: step 1 of 3 – Save your recovery code</h2>"#
    ));
    assert!(app.contains(
        r#"const STEPS = ["Save your recovery code", "Create it", "Confirm it once more"];"#
    ));
    assert!(app.contains(r#""Trading key: step " + n + " of 3 – " + STEPS[n - 1]"#));
    assert!(app.contains("    setStep(3);\n    // The only primary action now: the second passkey touch.\n    $(\"register-confirm\").focus();"));
    assert!(app.contains("setStep(e.target.checked ? 2 : 1);"));
    assert!(
        !index.contains("of 2") && !app.contains("of 2"),
        "an old two-step label"
    );
    // At step 3 every other button of the step is quiet (or hidden/disabled): one primary action.
    for id in ["copy-code", "download-code", "new-code"] {
        assert!(
            index.contains(&format!(r#"id="{id}" class="quiet""#)),
            "{id}"
        );
    }
}

/// The Caphub brand colours live in one token file, brand.css, loaded before style.css; style.css defines no colour
/// of its own except the error red.
#[test]
fn brand_tokens_in_one_file() {
    let brand = text("/brand.css");
    for (name, hex) in [
        ("bg", "#0d1117"),
        ("surface", "#161b22"),
        ("surface-2", "#1c232c"),
        ("border", "#30363d"),
        ("text", "#c9d1d9"),
        ("muted", "#8b949e"),
        ("accent", "#5fafd6"),
        ("accent-light", "#9ed7f2"),
        ("accent-dark", "#3f8fb6"),
        ("ink", "#e6edf3"),
    ] {
        assert!(
            brand.contains(&format!("  --brand-{name}: {hex};\n")),
            "{name}"
        );
    }
    let index = text("/");
    let b = index
        .find(r#"<link rel="stylesheet" href="/brand.css">"#)
        .expect("brand.css");
    let s = index
        .find(r#"<link rel="stylesheet" href="/style.css">"#)
        .expect("style.css");
    assert!(b < s, "brand.css must load first");
    let style = text("/style.css");
    let colours: Vec<&str> = style
        .match_indices('#')
        .map(|(i, _)| &style[i..(i + 7).min(style.len())])
        .filter(|c| c[1..].chars().all(|ch| ch.is_ascii_hexdigit()))
        .collect();
    assert_eq!(colours, ["#f0806e"], "style.css defines its own colours");
}

/// The Caphub logo is PB's own file, byte for byte (PB frontend src/assets/logo.png).
#[test]
fn caphub_logo_is_pbs_file_byte_exact() {
    use sha2::{Digest, Sha256};
    let logo = asset("/logo.png").expect("logo");
    assert_eq!(logo.content_type, "image/png");
    assert_eq!(logo.body.len(), 5046);
    let hex: String = Sha256::digest(logo.body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex,
        "1652ecf0fc5dcf15da8c3c4870f99a07ae016f104bbcc1bc061ff00b7409dd50"
    );
    assert!(
        text("/").contains(r#"<img src="/logo.png" alt="" width="24" height="24" class="logo">"#)
    );
}

/// JetBrains Mono, byte-exact from its official 2.304 release (only the weights the page uses: 400 and 700), served by
/// the page itself and kept under its own licence (SIL OFL 1.1: OFL.txt, a licence note, a README line).
#[test]
fn jetbrains_mono_is_the_release_files_under_their_own_licence() {
    use sha2::{Digest, Sha256};
    let hex = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    for (path, len, sha) in [
        (
            "/fonts/JetBrainsMono-Regular.woff2",
            92164,
            "a9cb1cd82332b23a47e3a1239d25d13c86d16c4220695e34b243effa999f45f2",
        ),
        (
            "/fonts/JetBrainsMono-Bold.woff2",
            94588,
            "c503cc5ec5f8b2c7666b7ecda1adf44bd45f2e6579b2eba0fc292150416588a2",
        ),
    ] {
        let a = asset(path).expect(path);
        assert_eq!(a.content_type, "font/woff2");
        assert_eq!(a.body.len(), len, "{path}");
        assert_eq!(hex(a.body), sha, "{path}");
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts");
    let ofl = std::fs::read(dir.join("OFL.txt")).expect("OFL.txt");
    assert_eq!(
        hex(&ofl),
        "30f0c136e3c88e422d0791acd97238870f9054a9729bc34cf2ff0d4ed8cac4ad"
    );
    let note = std::fs::read_to_string(dir.join("LICENSE-NOTE.md")).expect("licence note");
    for want in [
        "OFL-1.1",
        "version 2.304",
        "JetBrainsMono-2.304.zip",
        "OFL.txt",
    ] {
        assert!(note.contains(want), "{want}");
    }
    let readme = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md"),
    )
    .expect("README");
    assert!(readme.contains(
        "The JetBrains Mono font files in `crates/keys-ui/assets/fonts/` keep their SIL Open Font License 1.1."
    ));
    assert!(CONTENT_SECURITY_POLICY.contains("font-src 'self';"));
    // The OFL text and the note are in the repository, never served.
    assert_eq!(asset("/fonts/OFL.txt"), None);
    assert_eq!(asset("/fonts/LICENSE-NOTE.md"), None);
}

/// The recovery sentence, exactly once, right above "Create passkey". It ships
/// only with its proofs: pb-formats tests/recovery_code_redaction.rs, box-main
/// tests/recovery_code_never_logged.rs and box-rulebook's
/// spec_recovery_written_to_s3_with_ledger_down_kills_the_old_code.
#[test]
fn the_recovery_sentence_sits_above_create_passkey() {
    let index = text("/");
    let want = "<p id=\"never-stored\">Next, your device asks to save your trading key (a passkey). Caphub never stores your recovery code while it can be used: only you have it.</p>";
    assert_eq!(index.matches(want).count(), 1);
    assert_eq!(index.matches("never stores").count(), 1);
    let at = index.find(want).unwrap();
    let create = index.find("id=\"register\"").unwrap();
    assert!(at < create);
    assert!(!index[at..create].contains("<section"));
}

/// style.css without its comments.
fn style_rules() -> String {
    let mut s = text("/style.css").to_owned();
    while let Some(a) = s.find("/*") {
        let b = s[a..].find("*/").expect("closed comment") + a + 2;
        s.replace_range(a..b, "");
    }
    s
}

/// WCAG 2 relative luminance of `#rrggbb`.
fn luminance(hex: &str) -> f64 {
    let c = |i: usize| {
        let v = f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * c(1) + 0.7152 * c(3) + 0.0722 * c(5)
}

fn brand_token(name: &str) -> &'static str {
    let b = text("/brand.css");
    let at = b
        .find(&format!("--{name}: "))
        .unwrap_or_else(|| panic!("{name}"));
    let v = &b[at + name.len() + 4..];
    &v[..v.find(';').unwrap()]
}

/// Brand: every font is the brand font, every colour a brand token (the one exception: --bad, the
/// page's own error red), links in the light accent, readable on the background (WCAG AA 4.5:1).
#[test]
fn style_uses_only_brand_fonts_and_colours() {
    let css = style_rules();
    // Every font family: `font-family: var(--brand-font)`, or a `font:` shorthand ending in it or `inherit`.
    for (at, _) in css.match_indices("font") {
        let rest = &css[at..];
        let decl = &rest[..rest.find([';', '}']).unwrap()];
        if decl.starts_with("font-family:") {
            assert_eq!(decl, "font-family: var(--brand-font)");
        } else if decl.starts_with("font:") {
            assert!(
                decl.ends_with("var(--brand-font)") || decl == "font: inherit",
                "{decl}"
            );
        }
    }
    for gone in ["ui-monospace", "monospace", "sans-serif", "serif"] {
        assert!(!css.contains(gone), "{gone}");
    }
    // The UA gives code and pre a monospace face of its own: overridden.
    assert!(css.contains("pre, code { font-family: var(--brand-font); }"));
    // Colours: no literal except the documented error red.
    let literal = css.replace("--bad: #f0806e;", "");
    assert!(!literal.contains('#'), "a colour literal outside brand.css");
    for f in ["rgb(", "rgba(", "hsl(", "hsla(", "color("] {
        assert!(!literal.contains(f), "{f}");
    }
    // Links: the light accent, visited too.
    assert!(css.contains("a, a:visited { color: var(--accent-light); }"));
    assert!(css.contains("--accent-light: var(--brand-accent-light);"));
    let bg = luminance(brand_token("brand-bg"));
    for fg in [brand_token("brand-accent-light"), "#f0806e"] {
        let ratio = (luminance(fg) + 0.05) / (bg + 0.05);
        assert!(ratio >= 4.5, "{fg} on the background: {ratio:.2}");
    }
}

/// Light theme: follows the browser's setting unless the box serves the page in PB's theme, has a light value for every brand colour style.css uses, and
/// keeps text, links, errors and buttons readable (WCAG AA 4.5:1).
#[test]
fn light_theme_covers_every_colour_the_page_uses() {
    let (light, css) = (text("/light.css"), style_rules());
    for own in ["color-scheme: light;", "--bad: #a94817;"] {
        assert!(light.contains(own), "{own}");
    }
    let token = |name: &str| {
        let at = light
            .find(&format!("--brand-{name}: "))
            .unwrap_or_else(|| panic!("no light value for {name}"));
        let v = &light[at + name.len() + 10..];
        &v[..v.find(';').unwrap()]
    };
    for (at, _) in css.match_indices("var(--brand-") {
        let name = &css[at + 12..];
        let name = &name[..name.find(')').unwrap()];
        if name != "font" {
            token(name);
        }
    }
    let ratio = |a: &str, b: &str| {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    };
    for fg in ["text", "muted", "ink", "accent", "accent-light"].map(token) {
        let r = ratio(fg, token("bg"));
        assert!(r >= 4.5, "{fg} on the light background: {r:.2}");
    }
    let r = ratio("#a94817", token("bg"));
    assert!(r >= 4.5, "errors on the light background: {r:.2}");
    // After style.css, so its values win; only while the media matches.
    let index = text("/");
    let link = r#"<link rel="stylesheet" href="/light.css" media="(prefers-color-scheme: light)">"#;
    assert_eq!(index.matches(link).count(), 1);
    assert!(index.find("/style.css").unwrap() < index.find(link).unwrap());
    // PB's theme changes that one attribute and nothing else.
    for (theme, media) in [(Theme::Light, "all"), (Theme::Dark, "not all")] {
        let page = std::str::from_utf8(index_in(theme).body).unwrap();
        assert_eq!(
            page,
            index.replace(
                "media=\"(prefers-color-scheme: light)\"",
                &format!("media=\"{media}\"")
            )
        );
        assert_ne!(page, index);
        assert_eq!(
            index_in(theme).content_type,
            keys_ui::asset("/").unwrap().content_type
        );
    }
    // The page has no switch of its own and stores nothing.
    for p in ["/app.js", "/core.js"] {
        assert!(!text(p).contains("theme"), "{p}");
    }
}

/// The secret inputs keep exactly their font and colour (the masking proof stays valid): they
/// inherit the body's brand font and text colour (font: inherit; color: inherit).
#[test]
fn inputs_keep_their_font_and_colour() {
    let css = style_rules();
    assert!(css.contains("body { margin: 0 auto; max-width: 44rem; padding: 1.5rem 1rem 3rem; font: 15px/1.55 var(--brand-font); color: var(--fg); background: var(--bg); }"));
    assert!(css.contains("input:not([type=checkbox]), select { display: block; width: 100%; margin-top: .25rem; padding: .5rem; font: inherit; color: inherit; background: var(--bg); border: 1px solid var(--line); border-radius: 0; }"));
    // No other rule names an input.
    assert_eq!(
        css.matches("input").count(),
        2,
        "input:not(…) and input.masked only"
    );
}

/// Every text field (inputs and selects) has square corners, so the field is
/// rasterised identically before and after the first keystroke (no anti-aliased arc); buttons keep
/// 6px. Only one rule styles fields, and nothing else rounds them.
#[test]
fn fields_have_square_corners_and_buttons_round_ones() {
    let css = style_rules();
    let rules: Vec<&str> = css
        .split('}')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .collect();
    let fields: Vec<&&str> = rules
        .iter()
        .filter(|r| {
            let sel = &r[..r.find('{').unwrap()];
            sel.contains("input") || sel.contains("select") || sel.contains("textarea")
        })
        .collect();
    assert_eq!(fields.len(), 2, "{fields:?}");
    for r in &fields {
        let radius = r.matches("border-radius").count();
        if r.starts_with("input:not([type=checkbox]), select {") {
            assert_eq!(radius, 1);
            assert!(r.contains("border-radius: 0;"), "{r}");
        } else {
            assert_eq!(radius, 0, "{r}");
        }
    }
    let button = rules.iter().find(|r| r.starts_with("button {")).unwrap();
    assert!(button.contains("border-radius: 6px;"));
    // No rule for every element (`*`) rounds anything.
    for r in rules.iter().filter(|r| r.starts_with('*')) {
        assert!(!r.contains("border-radius"), "{r}");
    }
}

/// The entry page: empty, no inline script or style, one file of its own, and its script never shows or keeps the ticket.
#[test]
fn the_entry_page_is_empty_and_loads_only_its_script() {
    let html = std::str::from_utf8(keys_ui::ENTER.body).unwrap();
    assert!(html.contains("<body></body>"));
    assert_eq!(html.matches("<script").count(), 1);
    assert!(html.contains(r#"<script type="module" src="/enter.js"></script>"#));
    assert!(!html.contains("style") && !has_handler_attribute(html));
    let js = std::str::from_utf8(keys_ui::ENTER_SCRIPT.body).unwrap();
    for bad in [
        "http://",
        "https://",
        "innerHTML",
        "document.write",
        "Storage",
        "document.cookie",
        "console.",
    ] {
        assert!(!js.contains(bad), "{bad}");
    }
    assert!(js.contains(r#"history.replaceState(null, "", "/enter");"#));
    assert_eq!(js.matches("fetch(").count(), 1);
    // Not among the page's own files, which need a visit.
    for p in ["/enter", "/enter.js", "/enter.html"] {
        assert_eq!(asset(p), None, "{p}");
    }
}
