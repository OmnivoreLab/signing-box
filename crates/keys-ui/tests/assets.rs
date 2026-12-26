//! The keys page is self-contained and static (static assets only, no
//! framework runtime in the enclave). Test names carry the rule they cover.

use keys_ui::{asset, CONTENT_SECURITY_POLICY, PATHS};

fn text(path: &str) -> &'static str {
    std::str::from_utf8(asset(path).unwrap().body).unwrap()
}

/// The register button says "Continue" when its press only fetches PB's one-time code (a new person's first link), so the
/// second, real "Issue the trading key" doesn't look like a repeat of a failed first press; the same condition decides both.
#[test]
fn the_register_button_says_continue_before_the_hop() {
    let js = text("/app.js");
    assert!(js.contains(
        r#"$("register").textContent = hopsFirst() ? "Continue" : "Issue the trading key";"#
    ));
    assert!(js.contains("if (hopsFirst()) return toChallenge();"));
    assert_eq!(
        js.matches("link.op === \"identity\" && link.newUser && !link.challenge")
            .count(),
        1
    );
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
    // No absolute URL anywhere: PB's callbacks come only from the box's config.
    for p in PATHS
        .into_iter()
        .filter(|p| !p.ends_with(".png") && !p.ends_with(".woff2"))
    {
        let mut t = text(p).to_owned();
        // The only url(): brand.css's one font file, served by the page itself.
        if p == "/brand.css" {
            let u = "url(\"/fonts/jetbrains-mono-latin-variable.woff2\")";
            assert_eq!(t.matches(u).count(), 1, "{u}");
            t = t.replacen(u, "", 1);
        }
        // The one http:// is SVG's namespace name (createElementNS), not an address anything is loaded from.
        if p == "/app.js" || p == "/sidebar.js" {
            t = t.replacen("const NS = \"http://www.w3.org/2000/svg\";", "", 1);
        }
        for bad in ["http://", "https://", "//cdn", "@import", "url("] {
            assert!(!t.contains(bad), "{p} contains {bad}");
        }
    }
    // Every file the page references is one it serves.
    let index = text("/");
    for r in [
        "/brand.css",
        "/style.css",
        "/light.css",
        "/theme.js",
        "/app.js",
    ] {
        assert!(index.contains(&format!("\"{r}\"")), "{r}");
    }
    assert!(text("/app.js").contains("from \"./core.js\""));
    assert!(text("/app.js").contains("import { mountSidebar } from \"./sidebar.js\";"));
    assert!(index.contains(r#"<link rel="stylesheet" href="/sidebar.css">"#));
    // sidebar.js imports nothing: the same bytes work on the ledger's pages and the docs. Comments out first (one names
    // how a page imports it); then no line may start with an import statement, and no dynamic import( either.
    let code: String = text("/sidebar.js")
        .lines()
        .filter(|l| {
            !l.trim_start().starts_with("//")
                && !l.trim_start().starts_with('*')
                && !l.trim_start().starts_with("/*")
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code
        .lines()
        .any(|l| l.trim_start().starts_with("import ") || l.trim_start().starts_with("import{")));
    assert!(!code.contains("import("));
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
    // Two scripts, both files of the page: theme.js first (classic, so it runs before the first paint), then app.js.
    assert_eq!(index.matches("<script").count(), 2);
    assert!(index.contains("<script src=\"/theme.js\"></script>\n"));
    assert!(index.contains("<script type=\"module\" src=\"/app.js\"></script>"));
    assert!(index.find("/theme.js").unwrap() < index.find("rel=\"stylesheet\"").unwrap());
    assert!(!index.contains("<style") && !index.contains(" style="));
    assert!(!has_handler_attribute(index), "inline event handlers");
    for p in ["/app.js", "/core.js", "/sidebar.js", "/theme.js"] {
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
fn the_page_never_sends_a_label_and_never_stores_a_secret() {
    let core = text("/core.js");
    assert!(core.contains("label: null"));
    let app = text("/app.js");
    // Only credential id -> identity hints are kept in the browser (never a "current" identity).
    assert_eq!(app.matches("localStorage.setItem").count(), 1);
    // A statement from a link is flagged on the review screen.
    // No sentence about the link or the pasted secret on Review: the page says what is signed.
    assert!(!app.contains("review-link") && !text("/").contains("review-link"));
    assert!(!app.contains("Your pasted secret goes only to the box"));
    assert!(app.contains("saveKnown(core.addKnown(known(), reg.credential_id, out.identity));"));
    // The box answers only a browser on a visit, so its cookie goes with every request, and to this host only.
    // Every fetch of app.js: same-origin. The one cross-origin read, the ledger's checks of the box without any cookie
    // (credentials omit), is sidebar.js's, its only fetch.
    assert_eq!(app.matches("credentials: \"omit\"").count(), 0);
    assert_eq!(
        app.matches("credentials: \"same-origin\"").count(),
        app.matches("fetch(").count()
    );
    let sb = text("/sidebar.js");
    assert_eq!(sb.matches("fetch(").count(), 1);
    assert_eq!(sb.matches("credentials: \"omit\"").count(), 1);
    assert!(sb.contains("const r = await fetch(url, {\n      method: \"GET\", mode: \"cors\", credentials: \"omit\""));
    assert!(
        !sb.contains("localStorage")
            && !sb.contains("sessionStorage")
            && !sb.contains("document.cookie")
    );
    assert!(!app.contains("credentials: \"include\""));
    assert!(!app.contains("document.cookie"), "no script ever reads it");
}

#[test]
fn referrer_policy() {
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
        ("function sign() {", "promptGet("),
        ("function approveRuleBook() {", "promptGet("),
        (
            "function promptGet(options) {",
            "navigator.credentials.get(",
        ),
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
    // The button asks first while a code is shown; register() then runs in "Yes, continue"'s own click (the passkey
    // prompt keeps its user activation), and directly in the button's click otherwise.
    assert!(app.contains("$(\"code-confirm-yes\").addEventListener(\"click\", () => {\n  $(\"code-confirm\").hidden = true;\n  setStep(2);\n  register();\n});"));
    assert!(app.contains("    return;\n  }\n  register();\n});"));
    assert!(
        app.contains(r#"$("register-confirm").addEventListener("click", confirmRegistration);"#)
    );
}

/// The recovery code can be copied (it is shown once); there is no download. Copy and another code are icon buttons with
/// an inline SVG (nothing loaded), an accessible name and a tooltip.
#[test]
fn the_recovery_code_can_be_copied_with_icon_buttons() {
    let html = text("/");
    for (id, name) in [("copy-code", "Copy"), ("new-code", "Another code")] {
        let tag = format!(
            r#"<button type="button" id="{id}" class="quiet icon" aria-label="{name}" title="{name}"><svg "#
        );
        assert!(html.contains(&tag), "{id}");
    }
    assert!(html.contains(r#"id="register-confirm""#));
    // The two icons, and the one drawn arrow of "Back to PB" (the same in every state); no other inline SVG.
    // Also the menu button's user icon (PB's UserCircle; no caret, as PB). The menu's own icons are built by app.js.
    // And: the IP's copy icon + its tick, the two address (i) icons, the IP's (i), the recovery-code dialog's
    // copy and new-code icons; and (v14) Done's two copy buttons under Details, each its copy icon + its tick.
    assert_eq!(html.matches("<svg ").count(), 15);
    for id in ["copy-done-statement", "copy-done-key"] {
        let at = html
            .find(&format!(r#"id="{id}" class="copy-icon""#))
            .expect(id);
        assert!(
            html[at..].find(r#"<svg class="glyph" "#).unwrap()
                < html[at..].find(r#"<svg class="tick" "#).unwrap(),
            "{id}"
        );
        assert!(
            html[at..].find(r#"<svg class="tick" "#).unwrap()
                < html[at..].find("</button>").unwrap(),
            "{id}"
        );
    }
    assert_eq!(
        html.matches(r#"<svg class="user" viewBox="0 0 24 24" width="24" height="24" "#)
            .count(),
        1
    );
    assert_eq!(html.matches(r#"<svg class="caret" "#).count(), 0);
    assert_eq!(
        html.matches(r#"<a id="pb-home" rel="noreferrer"><svg class="arrow" "#)
            .count(),
        1
    );
    assert!(!html.contains("xlink:href") && !html.contains("<use") && !html.contains("<image"));
    let app = text("/app.js");
    assert!(app.contains("navigator.clipboard.writeText(pendingCode)"));
    assert!(app.contains(r#"$("copy-code").addEventListener("click", copyCode);"#));
    assert!(app.contains(r#"b.setAttribute("aria-label", "Copied");"#));
    for gone in [
        "download-code",
        "downloadCode",
        "a.download",
        "createObjectURL",
        "Blob(",
    ] {
        assert!(!html.contains(gone) && !app.contains(gone), "{gone}");
    }
    assert!(text("/style.css").contains("button:focus-visible {"));
}

/// The page loads PB's callback URLs only from the box (/.well-known/keys-page), before it reads a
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
    // v15: start() runs only after the callbacks are loaded and a hand-over fragment was checked with the box;
    // on any failure of that check the page shows the refused link's own screen instead (no start(), nothing kept).
    assert!(app.trim_end().ends_with(
        "loadLinkCallbacks()\n  .then(checkFragment, checkFragment)\n  .then((counts) => (counts ? start() : showRefusedLink()), showRefusedLink);"
    ));
    assert!(!app.contains("loadLinkCallbacks().finally(start);"));
    // The refused link's own screen: its title and line, nothing else (no button that starts a passkey prompt; the
    // header's "Back to Caphub" is the only way on).
    let html = include_str!("../assets/index.html");
    let at = html
        .find("<section id=\"link-refused\" hidden>")
        .expect("the refused-link screen");
    let section = &html[at..at + html[at..].find("</section>").unwrap()];
    assert!(section
        .contains("<h2 id=\"link-refused-title\" tabindex=\"-1\">This link can't be used</h2>"));
    assert!(section.contains("<p class=\"lead\">Start again in Caphub.</p>"));
    assert!(
        !section.contains("<button") && !section.contains("<a "),
        "nothing to press there: {section}"
    );
}

/// The page never treats a
/// stored identity as "yours". It offers exactly one thing: a known account "Use trading key", a new one creating
/// it, never a choice of the two. A stored identity is never SHOWN or SENT before a passkey was asserted in this visit
/// (`proven`, memory only). A statement may be BUILT with the browser's recorded identity (one prompt, at signing), but
/// it reaches the box only signed by that identity's own key, and the page checks the answering key is exactly that one.
#[test]
fn a_stored_identity_is_never_preselected() {
    let app = text("/app.js");
    let html = text("/");
    for id in ["choose", "use-passkey", "choose-msg"] {
        assert!(html.contains(&format!(r#"id="{id}""#)), "{id}");
    }
    assert!(html.contains(r#"<button type="button" id="use-passkey">Use trading key</button>"#));
    assert!(html.contains("<h2>Confirm it's you</h2>"));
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
    // A statement and a rule book, both prepared through one function before their click (My events is gone).
    assert_eq!(app.matches("core.provenGet(").count(), 1);
    assert!(app.contains("prepareSign(statement, pending, \"sign\");"));
    assert!(app.contains("prepareSign(ruleBookApproval.statement, ruleBookApproval, \"rb-sign\");"));
    assert!(app.contains("core.discoverableGet("));
    // Every identity use reads `proven`: set after an assertion in this visit, or (the one-prompt case) from the
    // browser's own record, then used only through a signature by exactly that key.
    assert_eq!(app.matches("proven = {").count(), 3);
    assert!(app.contains("    proven = { ...one, assumed: true };"));
    assert!(app.contains("let proven = null;"));
    assert!(!app.contains("sessionStorage.setItem(KNOWN"));
}

/// "← Back to PB" on every screen, a plain link to PB's root. It sits in the
/// header, outside every `main > section`, so no screen (choose, connect, review, done, …) hides it; the
/// static HTML carries no address (core.pbHome sets the root of the configured PB origin), and the CSP is unchanged.
#[test]
fn back_to_pb_is_a_plain_link_in_the_header_on_every_screen() {
    let index = text("/");
    let header = &index[index.find("<header class=\"topbar\">").expect("header")
        ..index.find("</header>").expect("/header")];
    // PB's bar: the title and the account menu; the logo (a link to PB's root, the same address) is the sidebar's top,
    // once, before the bar.
    assert!(!index.contains("pb-logo"));
    let sb = text("/sidebar.js");
    assert_eq!(sb.matches(r#"h("a", { id: "pb-logo", class: "logo-field", rel: "noreferrer", "aria-label": "Caphub" }, [h("img", { src: logo, alt: "", width: "24", height: "24", class: "logo" })])"#).count(), 1);
    assert!(sb.contains("  document.body.prepend(asideOf(logo));\n"));
    assert!(header.contains(r#"<h1 class="bar-title">Signing box</h1>"#));
    assert!(header.contains(r#"<ul id="account-list" role="menu" aria-label="Menu"></ul>"#));
    assert!(!header.contains("pb-home"));
    // "Back to PB" sits first in main, above every screen, outside every section.
    let main = &index[index.find("<main>").expect("main")..];
    assert!(main.contains(
        r#"<p id="pb-home-bar" class="backbar" hidden><a id="pb-home" rel="noreferrer"><svg class="arrow" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M13 8H3M7 4L3 8l4 4"/></svg> Back to Caphub</a></p>"#
    ));
    assert_eq!(index.matches("id=\"pb-home\"").count(), 1);
    assert!(main.find("pb-home-bar").unwrap() < main.find("<section").unwrap());
    let app = text("/app.js");
    assert!(app.contains("const home = core.pbHome(linkCallbacks, link);"));
    // "Back to PB" and the logo are the same way back.
    assert!(app.contains("  for (const id of [\"pb-home\", \"pb-logo\"]) {\n    if (home) $(id).href = home;\n    else $(id).removeAttribute(\"href\");"));
    assert!(app.contains("  showRecoverReturn();\n  showPbHome();\n"));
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
        "  // Going back to PB ends any link in this tab: a later visit never resumes its state or challenge.\n  sessionStorage.removeItem(LINK_STORE);\n});"
    ));
}

/// "Lock this key to exactly this IP: <door IP>" on the connect form, from the box's measured
/// config (`/.well-known/keys-page` `door_ips`), never from PB or a link; hidden when none is configured; a copy button.
#[test]
fn the_connect_form_shows_the_door_ip_from_the_box_config_only() {
    let index = text("/");
    // The connect screen (since v12 the key's rules, the IP line included, stand above the form).
    let form = &index[index
        .find("<section id=\"connect\"")
        .expect("connect screen")..];
    let form = &form[..form.find("</section>").expect("/section")];
    assert!(form.contains(
        r#"<li id="door-ip-bar" hidden><span id="door-ip"></span><span class="ip-keep"><span id="door-ip-last"></span> <button type="button" id="copy-door-ip" class="copy-icon" aria-label="Copy" title="Copy"><svg class="glyph" viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15.75 17.25v3.375c0 .621-.504 1.125-1.125 1.125h-9.75a1.125 1.125 0 0 1-1.125-1.125V7.875c0-.621.504-1.125 1.125-1.125H6.75a9.06 9.06 0 0 1 1.5.124m7.5 10.376h3.375c.621 0 1.125-.504 1.125-1.125V11.25c0-4.46-3.243-8.161-7.5-8.876a9.06 9.06 0 0 0-1.5-.124H9.375c-.621 0-1.125.504-1.125 1.125v3.5m7.5 10.375H9.375a1.125 1.125 0 0 1-1.125-1.125v-9.25m12 6.625v-1.875a3.375 3.375 0 0 0-3.375-3.375h-1.5a1.125 1.125 0 0 1-1.125-1.125v-1.5a3.375 3.375 0 0 0-3.375-3.375H9.75"/></svg><svg class="tick" viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m4.5 12.75 6 6 9-13.5"/></svg></button> <span class="info"><button type="button" class="info-icon" aria-label="About this IP""#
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
    assert!(app.contains("  $(\"door-ip\").textContent = line.slice(0, at);\n  $(\"door-ip-last\").textContent = line.slice(at);\n"));
    // "A key with other permissions or another IP is refused." only behind the IP's (i), right after the copy icon:
    // the same component as the address's (i), no line of its own. Bybit's password rule rides in the same tip, in
    // its own span that app.js shows for Bybit only (v14).
    let tip = r#"<span id="door-ip-tip" class="tip" role="tooltip">A key with other permissions or another IP is refused.<span id="door-ip-bybit" hidden> Bybit stops this key 7 days after you change your Bybit password. Then connect a new key.</span></span></span></span></li>"#;
    assert!(form.contains(tip));
    assert_eq!(
        index
            .matches("A key with other permissions or another IP is refused.")
            .count(),
        1
    );
    assert!(form.contains(r#"</button> <span class="info"><button type="button" class="info-icon" aria-label="About this IP" aria-describedby="door-ip-tip" aria-expanded="false">"#));
    assert!(text("/style.css").contains(".ip-keep { white-space: nowrap; }"));
    assert!(app.contains("$(\"copy-door-ip\").addEventListener(\"click\", copyDoorIps);"));
    // The Bybit line is in the page once and shown only while Bybit is the exchange.
    assert_eq!(index.matches(r#"id="door-ip-bybit""#).count(), 1);
    assert!(app.contains("  $(\"door-ip-bybit\").hidden = exchange !== \"bybit\";\n"));
}

/// The page offers no "My events" and no "Back to PB without a change": neither the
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
    assert!(index.contains(r#"<a id="pb-home" rel="noreferrer"><svg class="arrow" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M13 8H3M7 4L3 8l4 4"/></svg> Back to Caphub</a>"#));
}

/// No password field anywhere: secrets are text fields shown as dots, never offered for saving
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
    // The logo at the top of PB's sidebar (sidebar.js; its name is the link's aria-label, the image itself is decorative); the bar's title "Signing box".
    assert!(
        text("/sidebar.js").contains(r#""aria-label": "Caphub" }, [h("img", { src: logo, alt: """#)
    );
    assert!(index.contains("<h1 class=\"bar-title\">Signing box</h1>"));
    assert!(app.contains(r#"rp: { id: KEYS_HOST, name: "Caphub keys" },"#));
    assert!(core.contains(r#"displayName: "Caphub trading key, " + tag"#));
    for (name, body) in [("index.html", &index), ("app.js", &app), ("core.js", &core)] {
        assert!(!body.contains("CapHub"), "{name} still says CapHub");
    }
    assert_eq!(app.matches("rp: {").count(), 1);
}

/// Registration is step 3 of the account's three, shown in one static bar; its own parts are 3a-3c, not a second numbering; the confirm button is the one
/// primary action at step 3 and gets the focus.
#[test]
fn registration_is_step_three_with_parts_a_to_c() {
    let index = text("/");
    let app = text("/app.js");
    assert!(index
        .contains(r#"<p class="substep" id="register-title">3a · Save your recovery code</p>"#));
    assert!(!index.contains("Three steps to secure your account."));
    for (state, label) in [("done", "Governance key"), ("done", "Trading key")] {
        assert!(index.contains(&format!(r#"<li class="{state}"><span>{label}</span></li>"#)));
    }
    assert!(index.contains(
        r#"<li class="current" aria-current="step"><span>Recovery &amp; passkey</span></li>"#
    ));
    // Static: nothing in the bar links anywhere or skips a step.
    let bar = &index[index.find(r#"<div id="progress""#).expect("bar")..];
    let bar = &bar[..bar.find("</div>").expect("/bar")];
    assert!(!bar.contains("<a") && !bar.contains("<button") && !bar.contains("href"));
    // "Step 3 of 3" once, inside the bar (so only with it: the sign-up), as on Caphub's steps 1 and 2.
    assert_eq!(index.matches("of 3").count(), 1, "one step line");
    assert!(bar.contains(r#"<p class="step-count" id="step-count">Step 3 of 3</p>"#));
    assert!(!app.contains("of 3"), "no step line made by the script");
    assert!(app.contains(
        r#"const STEPS = ["Save your recovery code", "Issue the trading key", "Confirm it once more"];"#
    ));
    assert!(app.contains(r#""3" + "abc"[n - 1] + " · " + STEPS[n - 1]"#));
    assert!(app.contains("    setStep(3);\n    // The only primary action now: the second passkey touch.\n    $(\"register-confirm\").focus();"));
    // No checkbox any more: "Yes, continue" in the recovery-code dialog moves to 3b and goes on.
    assert!(app.contains("  $(\"code-confirm\").hidden = true;\n  setStep(2);\n  register();"));
    // Registration has no two-step label any more ("of 2" is only the connect's Step 1/2 of 2, review-step).
    let set_step = &app[app.find("function setStep(n) {").expect("setStep")..];
    let set_step = &set_step[..set_step.find("\n}").expect("end")];
    assert!(
        !index.contains("of 2") && !set_step.contains("of 2"),
        "an old two-step label"
    );
    assert_eq!(app.matches("of 2").count(), 1, "only review-step says of 2");
    // At step 3 every other button of the step is quiet (or hidden/disabled): one primary action.
    for id in ["copy-code", "new-code"] {
        assert!(
            index.contains(&format!(r#"id="{id}" class="quiet icon""#)),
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
    let sb = text("/sidebar.js");
    assert!(sb
        .contains(r#"h("img", { src: logo, alt: "", width: "24", height: "24", class: "logo" })"#));
    assert!(sb.contains(r#"keysPage = false, logo = "/logo.png" } = {}) {"#));
}

/// JetBrains Mono, byte-exact PB's own variable file (every page draws the same font: 400 to 700), served by the page
/// itself and kept under its own licence (SIL OFL 1.1: OFL.txt, a licence note, a README line).
#[test]
fn jetbrains_mono_is_the_release_files_under_their_own_licence() {
    use sha2::{Digest, Sha256};
    let hex = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    let path = "/fonts/jetbrains-mono-latin-variable.woff2";
    let a = asset(path).expect(path);
    assert_eq!(a.content_type, "font/woff2");
    assert_eq!(a.body.len(), 31432, "{path}");
    assert_eq!(
        hex(a.body),
        "83c005d49d8a6a50474c73a5a36ac0468076e9c4a29da7bdb14995d80560a5be",
        "{path}"
    );
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts");
    let ofl = std::fs::read(dir.join("OFL.txt")).expect("OFL.txt");
    assert_eq!(
        hex(&ofl),
        "403581b69dac5cff4079205e01c6b467e56af449ecbd7247693ddb1baafa005b"
    );
    let note = std::fs::read_to_string(dir.join("LICENSE-NOTE.md")).expect("licence note");
    for want in [
        "OFL-1.1",
        "`jetbrains-mono-latin-variable.woff2`, sha256 `83c005d49d8a6a50474c73a5a36ac0468076e9c4a29da7bdb14995d80560a5be`",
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
    let want = "<p id=\"never-stored\">Only you have this code. We can't restore it.</p>";
    assert_eq!(index.matches(want).count(), 1);
    assert_eq!(index.matches("never stores").count(), 0);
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
    // The one id selector (the refused link's title, focused for screen readers) is not a colour either.
    let literal = css
        .replace("--bad: #f0806e;", "")
        .replace("#link-refused-title:focus { outline: none; }", "");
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
    // After style.css, so its values win; always loaded, its values only under <html data-theme="light">, which only
    // theme.js sets, from the app's cookie. Never the device's setting (no prefers-color-scheme anywhere).
    let index = text("/");
    let link = r#"<link rel="stylesheet" href="/light.css">"#;
    assert_eq!(index.matches(link).count(), 1);
    assert!(index.find("/style.css").unwrap() < index.find(link).unwrap());
    assert!(
        light.contains(":root[data-theme=\"light\"] {\n")
            && light.contains(":root[data-theme=\"light\"] .logo { filter: invert(1); }")
    );
    assert!(!light.contains(":root {"));
    for p in [
        "/",
        "/style.css",
        "/light.css",
        "/toast.css",
        "/sidebar.css",
        "/brand.css",
    ] {
        assert!(!text(p).contains("prefers-color-scheme"), "{p}");
    }
    // The page has no switch of its own and stores nothing: only theme.js names a theme, and it only reads the cookie.
    // Checked on the code: a comment may name the file theme.js (core.js's host table says it matches theme.js's).
    let code = |p: &str| {
        text(p)
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(!code("/core.js").contains("theme") && !code("/app.js").contains("theme"));
    assert!(!text("/core.js").contains("data-theme") && !text("/app.js").contains("data-theme"));
    assert!(
        !text("/core.js").contains("caphub_theme") && !text("/app.js").contains("caphub_theme")
    );
    let t = text("/theme.js");
    assert!(
        !t.contains("document.cookie =") && !t.contains("localStorage") && !t.contains("innerHTML")
    );
    assert!(t.contains(r#"var COOKIE = { dev: "caphub_theme", staging: "caphub_theme_staging", production: "caphub_theme" };"#));
    assert!(t.contains(
        r#"return count === 1 && (found === "light" || found === "dark") ? found : "dark";"#
    ));
}

/// The secret inputs keep the page's font family and text colour (the masking proof stays valid): they inherit the
/// body's brand font (font: inherit) and take the body's own text colour and background (var(--fg) / var(--bg), the same
/// values the body rule sets; v14, as the app's fields); only their size is the type list's input size.
#[test]
fn inputs_keep_their_font_and_colour() {
    let css = style_rules();
    assert!(css.contains("body { margin: 0; min-height: 100vh; min-height: 100dvh; display: flex; flex-direction: column; font-variant-ligatures: none; font-family: var(--brand-font); font-size: var(--type-body-size); line-height: var(--type-body-line); font-weight: var(--type-body-weight); color: var(--fg); background: var(--bg); }"));
    assert!(css.contains("input:not([type=checkbox]), select { display: block; width: 100%; margin-top: .25rem; padding: 8px 12px; font: inherit; font-size: var(--type-input-size); line-height: var(--type-input-line); color: var(--fg); background: var(--bg); border: 1px solid var(--line); border-radius: var(--field-radius); min-height: var(--field-height); }"));
    // No other rule names an input.
    // (The type list's --type-input-* variables are sizes, not rules naming an input.)
    assert_eq!(
        css.matches("input").count() - css.matches("type-input-").count(),
        2,
        "input:not(…) and input.masked only"
    );
}

/// Every text field (inputs and selects) has ONE corner, PB's (style v3: 8px, the --field-radius variable), the same in
/// every state, so the field is drawn identically before and after the first keystroke and on focus; buttons have PB's
/// 8px (--button-radius). Only the field rule and its focus rule round fields, and nothing else rounds them.
#[test]
fn fields_have_one_corner_and_buttons_round_ones() {
    let css = style_rules();
    let rules: Vec<&str> = css
        .split('}')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .collect();
    assert!(css.contains("--field-radius: 8px;") && css.contains("--button-radius: 8px;"));
    let fields: Vec<&&str> = rules
        .iter()
        .filter(|r| {
            let sel = &r[..r.find('{').unwrap()];
            sel.contains("input") || sel.contains("select") || sel.contains("textarea")
        })
        .collect();
    assert_eq!(fields.len(), 3, "{fields:?}");
    for r in &fields {
        let radius = r.matches("border-radius").count();
        if r.starts_with("input:not([type=checkbox]), select {") || r.starts_with(":is(select, ") {
            assert_eq!(radius, 1, "{r}");
            assert!(r.contains("border-radius: var(--field-radius);"), "{r}");
        } else {
            assert_eq!(radius, 0, "{r}");
        }
    }
    let button = rules.iter().find(|r| r.starts_with("button {")).unwrap();
    assert!(button.contains("border-radius: var(--button-radius);"));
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

/// No footer: neither sentence, no line. PB's sidebar instead, from the shared sidebar.js + sidebar.css
/// (the ledger's pages and the docs use the same bytes): 80px, the surface, a line to its right; the logo's 56px field; an
/// empty menu area without a nav role; at the bottom the version, "v<version>" as PB writes "v2.0", the button that opens
/// the popup, the dot beside it. The keys page mounts it with its own environment, version and words.
#[test]
fn pbs_sidebar_carries_only_the_version_and_no_footer_is_left() {
    let index = text("/");
    let css = text("/style.css");
    let sbcss = text("/sidebar.css");
    let app = text("/app.js");
    let sb = text("/sidebar.js");
    for gone in [
        "<footer",
        "This page is served by the attested box.",
        "Your secrets go only to the box.",
        "note-long",
        "<aside",
        "status-panel",
        "<nav",
    ] {
        assert!(!index.contains(gone), "{gone}");
    }
    assert!(!css.contains("footer") && !sbcss.contains("footer"));
    // Nothing of the sidebar or the popup is left in the page's own style.css.
    for gone in [
        ".sidebar",
        ".side-version",
        ".status-",
        ".box-dot",
        ".values-",
        "padding-left: 80px",
    ] {
        assert!(!css.contains(gone), "{gone}");
    }
    assert!(app.contains("const sidebar = mountSidebar({ environment: core.pageEnvironment(location.hostname), version: core.BOX_VERSION, keysPage: true });\n"));
    assert!(app.contains("  sidebar.setStatus(core.statusUrl(explorerBase));\n"));
    for want in [
        ".sidebar { position: fixed; z-index: 40; left: 0; top: 0; bottom: 0; width: 80px; height: 100vh; height: 100dvh; display: flex; flex-direction: column; background: var(--sb-surface); border-right: 1px solid var(--sb-line); }",
        ".logo-field { display: flex; flex-shrink: 0; height: 56px; align-items: center; justify-content: center; border-bottom: 1px solid var(--sb-line); overflow: hidden; }",
        "padding: 8px 8px 6px; border-top: 1px solid var(--sb-line); color: var(--sb-muted); font-size: 12px;",
        "body.has-sidebar { padding-left: 80px; }",
        ".status-panel { position: fixed; left: 88px; right: auto; bottom: calc(16px + env(safe-area-inset-bottom, 0px));",
        // Modal at every width: the page dimmed, the sidebar (and its version, which closes the popup) not.
        ".status-dim:not([hidden]) { display: block; position: fixed; inset: 0; z-index: 55; background: var(--sb-dim); }",
        ".side-version .version-button:hover:not(:disabled), .side-version .version-button[aria-expanded=\"true\"] { background: var(--sb-hover); color: var(--sb-fg); }",
        ".sidebar, .sidebar *, .sidebar *::before, .sidebar *::after, .status-panel, .status-panel *, .status-panel *::before, .status-panel *::after, .status-dim { box-sizing: border-box; }",
    ] {
        assert!(sbcss.contains(want), "{want}");
    }
    // Only its own --sb-* values: no token of the page.
    for (at, _) in sbcss.match_indices("var(--") {
        assert!(
            sbcss[at..].starts_with("var(--sb-"),
            "{}",
            &sbcss[at..at + 24]
        );
    }
    for want in [
        "    const short = shown === null ? \"unknown\" : \"v\" + v;\n",
        "    $(\"box-version-button\").setAttribute(\"aria-label\", (keysPage ? \"Version \" : \"Box version \") + v + \", show the checks\");\n",
        "    $(\"status-title\").textContent = shown === null ? \"Box, version unknown\" : \"Box \" + v;\n",
        "  document.body.append(panelOf(logo), h(\"div\", { id: \"status-dim\", class: \"status-dim\", hidden: true }));\n",
    ] {
        assert!(sb.contains(want), "{want}");
    }
    assert!(!sb.contains("<nav") && !sb.contains("\"nav\""));
}

/// 3b confirms the saved recovery code ABOVE the issue button, as a small line; the page shows no other words there.
#[test]
fn the_saved_code_line_stands_above_the_issue_button() {
    let index = text("/");
    let line = r#"<p id="code-kept" class="kept" hidden>You saved your recovery code. Now issue your trading key.</p>"#;
    assert_eq!(index.matches(line).count(), 1);
    assert!(index.find(line).expect("line") < index.find(r#"id="register""#).expect("button"));
    let app = text("/app.js");
    assert!(app.contains("  if (n !== 2) $(\"code-kept\").hidden = true;\n"));
    assert!(!app.contains("You saved your recovery code"));
    let hint = r#"<p id="confirm-hint" class="kept" hidden>Created. Press "Confirm once more" and confirm the same key again.</p>"#;
    assert_eq!(index.matches(hint).count(), 1);
    assert!(
        index.find(hint).expect("hint") < index.find(r#"id="register-confirm""#).expect("confirm")
    );
    assert!(!app.contains("Created. Press"));
}

/// A hidden element stays hidden whatever layout rule matches it (the confirm button on 3a, the code row on 3b and 3c).
#[test]
fn hidden_always_wins_over_layout_rules() {
    assert!(text("/style.css").contains("[hidden] { display: none !important; }"));
}

/// The recovery code sits on one line beside its icons (down to 360 px screens; wraps only below that, never cut; never
/// below 10px), and the wording has its comma.
#[test]
fn the_recovery_code_fits_one_line() {
    let css = text("/style.css");
    assert!(css.contains(".code-row { container-type: inline-size; }"));
    assert!(css.contains("white-space: nowrap;") && css.contains("font-size: clamp(10px, "));
    assert!(text("/").contains("You need it if you lose your trading key. It is shown only once."));
}

/// The policy names exactly one URL beyond the page's own origin, the ledger's status of this box, and only from a plain
/// https base; without one it is exactly the page's own policy.
#[test]
fn the_status_url_is_the_one_outside_address_and_only_from_a_plain_base() {
    assert_eq!(
        keys_ui::status_url("https://ledger.capcore.dev/epoch/").as_deref(),
        Some("https://ledger.capcore.dev/box/status.json")
    );
    assert_eq!(
        keys_ui::status_url("https://ledger.capcore.dev").as_deref(),
        Some("https://ledger.capcore.dev/box/status.json")
    );
    for bad in [
        "https://ledger.capcore.dev.evil.example/",
        "https://ledger.capcore.dev@evil.example/",
        "https://ledger.capcore.devx/",
        "https://ledger.example.com/epoch/",
        "http://ledger.capcore.dev/epoch/",
        "https://user@ledger.capcore.dev/",
        "https://ledger.capcore.dev:444/",
        "https://LEDGER.capcore.dev/",
        "https://localhost/",
        "https://.capcore.dev/",
        "https://a..b/",
        "https:///x",
        "",
        "ledger.capcore.dev",
    ] {
        assert_eq!(keys_ui::status_url(bad), None, "{bad}");
    }
    assert_eq!(
        keys_ui::content_security_policy(None),
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        keys_ui::content_security_policy(Some("https://ledger.capcore.dev/box/status.json")),
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' https://ledger.capcore.dev/box/status.json; img-src 'self'; \
font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
}

/// The popup's two tabs: a tablist of two tabs, Checks selected first; each tab names its panel; Values starts hidden.
#[test]
fn the_popup_has_two_tabs_checks_first() {
    let sb = text("/sidebar.js");
    assert!(sb.contains(r#"h("div", { class: "status-tabs", role: "tablist", "aria-label": "The box, checked from outside" }, ["#));
    assert!(sb.contains(r#"h("button", { type: "button", role: "tab", id: "status-tab-checks", class: "status-tab on", "aria-selected": "true", "aria-controls": "status-checks", tabindex: "0" }, ["Checks"]),"#));
    assert!(sb.contains(r#"h("button", { type: "button", role: "tab", id: "status-tab-values", class: "status-tab", "aria-selected": "false", "aria-controls": "status-values", tabindex: "-1" }, ["Values"]),"#));
    assert!(sb.contains(r#"h("div", { id: "status-values", role: "tabpanel", "aria-labelledby": "status-tab-values", hidden: true }, ["#));
    assert!(sb.contains("const to = { ArrowRight: (i + 1) % n, ArrowLeft: (i + n - 1) % n, Home: 0, End: n - 1 }[ev.key];"));
    // The values reach the page only as text.
    assert!(!sb.contains("innerHTML"));
}

/// The exchange address on the connect form and on Review carries its note in an (i) right behind it, the same on both:
/// a button described by the note (role tooltip), opened by hover, focus or a tap, closed by Esc or a tap beside it.
#[test]
fn the_exchange_address_note_sits_in_an_info_icon_on_both_screens() {
    let index = text("/");
    for (host, tip, words) in [
        (
            "connect-host",
            "connect-host-tip",
            "Check that this is your exchange's address.",
        ),
        (
            "review-host",
            "review-host-tip",
            "The box uses this key only at this address. Check that it is your exchange's own.",
        ),
    ] {
        let at = index.find(&format!(r#"<span id="{host}" class="host"></span> <span class="info"><button type="button" class="info-icon" aria-label="About this address" aria-describedby="{tip}" aria-expanded="false">"#)).expect(host);
        assert!(
            index[at..].contains(&format!(
                r#"<span id="{tip}" class="tip" role="tooltip">{words}</span></span></p>"#
            )),
            "{host}"
        );
        assert_eq!(index.matches(words).count(), 1, "{words}");
    }
    let app = text("/app.js");
    assert!(app.contains(
        r#"addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") closeInfo(null);"#
    ));
    let css = text("/style.css");
    // Beside its (i) where the line has room (hover only there), else in the page's flow under its line (tap, focus).
    for want in [
        "@media (hover: hover) { .info.side:hover .tip { display: block; } }",
        ".info.side:focus-within .tip, .info.side.open .tip { display: block; }",
        ".info.flow .tip { position: static; width: auto; max-width: none; margin: 4px 0 0; box-shadow: none; transform: none; }",
        ".info.flow:focus-within .tip, .info.flow.open .tip { display: block; }",
    ] {
        assert!(css.contains(want), "{want}");
    }
    assert!(!css.contains(".info:hover .tip"));
}

/// PB's toasts: the page serves toast.css and toast.js, links the one and imports the other, and an error goes there
/// (not as red text in the page); the box's answer about a key stays 10 s, as PB shows a failed order.
#[test]
fn errors_show_as_pbs_toast() {
    let index = text("/");
    assert!(index.contains(r#"<link rel="stylesheet" href="/toast.css">"#));
    for (p, ct) in [
        ("/toast.css", "text/css; charset=utf-8"),
        ("/toast.js", "text/javascript; charset=utf-8"),
    ] {
        assert_eq!(asset(p).expect(p).content_type, ct);
    }
    let app = text("/app.js");
    assert!(app.contains(r#"import { toast } from "./toast.js";"#));
    assert!(app.contains(r#"toast.error(text, bad === "key" ? { duration: 10000 } : undefined);"#));
    let js = text("/toast.js");
    assert!(js.contains("const DEFAULT = { error: 4000, success: 2000 };"));
    assert!(js.contains(r#"msg.setAttribute("role", "status");"#) && !js.contains("innerHTML"));
}

/// The live dot before the version and in the popup's head: a role="img" with a name, grey until a fresh answer comes;
/// re-read every 60 s and when the tab comes back, only while visible, from the same status address (sidebar.js).
#[test]
fn the_version_has_a_live_dot() {
    let sb = text("/sidebar.js");
    assert!(sb.contains(r#"const dot = (id) => h("span", { id, class: "box-dot grey", role: "img", "aria-label": "Not checked", title: "Not checked" });"#));
    assert!(
        sb.contains("dot(\"box-dot\"),")
            && sb.contains("[dot(\"status-dot\"), h(\"span\", { id: \"status-title\" })]")
    );
    assert!(sb.contains("    live = setInterval(() => { if (visible()) refresh(); }, 60000);\n"));
    assert!(sb.contains("    const st = await fetchBoxStatus(statusAt);\n"));
    // The same one fetch to elsewhere (credentials omit): no second address, no second request shape.
    assert_eq!(sb.matches("credentials: \"omit\"").count(), 1);
}

/// PB's scrollbar on the whole page, and the popup's scroll area out to the panel's edge (its bar never over an icon).
#[test]
fn the_scrollbar_is_pbs_and_never_over_the_popups_icons() {
    let css = text("/style.css");
    for want in [
        "::-webkit-scrollbar { width: 6px; height: 6px; }",
        "::-webkit-scrollbar-thumb { background: var(--line); border-radius: 3px; }",
        "* { scrollbar-width: thin; scrollbar-color: var(--line) var(--bg); }",
    ] {
        assert!(css.contains(want), "{want}");
    }
    assert!(text("/sidebar.css").contains(".status-body { height: 248px; overflow-y: auto; margin-right: -16px; padding-right: 16px; }"));
}

/// "Confirm it's you" says only "Confirm with your trading key.": the same for every exchange and
/// without one, in the HTML; no "(your passkey)", no "next page", nothing set by app.js.
#[test]
fn confirm_its_you_says_only_confirm_with_your_trading_key() {
    let index = text("/");
    let app = text("/app.js");
    assert_eq!(
        index
            .matches(r#"<p id="choose-what">Confirm with your trading key.</p>"#)
            .count(),
        1
    );
    for gone in ["(your passkey)", "On the next page", "showChooseWhat"] {
        assert!(!index.contains(gone) && !app.contains(gone), "{gone}");
    }
    assert!(!app.contains("choose-what"));
}

/// The connect screen's order: the title, the key's rules with the IP line, the case's sentence, the
/// exchange address right above the fields, the fields, Review. Elements in that order, so keyboard and screen readers
/// follow it; no word changed.
#[test]
fn the_connect_screen_shows_the_key_rules_first() {
    let index = text("/");
    let at = |what: &str| index.find(what).unwrap_or_else(|| panic!("{what}"));
    let order = [
        "<h2>Connect an exchange key</h2>",
        "<p>The key on the exchange:</p>",
        "<ul id=\"key-rules\"></ul>",
        "<li id=\"door-ip-bar\" hidden>",
        "<p id=\"connect-first\" class=\"lead\" hidden>This is your fund's first key. Your fund starts with no limits.</p>",
        "<form id=\"connect-form\">",
        "<div id=\"connect-host-block\" hidden>",
        "<input id=\"connect-key-id\"",
        "<input id=\"connect-secret\"",
        "<input id=\"connect-passphrase\"",
        "<button type=\"submit\">Review</button>",
    ];
    for w in order.windows(2) {
        assert!(at(w[0]) < at(w[1]), "{} before {}", w[0], w[1]);
    }
    // The list and the sentence after it are two things: the paragraph spacing between them.
    assert!(text("/style.css").contains(".rules .ip-rule { margin-bottom: .75rem; }"));
}

/// The bar stays at the top of the window, solid, and nothing the page scrolls to lands under it; the
/// tips lie above it. Every time the page shows is UTC with a 24-hour clock (core.utcTime), never the browser's zone.
#[test]
fn the_bar_stays_and_every_time_is_utc() {
    let css = text("/style.css");
    assert!(css.contains(".topbar { position: sticky; top: 0; z-index: 30; display: flex; height: var(--bar-height); border-bottom: 1px solid var(--line); background: var(--surface); }"));
    assert!(css.contains("html { scroll-padding-top: calc(var(--bar-height) + 8px); }"));
    assert!(css.contains(".info .tip { display: none; position: absolute; z-index: 35; width: 20rem; max-width: calc(100vw - 2rem);"));
    let app = text("/app.js");
    assert!(
        // v13: `let`, because the measured fallback (the card would touch a control) can still turn it to the flow.
        app.contains("const TIP_ROOM = 320;\n") && app.contains("  let side = room >= TIP_ROOM;\n")
    );
    let app = text("/app.js");
    assert!(app.contains(
        "  $(\"review-time\").textContent = \"Issued \" + core.utcTime(statement.issued_at);\n"
    ));
    for js in ["/app.js", "/core.js", "/sidebar.js"] {
        let t = text(js);
        // ").toString()": a Date printed in the browser's zone (a URLSearchParams' q.toString() is no time).
        for local in [
            ").toString()",
            "toLocaleString",
            "toLocaleTimeString",
            "toLocaleDateString",
            "toTimeString",
            "toDateString",
            "getHours()",
            "getMinutes()",
            "getTimezoneOffset",
        ] {
            assert!(!t.contains(local), "{js} uses {local}");
        }
    }
}
