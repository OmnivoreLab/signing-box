// The browser is back from PB: hand its ticket to the box once, then go to the page. Nothing is shown here.
// The ticket comes in the fragment, which no server, log or referrer sees, and leaves the address bar at once.

/** `#ticket=<ticket>[&theme=<theme>][&then=<the link's own fragment, encoded>]`; null when it isn't one. */
export function parseEntry(hash) {
  const m = /^#ticket=([A-Za-z0-9_-]{43})(?:&theme=([a-z]{1,16}))?(?:&then=([^&#]*))?$/.exec(hash);
  if (!m) return null;
  try {
    return { ticket: m[1], theme: m[2] ?? null, then: decodeURIComponent(m[3] ?? "") };
  } catch {
    return null;
  }
}

/** Where to go: the page, or back through PB (`again`), with the link's own fragment either way. Always this host. */
export const nextUrl = (accepted, then) => (accepted ? "/" : "/enter?again=1") + (then ? "#" + then : "");

async function enter() {
  const entry = parseEntry(location.hash);
  history.replaceState(null, "", "/enter");
  let accepted = false;
  if (entry) {
    const r = await fetch("/enter", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ticket: entry.ticket, theme: entry.theme }),
      credentials: "same-origin",
      cache: "no-store",
    }).catch(() => null);
    accepted = Boolean(r && r.ok);
  }
  location.replace(nextUrl(accepted, entry ? entry.then : ""));
}

if (typeof document !== "undefined") enter();
