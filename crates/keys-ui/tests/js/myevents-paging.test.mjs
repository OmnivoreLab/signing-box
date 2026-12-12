// FORMATS 71.149: My events paging, on pb-ledger's real sealed vectors (e868d13, the "valid" case: 2 streams × 4
// records, real proofs and ML-DSA-65 roots). Pages are cut from that bundle with the per-read cap LOWERED IN THE TEST
// ONLY; each page is checked on its own (71.146) and linked to the newer one (seq == before − 1, prev == its leaf).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";
import * as verify from "../../assets/verify.js";

const v = JSON.parse(readFileSync(new URL("./vectors/my-events-vectors.json", import.meta.url)));
const pin = verify.parsePin(core.canonical(v.root_key_pin));
const full = JSON.parse(v.cases.find((c) => c.name === "valid").plaintext);
const [ID, TEN] = full.streams.map((s) => s.stream);

/** A page of the valid bundle holding these seqs per stream (ascending), as the ledger would cut it. */
function page(seqs, truncated, edit = (p) => p) {
  const p = structuredClone(full);
  for (const s of p.streams) {
    const want = seqs[s.stream] ?? [];
    s.records = s.records.filter((r) => want.includes(r.seq));
    if (want.length && Math.min(...want) > 1) s.from_seq = Math.min(...want);
  }
  p.truncated = truncated;
  edit(p);
  return { bytes: new TextEncoder().encode(core.canonical(p)), answer: { nonce: p.nonce, streams: p.streams.map((s) => s.stream) } };
}
const check = (pg, opts) => verify.verifyMyEvents(pg.bytes, pg.answer, pin, opts);
const okOrPending = (i) => i.ok === true || (i.ok === false && i.pending === true);

test("formats_71_149_three_pages_over_a_stream_longer_than_twice_the_cap_link_up", () => {
  // cap 1, one stream of 4 records (> 2 × cap): four pages, newest first.
  const only = { [ID]: [] };
  const one = (seq, truncated, newer) =>
    check(page({ ...only, [ID]: [seq] }, truncated, (p) => (p.streams = p.streams.filter((s) => s.stream === ID))), { cap: 1, newer });
  const p1 = one(4, true);
  assert.deepEqual(p1.next.before, { [ID]: 4 });
  const p2 = one(3, true, p1.next.newer);
  const p3 = one(2, true, p2.next.newer);
  const p4 = one(1, false, p3.next.newer);
  for (const pg of [p1, p2, p3, p4]) assert.ok(pg.items.every(okOrPending), JSON.stringify(pg.items.map((i) => i.reason)));
  assert.equal(p4.next, null);
  // Shown together newest first; the line counts every page.
  const merged = core.mergePages([p1, p2, p3, p4], 1);
  assert.deepEqual(merged.items.map((i) => i.record.seq), [4, 3, 2, 1]);
  assert.equal(core.eventsSummary([p1, p2, p3, p4], 1).failed, false);
  assert.match(core.eventsSummary([p1, p2], 1).text, /Showing your newest 2 records\.$/);
});

test("formats_71_149_two_streams_cap_3_a_complete_stream_gets_before_1_and_must_return_nothing", () => {
  const p1 = check(page({ [ID]: [3, 4], [TEN]: [4] }, true), { cap: 3 });
  assert.deepEqual(p1.next.before, { [ID]: 3, [TEN]: 4 });
  const p2 = check(page({ [ID]: [1, 2], [TEN]: [3] }, true), { cap: 3, newer: p1.next.newer });
  assert.ok(p2.items.every(okOrPending));
  assert.deepEqual(p2.next.before, { [ID]: 1, [TEN]: 3 }); // identity complete: before 1
  const p3 = check(page({ [TEN]: [1, 2] }, false), { cap: 3, newer: p2.next.newer });
  assert.ok(p3.items.every(okOrPending));
  assert.deepEqual(core.mergePages([p1, p2, p3], 3).items.length, 8);
  // The ledger returning anything for a complete stream (before 1) → FAILED.
  const bad = check(page({ [ID]: [1], [TEN]: [1, 2] }, false), { cap: 3, newer: p2.next.newer });
  assert.ok(bad.items.some((i) => i.stream === ID && !i.ok && /isn't before 1/.test(i.reason)));
});

test("formats_71_149_negatives_seq_at_or_after_before_a_skipped_seq_a_broken_prev_a_missing_page", () => {
  const p1 = check(page({ [ID]: [3, 4], [TEN]: [4] }, true), { cap: 3 });
  const n = p1.next.newer;
  const failedIn = (r, s, re) => r.items.some((i) => i.stream === s && i.ok === false && !i.pending && re.test(i.reason));
  // seq ≥ before: the older page repeats record 3.
  assert.ok(failedIn(check(page({ [ID]: [2, 3], [TEN]: [3] }, true), { cap: 3, newer: n }), ID, /isn't before 3/));
  // A skipped seq: the older page ends at 1, not 2.
  assert.ok(failedIn(check(page({ [ID]: [1], [TEN]: [2, 3] }, true, (p) => delete p.streams[0].from_seq), { cap: 3, newer: n }), ID, /gap before seq 3/));
  // A broken prev link: the newer page's oldest prev doesn't match the older page's newest leaf.
  const wrong = { ...n, [ID]: { ...n[ID], prev: "0x" + "ab".repeat(32) } };
  assert.ok(failedIn(check(page({ [ID]: [1, 2], [TEN]: [3] }, true), { cap: 3, newer: wrong }), ID, /prev isn't this leaf/));
  // A stream with older records that come back empty: said as FAILED, never hidden.
  const empty = check(page({ [TEN]: [1, 2, 3] }, false), { cap: 3, newer: n });
  assert.ok(empty.items.some((i) => i.stream === ID && i.record === null && /no record 2/.test(i.reason)));
  assert.equal(core.eventsSummary([p1, empty], 3).failed, true);
  // The summary line never hides a failed page among good ones.
  assert.match(core.eventsSummary([p1, empty], 3).text, /^FAILED/);
});

test("formats_71_149_the_cursor_is_signed_in_the_read_statement", () => {
  const C = "C".repeat(43);
  const R = "R".repeat(43);
  assert.deepEqual(core.readMyEventsBody(C, R), { kind: "read_my_events", challenge: C, reader_pub: R });
  assert.deepEqual(core.readMyEventsBody(C, R, { [ID]: 3, [TEN]: 1 }), { kind: "read_my_events", challenge: C, reader_pub: R, before: { [ID]: 3, [TEN]: 1 } });
  for (const bad of [{}, null, [], { [ID]: 0 }, { [ID]: 1.5 }, { [ID]: "3" }, { "other:x": 1 }]) {
    assert.throws(() => core.readMyEventsBody(C, R, bad), /bad page cursor/, JSON.stringify(bad));
  }
});

test("formats_71_149_a_cursor_has_no_count_bound_on_the_page_17_streams_pass", () => {
  const before = Object.fromEntries(Array.from({ length: 17 }, (_, i) => ["tenant:" + String(i).padStart(64, "0"), 2]));
  assert.equal(Object.keys(core.readMyEventsBody("C".repeat(43), "R".repeat(43), before).before).length, 17);
});

// Security pass: a misbehaving box/ledger must not be able to hide older records quietly.
test("formats_71_149_a_stream_dropped_from_an_older_page_is_FAILED", () => {
  const p1 = check(page({ [ID]: [3, 4], [TEN]: [4] }, true), { cap: 3 });
  const p2 = check(page({ [ID]: [1, 2] }, false, (p) => (p.streams = p.streams.filter((s) => s.stream === ID))), { cap: 3, newer: p1.next.newer });
  assert.ok(p2.items.some((i) => i.stream === TEN && i.ok === false && i.record === null && /stream missing/.test(i.reason)));
  assert.equal(core.eventsSummary([p1, p2], 3).failed, true);
});

test("formats_71_149_the_cursor_is_from_seq_and_from_seq_with_no_records_is_FAILED", () => {
  // TEN says it starts at 4 but carries nothing: FAILED, and the cursor still asks for everything before 4.
  const p1 = check(page({ [ID]: [2, 3, 4] }, true, (p) => (p.streams[1].from_seq = 4)), { cap: 3 });
  assert.ok(p1.items.some((i) => i.stream === TEN && !i.ok && /from_seq 4 but no records/.test(i.reason)));
  assert.equal(p1.next.before[TEN], 4);
  assert.equal(p1.next.before[ID], 2);
});

test("formats_71_149_a_link_never_rests_on_an_unverified_record", () => {
  // Page 1's oldest record is tampered (FAILED): its prev isn't a link value, so page 2's link FAILS.
  const p1 = check(page({ [ID]: [3, 4], [TEN]: [4] }, true, (p) => (p.streams[0].records[0].salt = "AAAA" + p.streams[0].records[0].salt.slice(4))), { cap: 3 });
  assert.equal(p1.items[0].ok, false);
  assert.equal(p1.next.newer[ID].prev, null);
  const p2 = check(page({ [ID]: [1, 2], [TEN]: [3] }, true), { cap: 3, newer: p1.next.newer });
  assert.ok(p2.items.some((i) => i.stream === ID && !i.ok && /prev isn't this leaf/.test(i.reason)));
});

test("formats_71_149_a_read_landing_after_close_or_a_new_view_is_dropped", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /if \(r\.gen !== eventsGen\) return;[^\n]*\n[^\n]*\n    if \(r\.newer && eventsPages\.length === 0\)[^\n]*\n    eventsPages\.push\(page\);/);
  assert.equal(app.split("eventsGen++").length - 1, 2, "new view and Close");
});

// Security pass: a preparation overtaken by Close, a new view or another preparation never becomes the signed read,
// and an older page never shows without the newer page it links to.
test("formats_71_149_a_stale_preparation_never_becomes_the_read", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  const open = app.slice(app.indexOf("function eventsOpen(older)"), app.indexOf("function eventsSign"));
  // Captured before any await, checked after each.
  assert.ok(open.indexOf("const gen = eventsGen;") < open.indexOf("await "));
  assert.match(open, /const prep = \+\+eventsPrep;/);
  assert.match(open, /const current = \(\) => gen === eventsGen && prep === eventsPrep;/);
  assert.equal(open.split("if (!current()) return;").length - 1, 2);
  assert.match(open, /if \(!current\(\)\) return;\n    eventsRead = read;/);
  assert.match(open, /if \(current\(\)\) say\("events-msg"/);
  assert.match(app, /if \(r\.newer && eventsPages\.length === 0\) throw new Error\("an older page without the newer one"\);/);
  assert.match(app, /if \(r\.gen === eventsGen\) say\("events-msg", "FAILED: "/);
});

// SPEC:195: PB's "My events" item opens #my-events. The route names nothing and never skips the
// passkey proof; records come only from a read the proven passkey signs.
test("my_events_route_is_exact_and_names_nothing", () => {
  assert.equal(core.MY_EVENTS_ROUTE, "#my-events");
  assert.equal(core.isMyEventsRoute("#my-events"), true);
  for (const h of ["", "#", "#my-events?identity=" + "a".repeat(64), "#my-events/x", "#My-events", "#my-events ", "#sign=x"]) {
    assert.equal(core.isMyEventsRoute(h), false, h);
  }
});

test("my_events_route_without_a_passkey_shows_no_records", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  const start = app.slice(app.indexOf("function start() {"), app.indexOf("\n}\n", app.indexOf("function start() {")));
  // Taken off the URL first, then the visit opens on the passkey choice; records only via continueAs (after proof).
  assert.ok(start.indexOf("takeMyEventsRoute()") < start.indexOf("show(\"choose\")"));
  // Survives a passkey created first (start() runs again after registering), used once, memory only.
  assert.match(start, /if \(takeMyEventsRoute\(\)\) eventsRoute = true;\n  const wantEvents = eventsRoute;/);
  assert.match(app, /if \(toEvents\) \{\n    eventsRoute = false;/);
  assert.doesNotMatch(app, /sessionStorage[^\n]*my-events|localStorage[^\n]*my-events/);
  assert.match(start, /resume = \(\) => continueAs\(handedRb, handedSt, handedErr, toEvents\);\n  if \(proven\) return resume\(\);/);
  assert.match(start, /toEvents \? "Use your passkey to open My events\." : ""/);
  assert.doesNotMatch(start, /eventsOpen\(/);
  // The only callers of eventsOpen: the two buttons and continueAs (proven set); it returns without a proof.
  assert.equal(app.split("eventsOpen(").length - 1, 4, "definition, My events, Show older, continueAs");
  assert.match(app, /function eventsOpen\(older\) \{\n  const me = proven;\n  if \(!me\) return;/);
  const cont = app.slice(app.indexOf("function continueAs("), app.indexOf("function continueAs(") + 700);
  assert.match(cont, /const me = proven;[\s\S]*if \(toEvents\) \{[\s\S]*if \(!ledgerPin\)[\s\S]*eventsOpen\(false\);/);
  // A PB link or a handed statement/rule book wins: the route never rides on them.
  assert.match(start, /const toEvents = wantEvents && !link && handedRb === null && handedSt === null && handedErr === null;/);
  // Every read names the PROVEN identity (never one from the URL or PB), and its answer must carry that identity's
  // own stream: another user's passkey can't bring this user's records (box: the signer's identity only).
  assert.match(app, /core\.statement\(me\.identity, KEYS_HOST, body,/);
  assert.match(app, /core\.myEventsResponse\([\s\S]{0,200}r\.identity,\n    \);/);
});
