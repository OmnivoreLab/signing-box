// The entry page: what it takes from the address, and where it can send the browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { nextUrl, parseEntry } from "../../assets/enter.js";

const T = "T".repeat(43);

test("the_ticket_is_read_only_from_a_well_formed_fragment", () => {
  assert.deepEqual(parseEntry(`#ticket=${T}`), { ticket: T, theme: null, then: "" });
  assert.deepEqual(parseEntry(`#ticket=${T}&theme=dark`), { ticket: T, theme: "dark", then: "" });
  const link = "link?state=a&return_to=https%3A%2F%2Fpb.example.com%2Fx";
  assert.deepEqual(parseEntry(`#ticket=${T}&theme=light&then=${encodeURIComponent(link)}`), { ticket: T, theme: "light", then: link });
  for (const bad of [
    "", "#", "#ticket=", `#ticket=${T}A`, `#ticket=${T.slice(1)}`, `#theme=dark&ticket=${T}`, `#ticket=${T}&x=1`, `#ticket=${T}&then=a&theme=dark`,
    `#ticket=${T}&theme=dark&theme=light`, `#ticket=${T}&then=%`, `#ticket=${T}&then=a&then=b`, `?ticket=${T}`, `#x&ticket=${T}`,
  ]) assert.equal(parseEntry(bad), null, bad);
});

test("the_browser_never_leaves_this_host_whatever_the_link_says", () => {
  for (const then of ["", "link?state=a", "//evil.example", "https://evil.example/", "\\evil", "javascript:alert(1)", "@evil.example"]) {
    for (const ok of [true, false]) {
      const u = new URL(nextUrl(ok, then), "https://keys.example.com/enter");
      assert.equal(u.origin, "https://keys.example.com", then);
      assert.equal(u.pathname + u.search, ok ? "/" : "/enter?again=1");
      assert.ok(!u.href.includes("ticket"));
    }
  }
});
