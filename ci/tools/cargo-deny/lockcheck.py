# Checks for the cargo-deny tool's own lockfile (ci/tools/cargo-deny/Cargo.lock).
#   lockcheck.py yanked <Cargo.lock>
#       every crates.io package in the lock exists in the crates.io index and is not yanked. Any yanked or
#       unknown entry, and any index that cannot be read (network error, bad answer), is a failure: silence
#       never passes. Each index read gets 3 attempts with backoff (INDEX_RETRY_SLEEP seconds × attempt,
#       default 2) before it fails. INDEX_URL overrides the index (tests only).
#   lockcheck.py only-serde <upstream Cargo.lock> <our Cargo.lock>
#       our lock equals upstream's except the serde, serde_core and serde_derive entries, and in those only
#       their version and checksum lines.
# Exit 0 PASS, 1 FAIL, 2 usage.
import json
import os
import re
import sys
import time
import urllib.request

PKG = re.compile(r'\[\[package\]\]\n(?:[^\[]|\[(?!\[package\]\]))*')
MOVED = {"serde", "serde_core", "serde_derive"}


def packages(text):
    out = []
    for block in PKG.findall(text):
        name = re.search(r'^name = "([^"]+)"$', block, re.M).group(1)
        ver = re.search(r'^version = "([^"]+)"$', block, re.M).group(1)
        src = re.search(r'^source = "([^"]+)"$', block, re.M)
        out.append((name, ver, src.group(1) if src else "", block))
    return out


def index_path(name):
    n = name.lower()
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[:2]}/{n[2:4]}/{n}"


ATTEMPTS = 3  # a transient network error is retried; the last failure is still a FAIL


def fetch(url):
    pause = float(os.environ.get("INDEX_RETRY_SLEEP", "2"))
    for n in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                body = r.read().decode()
            return [json.loads(line) for line in body.splitlines() if line.strip()]
        except Exception as e:
            if n == ATTEMPTS:
                raise
            print(f"retry {n}/{ATTEMPTS - 1} after: {e}", file=sys.stderr)
            time.sleep(pause * n)


def yanked(lock):
    base = os.environ.get("INDEX_URL", "https://index.crates.io").rstrip("/")
    bad, checked = [], 0
    for name, ver, src, _ in packages(open(lock).read()):
        if not src.startswith("registry+https://github.com/rust-lang/crates.io-index"):
            continue
        url = f"{base}/{index_path(name)}"
        try:
            recs = fetch(url)
        except Exception as e:  # network, HTTP or parse error after every attempt: never a pass
            print(f"FAIL index unreadable for {name} after {ATTEMPTS} attempts: {url}: {e}")
            return 1
        hit = [x for x in recs if x.get("vers") == ver]
        checked += 1
        if not hit:
            bad.append(f"{name} {ver} not in the index")
        elif hit[0].get("yanked") is not False:
            bad.append(f"{name} {ver} is yanked")
    if checked == 0:
        print(f"FAIL no crates.io package found in {lock}")
        return 1
    if bad:
        print("FAIL " + "; ".join(bad))
        return 1
    print(f"PASS {checked} crates.io packages in {lock}, none yanked")
    return 0


def only_serde(upstream, ours):
    up, me = open(upstream).read(), open(ours).read()
    keep = lambda t: PKG.sub(lambda m: "" if packages(m.group(0))[0][0] in MOVED else m.group(0), t)
    if keep(up) != keep(me):
        print("FAIL the locks differ outside the serde, serde_core and serde_derive entries")
        return 1
    strip = lambda b: re.sub(r'^(version|checksum) = "[^"]*"$', "", b, flags=re.M)
    u = {n: strip(b) for n, _, _, b in packages(up) if n in MOVED}
    m = {n: strip(b) for n, _, _, b in packages(me) if n in MOVED}
    if u != m or set(u) != MOVED:
        print("FAIL serde, serde_core and serde_derive may change only their version and checksum lines")
        return 1
    print("PASS only serde, serde_core and serde_derive moved (version and checksum)")
    return 0


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "yanked":
        sys.exit(yanked(a[1]))
    if len(a) == 3 and a[0] == "only-serde":
        sys.exit(only_serde(a[1], a[2]))
    print("usage: lockcheck.py yanked <Cargo.lock> | only-serde <upstream> <ours>")
    sys.exit(2)
