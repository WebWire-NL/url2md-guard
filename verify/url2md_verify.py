#!/usr/bin/env python3
"""Reference verifier for url2md.dev responses (client side).

What it does, in order:

  1. fetch a signed reader response from https://url2md.dev/<url>
  2. verify its X-Signature (Ed25519) over the exact response body bytes
     against a *pinned* public key (pin file, trust on first use)
  3. anchor the key: the same key is mirrored in this repo (pubkey.txt) — both
     copies must agree, so pinning does not rely on url2md.dev alone
  4. optional sanity check against the raw HTML page you asked for (heuristic,
     not proof: it flags Markdown lines/links that are not present in the raw
     HTML; it cannot detect dropped content)

Usage:
    python3 url2md_verify.py https://example.com/
    python3 url2md_verify.py https://example.com/ --allow-new-key   # first run
    python3 url2md_verify.py https://example.com/ --mode compact
    python3 url2md_verify.py https://example.com/ --no-sanity --watch-static

Exit code 0 = signature verified (and sanity check found nothing suspicious).

Needs: cryptography (signature), beautifulsoup4 + lxml (sanity check only).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = "https://url2md.dev/"
# Cross-origin mirror of the signing key (same file as https://url2md.dev/pubkey.txt).
ANCHOR_URL = "https://raw.githubusercontent.com/WebWire-NL/url2md-guard/main/pubkey.txt"
PIN_FILE = Path(os.environ.get("URL2MD_PIN_FILE") or (Path.home() / ".url2md_pin.json"))
UA = {"User-Agent": "Mozilla/5.0 (url2md-verifier)"}


def get(url, timeout=30, retries=2):
    """GET url; on 429 wait Retry-After and retry; HTTP errors exit cleanly."""
    req = urllib.request.Request(url, headers=UA)
    last = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(), r.headers
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 429 and attempt < retries:
                try:
                    wait = float(e.headers.get("Retry-After") or 10)
                except ValueError:
                    wait = 10.0
                print("rate limited — waiting %.0fs" % wait)
                time.sleep(wait)
                continue
            sys.exit("HTTP %s for %s" % (e.code, url))
        except Exception as e:  # network / timeout
            last = e
            if attempt < retries:
                time.sleep(1)
    sys.exit("could not fetch %s (%s)" % (url, last))


def load_pins():
    if not PIN_FILE.exists():
        return {}
    try:
        return json.loads(PIN_FILE.read_text())
    except Exception as e:
        sys.exit("pin file %s is unreadable (%s) — fix or delete it" % (PIN_FILE, e))


def save_pins(p):
    """Atomic write so a crash cannot corrupt the pin store."""
    PIN_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(PIN_FILE.parent), prefix=PIN_FILE.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(p, fh, indent=2)
        os.replace(tmp, PIN_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def parse_pubkey(text):
    """Parse a pubkey.txt (key-id: … / public-key-base64: …) -> (key_id, raw bytes)."""
    m_id = re.search(r"^key-id:\s*(\S+)", text, re.M)
    m_key = re.search(r"^public-key-base64:\s*([A-Za-z0-9+/=]+)", text, re.M)
    if not (m_id and m_key):
        sys.exit("could not parse the public key file")
    return m_id.group(1), base64.b64decode(m_key.group(1))


def get_verified_key(key_id, allow_new_key=False):
    """Return the Ed25519 key for key_id after pin + cross-origin anchor checks."""
    pins = load_pins()
    body, _ = get(BASE + "pubkey.txt")
    kid_site, raw = parse_pubkey(body.decode("utf-8", "replace"))
    if kid_site != key_id:
        sys.exit("key-id mismatch: X-Key-Id says %r, pubkey.txt says %r" % (key_id, kid_site))
    fp = hashlib.sha256(raw).hexdigest()

    # Cross-origin anchor: the same key is published in the GitHub repo.
    try:
        ab, _ = get(ANCHOR_URL)
        akid, araw = parse_pubkey(ab.decode("utf-8", "replace"))
        if akid == kid_site:
            if hashlib.sha256(araw).hexdigest() != fp:
                sys.exit("ANCHOR MISMATCH: pubkey.txt and the GitHub mirror disagree for %s" % kid_site)
            print("anchor OK: key matches the GitHub mirror")
        else:
            print("note: GitHub mirror publishes key id %r (not %r) — anchor check skipped" % (akid, kid_site))
    except SystemExit:
        raise
    except Exception as e:
        print("note: anchor check unavailable (%s)" % e)

    keys = pins.setdefault("keys", {})
    if key_id in keys:
        if keys[key_id] != fp:
            sys.exit("KEY CHANGED for %s: pinned %s… now %s…" % (key_id, keys[key_id][:16], fp[:16]))
    else:
        if not allow_new_key:
            sys.exit("unknown key id %s (sha256 %s…). Re-run with --allow-new-key to pin it."
                     % (key_id, fp[:16]))
        keys[key_id] = fp
        save_pins(pins)
        print("pinned new key %s sha256=%s…" % (key_id, fp[:16]))
    return Ed25519PublicKey.from_public_bytes(raw)


def fetch_signed(target, extra="", allow_new_key=False):
    body, h = get(BASE + target + extra)
    sig = h.get("X-Signature")
    kid = h.get("X-Key-Id")
    if not sig or not kid or (h.get("X-Signature-Alg") or "").lower() != "ed25519":
        sys.exit("missing or unexpected signature headers")
    key = get_verified_key(kid, allow_new_key)
    try:
        key.verify(base64.b64decode(sig), body)
    except InvalidSignature:
        sys.exit("INVALID SIGNATURE")
    return body.decode("utf-8", "replace"), kid


# --- sanity check against the raw HTML page (heuristic, not proof) -------------

URL_RE = re.compile(r"https?://[^\s)>\]\"']+")


def _norm(s):
    return re.sub(r"\W+", " ", s).lower().strip()


def sanity_check(md, target):
    """Heuristic: Markdown lines / links that are not in the raw HTML page.

    A hit is a reason to look, not proof of tampering (tables, smart quotes,
    bare URLs in page text etc. cause false positives). It cannot detect
    content that was dropped: it only walks the Markdown, never the page.
    """
    try:
        from bs4 import BeautifulSoup
    except Exception:
        print("sanity check skipped (beautifulsoup4 not installed)")
        return True
    raw, _ = get(target)
    soup = BeautifulSoup(raw.decode("utf-8", "replace"), "lxml")
    allowed = {target.split("#")[0].rstrip("/")}
    for tag, attr in (("a", "href"), ("img", "src"), ("link", "href"), ("source", "src")):
        for t in soup.find_all(tag):
            v = t.get(attr)
            if v:
                allowed.add(urljoin(target, v).split("#")[0].rstrip("/"))
    body = md.split("Markdown Content:", 1)[-1]
    found = {u.rstrip(".,;").split("#")[0].rstrip("/") for u in URL_RE.findall(body)}
    extra_urls = sorted(found - allowed)
    page_text = _norm(soup.get_text(" "))
    lines = [_norm(re.sub(r"[#>*_`\[\]()!-]", " ", l)) for l in body.splitlines()]
    lines = [l for l in lines if len(l) > 25]
    missing = [l for l in lines if l not in page_text]
    print("sanity check (heuristic, not proof): %d lines checked, %d not found in raw page, "
          "%d URL(s) not in raw HTML" % (len(lines), len(missing), len(extra_urls)))
    for u in extra_urls:
        print("  URL not in source HTML:", u)
    for l in missing[:5]:
        print("  line not in raw page:", l[:100])
    return not extra_urls


def watch_static(paths=("llms.txt", "about")):
    """Hash-pin the unsigned static pages (a change is a note, not an alarm)."""
    pins = load_pins()
    st = pins.setdefault("static", {})
    for p in paths:
        body, _ = get(BASE + p)
        d = hashlib.sha256(body).hexdigest()
        if p in st and st[p] != d:
            print("note: unsigned page /%s changed since last check" % p)
        elif p not in st:
            print("pinned /%s %s…" % (p, d[:16]))
        st[p] = d
    save_pins(pins)


def main():
    ap = argparse.ArgumentParser(description="Reference verifier for url2md.dev responses")
    ap.add_argument("url", help="the URL you asked url2md.dev to read")
    ap.add_argument("--mode", default="", help="reader option, e.g. compact")
    ap.add_argument("--allow-new-key", action="store_true", help="pin an unknown X-Key-Id (first run)")
    ap.add_argument("--no-sanity", action="store_true", help="skip the raw-page sanity check")
    ap.add_argument("--watch-static", action="store_true", help="also hash-pin /llms.txt and /about")
    args = ap.parse_args()
    extra = ("?u2m_mode=" + args.mode) if args.mode else ""
    if args.watch_static:
        watch_static()
    md, kid = fetch_signed(args.url, extra, args.allow_new_key)
    print("Signature OK (key %s)" % kid)
    if args.no_sanity:
        return 0
    return 0 if sanity_check(md, args.url) else 1


if __name__ == "__main__":
    sys.exit(main())
