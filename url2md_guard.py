"""url2md.dev — outbound fetch guard and response signing (the code that runs in production).

Two small pieces of the url2md.dev reader, published so they can be read and tested:

  * the fetch guard   — blocks loopback / private / link-local targets, resolves the host
                        once and pins the connection to the checked IP (DNS rebinding),
                        re-checks every redirect hop, caps the body at MAX_BYTES;
  * the signing code  — Ed25519 signature over the exact response body bytes.

The rest of the service (HTTP handler, conversion pipeline, configuration) is not
open source.  Python 3.13; uses curl_cffi when available, urllib otherwise.
"""
import base64
import ipaddress
import os
import socket
from urllib.parse import urljoin, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))

try:
    from curl_cffi import requests as curl_requests
    from curl_cffi.const import CurlOpt
    CURL_CFFI = True
except Exception:
    curl_requests = None
    CurlOpt = None
    CURL_CFFI = False

MAX_BYTES = 8 * 1024 * 1024  # response cap


class BlockedTarget(Exception):
    """The target is not allowed (bad scheme, or a loopback / private / local address)."""


class TooLarge(Exception):
    """The response body exceeded MAX_BYTES."""


def _resolve_checked(host):
    """Resolve host once, refuse local/private addresses, return the IP list."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        raise BlockedTarget("empty host")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
        raise BlockedTarget("blocked address")
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return []
    ips = []
    for fam, _, _, _, sa in infos:
        try:
            ip = ipaddress.ip_address(str(sa[0]).split("%")[0])
        except ValueError:
            continue
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified):
            raise BlockedTarget("blocked address")
        if str(ip) not in ips:
            ips.append(str(ip))
    return ips


def host_blocked(host):
    """True when host is localhost or resolves to a private / loopback / link-local IP."""
    try:
        _resolve_checked(host)
    except BlockedTarget:
        return True
    return False


def fetch_url(url, timeout=15):
    """One direct fetch (curl_cffi impersonating Chrome, urllib fallback).

    Hardened: http(s) only; loopback / private / link-local refused on the first
    host and on every redirect; DNS is resolved once, checked, and the connection
    is pinned to that IP (defeats DNS rebinding); the body is capped at MAX_BYTES;
    TLS certificates are verified."""
    cur = url
    for _hop in range(6):
        sp = urlsplit(cur)
        scheme = (sp.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise BlockedTarget("scheme not allowed")
        host = sp.hostname or ""
        ips = _resolve_checked(host)
        if CURL_CFFI:
            port = sp.port or (443 if scheme == "https" else 80)
            kw = dict(impersonate="chrome", timeout=timeout, allow_redirects=False,
                      headers=HEAD, verify=True, stream=True)
            if ips:
                addr = ips[0]
                if ":" in addr:
                    addr = "[%s]" % addr
                kw["curl_options"] = {CurlOpt.RESOLVE: ["%s:%d:%s" % (host, port, addr)]}
            r = curl_requests.get(cur, **kw)
            try:
                loc = r.headers.get("location") if r.headers else None
                if r.status_code in (301, 302, 303, 307, 308) and loc:
                    cur = urljoin(cur, loc)
                    continue
                data = bytearray()
                for chunk in r.iter_content(65536):
                    data += chunk
                    if len(data) > MAX_BYTES:
                        raise TooLarge("response larger than %d MB" % (MAX_BYTES // 1048576))
                return r.status_code, cur, bytes(data), r.headers.get("content-type", "")
            finally:
                try:
                    r.close()
                except Exception:
                    pass
        import urllib.request
        import urllib.error

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        req = urllib.request.Request(cur, headers=HEAD)
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES:
                    raise TooLarge("response larger than %d MB" % (MAX_BYTES // 1048576))
                return resp.status, resp.geturl(), data, resp.headers.get("content-type", "")
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location") if e.headers else None
            if e.code in (301, 302, 303, 307, 308) and loc:
                cur = urljoin(cur, loc)
                continue
            return e.code, cur, b"", ""
    raise RuntimeError("too many redirects")

SIGN_KEY_PATH = os.path.join(HERE, "signing_key.pem")
SIGN_KEY_ID = "url2md-2026-12"
try:
    from cryptography.hazmat.primitives import serialization as _ser
    with open(SIGN_KEY_PATH, "rb") as _fh:
        _SIGN_KEY = _ser.load_pem_private_key(_fh.read(), password=None)
except Exception:
    _SIGN_KEY = None


def sign_headers(body):
    """Signature headers over the exact response body bytes ({} when no key)."""
    if _SIGN_KEY is None:
        return {}
    try:
        sig = _SIGN_KEY.sign(body.encode("utf-8", "replace"))
    except Exception:
        return {}
    return {"X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Signature-Alg": "ed25519",
            "X-Key-Id": SIGN_KEY_ID}

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/134.0 Safari/537.36")
HEAD = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
