"""Offline tests for url2md_guard.py (no network needed)."""
import base64
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("url2md_guard", os.path.join(HERE, "url2md_guard.py"))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def test_host_blocked():
    for h in ["localhost", "sub.localhost", "printer.local", "x.internal", "",
              "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
              "169.254.169.254", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1"]:
        assert g.host_blocked(h), h
    assert not g.host_blocked("1.1.1.1")
    assert not g.host_blocked("8.8.8.8")


def test_scheme_blocked():
    for u in ["file:///etc/passwd", "ftp://example.com/", "gopher://example.com/", "data:text/plain,x"]:
        try:
            g.fetch_url(u, timeout=2)
        except g.BlockedTarget:
            continue
        raise AssertionError("not blocked: " + u)


def test_private_literal_blocked():
    for u in ["http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data/",
              "http://10.0.0.1/", "http://192.168.1.1/", "http://localhost:80/"]:
        try:
            g.fetch_url(u, timeout=2)
        except g.BlockedTarget:
            continue
        raise AssertionError("not blocked: " + u)


def test_signing_roundtrip():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    g._SIGN_KEY = key
    body = "Title: Example Domain\n"
    h = g.sign_headers(body)
    assert h["X-Signature-Alg"] == "ed25519"
    assert h["X-Key-Id"] == g.SIGN_KEY_ID
    key.public_key().verify(base64.b64decode(h["X-Signature"]), body.encode())
    try:
        key.public_key().verify(base64.b64decode(h["X-Signature"]), (body + "x").encode())
    except Exception:
        pass
    else:
        raise AssertionError("tampered body verified")


if __name__ == "__main__":
    test_host_blocked()
    test_scheme_blocked()
    test_private_literal_blocked()
    test_signing_roundtrip()
    print("all guard tests passed")
