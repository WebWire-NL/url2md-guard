# url2md.dev — fetch guard and response signing

Two small pieces of the code that runs on **https://url2md.dev/**, published so they
can be read and tested:

| file | what it is |
|---|---|
| `url2md_guard.py` | the outbound fetch guard + the response-signing helper (the code that runs in production) |
| `test_guard.py` | offline tests for the guard and the signing round-trip |

The rest of the service (HTTP handler, HTML→Markdown pipeline, configuration) is
**not open source** and is not in this repository.

## The fetch guard

What `url2md_guard.py` does before and during every fetch of a URL you ask for:

- **Address blocking** — `_resolve_checked(host)` / `host_blocked(host)` refuse
  loopback, private (RFC 1918), link-local, multicast, reserved and unspecified
  addresses, plus `localhost` / `*.localhost` / `*.local` / `*.internal`. Every
  address the name resolves to is checked, and IPv4-mapped IPv6 addresses are
  unwrapped first.
- **DNS rebinding** — the host is resolved once, checked, and the connection is
  **pinned** to the checked IP (`CurlOpt.RESOLVE` = `host:port:ip`) so a second DNS
  answer cannot swap in an internal target.
- **Redirects** — followed manually, at most 6 hops, with the scheme + host check
  repeated on every hop (a redirect to `http://127.0.0.1/` is refused the same way
  as a direct request).
- **Scheme** — `http`/`https` only.
- **Size** — the response body is streamed and aborted above 8 MB (`TooLarge`).
- **TLS** — certificate verification on (`verify=True`); no cookies, no client headers
  forwarded.

`test_guard.py` checks the blocking rules (including `::ffff:127.0.0.1`, `fc00::1`,
`169.254.169.254`), the scheme refusal and the signing round-trip:

```sh
pip install cryptography curl_cffi
python3 test_guard.py     # -> all guard tests passed
```

## The signing code

`sign_headers(body)` signs **the exact response body bytes** with Ed25519:

```
X-Signature:     base64(Ed25519(private_key, body_bytes))
X-Signature-Alg: ed25519
X-Key-Id:        url2md-2026-12
```

The public key is published at <https://url2md.dev/pubkey.txt> (raw base64 and PEM).
Verify a live response:

```sh
curl -sS -D h.txt https://url2md.dev/https://example.com/ -o body.txt
grep -i '^x-signature:' h.txt | cut -d' ' -f2 | base64 -d > sig.bin
curl -sS https://url2md.dev/pubkey.txt | sed -n '/BEGIN PUBLIC KEY/,$p' > pub.pem
openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in body.txt -sigfile sig.bin
# -> Signature Verified Successfully
```

Scope: a valid signature shows the bytes came from the server and, with a pinned
key, were not altered in transit. Without pinning it only protects against tampering
after the server (a cache or CDN). It cannot attest that the page was converted
faithfully — only that the server signed what it sent. Static pages (`/about`,
`/llms.txt`, …) are not signed; reader responses (`GET /<url>`, `POST /` batch) are.

## Reference verifier (client side)

`verify/url2md_verify.py` is a one-file verifier you can point at any URL you asked
url2md.dev to read:

```sh
pip install cryptography beautifulsoup4 lxml
python3 verify/url2md_verify.py https://example.com/ --allow-new-key   # first run pins the key
python3 verify/url2md_verify.py https://example.com/                   # later runs
```

It does three things:

1. **Signature check** — verifies `X-Signature` (Ed25519) over the exact response
   body against a pinned public key (pin file `~/.url2md_pin.json`, written
   atomically). A changed key for a known `X-Key-Id` is a hard failure; an unknown
   `X-Key-Id` is refused unless you pass `--allow-new-key`.
2. **Key anchor** — the same public key is mirrored in this repo (`pubkey.txt`), and
   the verifier fetches that copy from
   `raw.githubusercontent.com/WebWire-NL/url2md-guard/main/pubkey.txt`. The two
   copies must agree, so pinning does not rest on url2md.dev alone.
3. **Sanity check (optional, heuristic)** — compares the Markdown with the raw HTML
   page: flags Markdown lines / links that are not in the page. It is a reason to
   look, not proof: it cannot detect dropped content, and tables/quoting can give
   false hits. `--no-sanity` skips it (and then no raw fetch is made).

`--watch-static` additionally hash-pins the unsigned pages `/llms.txt` and `/about`
and prints a note when one of them changes (a change is a note, not an alarm).

`pubkey.txt` in this repo is a byte-for-byte mirror of
<https://url2md.dev/pubkey.txt>; keep the two in sync on key rotation.

## Licence

MIT — see [LICENSE](LICENSE). The hosted service is provided as is:
<https://url2md.dev/terms>.
