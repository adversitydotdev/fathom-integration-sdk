# fathom-integration

Python SDK for [Fathom integrations](https://github.com/adversitydotdev/fathom) (RFC 0005): JSON-RPC protocol, stdlib HTTP client, test harness, and packaging. No runtime dependencies.

## Install

```bash
pip install fathom-integration
# CLI (manifest.yaml, JSON Schema): pip install 'fathom-integration[cli]'
```

## HTTP client

`Http` retries 429 and 5xx with exponential backoff, maps vendor errors to typed exceptions, and supports pagination via Link headers or cursors.

```python
from fathom_integration import Http

for user in Http().paginate(
    "https://api.example/users",
    throttled=lambda r: r.status == 403 and b"rateLimitExceeded" in r.body,
):
    ...
```

Pass a custom `sleep` callback for tests. The default sleep resolves `time.sleep` on each call, so `monkeypatch.setattr("time.sleep", ...)` works without injecting `sleep=` into `Http`.

## JWT RS256

Pure-Python RS256 signing for service-account flows (Google, Azure AD, GitHub Apps). Parses PKCS#1 and PKCS#8 PEM private keys. Signs only; does not verify untrusted tokens.

```python
from fathom_integration import jwt_rs256

assertion = jwt_rs256(
    {
        "iss": "svc@proj.iam.gserviceaccount.com",
        "aud": "https://oauth2.googleapis.com/token",
        "iat": now,
        "exp": now + 3600,
    },
    pem,
)
```

## Cassettes

`Cassette` records scrubbed HTTP traffic for offline tests. Hand-written cassettes can set `"synthetic": true` at the top level. Per interaction, set `"match_body": false` when the request body varies (for example a JWT assertion with a new `iat` on every call) so replay does not depend on `body_sha256`.

## Development

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```