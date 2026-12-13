# AGENTS.md — crawlclick-python

Orientation for a coding agent (or a human) working on this SDK, or using it in another codebase.

## What this is

The Python SDK for CrawlClick's public integration surfaces. It is a **packaging of the reference
code on https://docs.crawlclick.com**, not a new design. The docs, in turn, are kept from the
CrawlClick API's own code and contracts. So the order of authority is: API behaviour → docs page →
this SDK. If they disagree, the SDK is wrong.

| Module | Surface | Docs page it follows |
|---|---|---|
| `crawlclick.partner` | `POST /v1/decide`, `POST /v1/decide/receipts` | `/partners/reference-client/`, `/partners/receipts/`, `/partners/disclosure/` |
| `crawlclick.conversions` | `POST /v1/conversions`, `cc_click` | `/advertisers/conversions/` |
| `crawlclick.verify.registry` | `crawlers.json` | `/verification/registry/` |
| `crawlclick.verify.ip_ranges` | vendor range files | `/verification/ip-ranges/` |
| `crawlclick.verify.web_bot_auth` | RFC 9421 signatures, key directories | `/verification/web-bot-auth/` |
| `crawlclick.verify.reverse_dns` | FCrDNS | `/verification/reverse-dns/` |
| `crawlclick.publisher` | the console's integration check | `/publishers/integration-check/` |

## Rules that are load-bearing

- **Never invent a field, header, status, error code or limit.** If it is not on the docs page or in
  the API, it does not go in the SDK. Unknown response fields are tolerated (`Fill.raw`, `Agent.raw`).
- **`PartnerClient.decide` never raises and never retries.** An ad must not slow or break an answer.
- **Receipt retries:** only `503`, `429` and no-response; never `400/401/403/410`; backoff from 1 s,
  doubling to 60 s, honouring `Retry-After`, stopping 30 s before `expires_at`.
- **Conversion retries:** network error, `429`, `500`, `503`; never `400/401/404`; any `202` is final.
- **Verification:** a user-agent match is a claim. Only a non-empty range list can refute. An unknown
  Web Bot Auth key id is no evidence. A DNS error is no evidence. Keep these distinctions.
- **Money is integer micro-dollars** (`price_micros`). Never floats.
- **Credentials only from env vars or arguments**: `CRAWLCLICK_DECISION_URL`, `CRAWLCLICK_PARTNER_KEY`,
  `CRAWLCLICK_RECEIPT_KEY`, `CRAWLCLICK_RECEIPT_KEY_ID`, `CRAWLCLICK_CONVERSION_KEY`. Never log a key;
  `repr()` must never show one. They are server secrets and never belong in an app or browser.
- **One runtime dependency** (`cryptography`). HTTP goes through the injectable `Transport`.
- **Copy rules:** never promise citations, rankings or referrals; no prices or payout figures; say
  honestly which surfaces are Live and which are Coming.

## Build and test

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check . && ruff format --check . && mypy && pytest
```

Tests are hermetic: a `FakeTransport`, a fake clock/sleep and a fake DNS resolver; the only socket
use is a loopback HTTP server in `tests/test_transport.py`. `tests/fixtures/crawlers.json` is a copy
of the published registry; refresh it from https://docs.crawlclick.com/crawlers.json when the
registry changes and keep the tests green.

## Using this SDK from another codebase (for agents)

- Verify crawlers: `load_registry()` once, `IpRanges.load(registry, previous=old)` hourly in the
  background, `ranges.check_request(registry, ua, connecting_ip)` per request.
- Partner surfaces: `PartnerClient.from_env()`; `decide` → `render` → send the answer → `shown` →
  `confirm`. Render `disclosure.passage` verbatim.
- Advertisers: `capture_click_id(url)` on landing, store it, `ConversionsClient.from_env().report(id)`
  on conversion, from the server.

## Releasing

Bump `version` in `pyproject.toml` and `__version__`, add a CHANGELOG entry. Publishing to PyPI is a
CrawlClick decision; until it happens the README must keep saying "not on PyPI yet".
