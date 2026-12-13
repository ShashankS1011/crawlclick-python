"""Verify a Web Bot Auth (RFC 9421, Ed25519) request signature with CrawlClick's rules.

A port of the reference verifier on https://docs.crawlclick.com/verification/web-bot-auth/. In order:

1. Parse the first ``Signature-Input`` member; unparseable → refuted.
2. Its ``keyid`` (or one anywhere in the header); none → refuted.
3. A key id not held is **no evidence** (the vendor may have rotated); not refuted.
4. ``alg``, if present, must be ``ed25519``.
5. ``@method``, ``@authority`` and ``@path`` must be covered.
6. ``created`` and ``expires`` are required; ``expires > created``; window ≤ 3600 s; ``created`` at
   most 60 s in the future; now at most 60 s past ``expires``.
7. The same-label ``Signature`` member must decode to 64 bytes.
8. Build the signature base; an unsupported (``@query``, ``@target-uri`` …) or missing component fails.
9. Verify Ed25519 over the base.
10. The key must belong to the same vendor as the claimed agent.

Not checked, as in CrawlClick: ``nonce`` and ``tag``, replay, the directory's own signature, and any
``Signature-Input`` member after the first.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .._b64 import b64url_encode
from .._http import HttpRequest, Transport, TransportError, default_transport
from .registry import Agent, Registry

__all__ = [
    "KeyDirectory",
    "SignatureOutcome",
    "SignatureResult",
    "parse_signature_input",
    "signature_base",
    "thumbprint",
    "verify_request",
    "verify_signed_request",
]

MAX_SKEW_SECS = 60
MAX_VALIDITY_SECS = 3600
REQUIRED = ("@method", "@authority", "@path")
_B64URL = re.compile(r"^[A-Za-z0-9_\-+/]*$")
_B64 = re.compile(r"^[A-Za-z0-9+/]*$")
_SECONDS = re.compile(r"^\+?[0-9]+$")

SignatureOutcome = Literal["verified", "refuted", "no-evidence"]


@dataclass(frozen=True)
class SignatureResult:
    outcome: SignatureOutcome
    keyid: str | None
    reason: str

    @property
    def verified(self) -> bool:
        return self.outcome == "verified"


def _b64url_decode(text: str) -> bytes:
    text = text.replace("+", "-").replace("/", "_")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def thumbprint(x: str) -> str:
    """RFC 7638 thumbprint of an Ed25519 JWK: the ``keyid`` Web Bot Auth uses."""
    canonical = '{"crv":"Ed25519","kty":"OKP","x":"%s"}' % x
    return b64url_encode(hashlib.sha256(canonical.encode()).digest())


class KeyDirectory:
    """Ed25519 keys by key id, each bound to the vendor whose directory named it."""

    def __init__(self) -> None:
        self.keys: dict[str, tuple[Ed25519PublicKey, str]] = {}

    def __contains__(self, keyid: object) -> bool:
        return keyid in self.keys

    def __len__(self) -> int:
        return len(self.keys)

    def add_jwks(self, doc: Mapping[str, Any], vendor: str, source: str = "directory") -> int:
        """Add a JWK set's usable keys; returns how many. Raises :class:`ValueError` when none are
        usable (keep the previously held keys in that case)."""
        found: dict[str, tuple[Ed25519PublicKey, str]] = {}
        keys = doc.get("keys") if isinstance(doc, Mapping) else None
        for jwk in keys if isinstance(keys, list) else []:
            if not isinstance(jwk, Mapping):
                continue
            if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
                continue
            x = jwk["x"].strip().rstrip("=")
            if not _B64URL.match(x):
                continue
            try:
                raw = _b64url_decode(x)
            except ValueError:
                continue
            if len(raw) != 32:
                continue
            try:
                entry = (Ed25519PublicKey.from_public_bytes(raw), vendor)
            except ValueError:
                continue
            kid = jwk.get("kid")
            if isinstance(kid, str) and kid:
                found[kid] = entry
            found[thumbprint(x)] = entry
        if not found:
            raise ValueError(f"{source}: no Ed25519 keys")
        self.keys.update(found)
        return len(found)

    def load(
        self, url: str, vendor: str, *, transport: Transport | None = None, timeout_s: float = 10.0
    ) -> int:
        """Fetch one ``/.well-known/http-message-signatures-directory`` and add its keys."""
        response = (transport or default_transport())(
            HttpRequest(method="GET", url=url, headers={"Accept": "application/json"}, timeout=timeout_s)
        )
        if response.status != 200:
            raise ValueError(f"{url}: HTTP {response.status}")
        try:
            doc = json.loads(response.body)
        except ValueError as err:
            raise ValueError(f"{url}: not JSON") from err
        return self.add_jwks(doc, vendor, url)

    @classmethod
    def load_registry(
        cls,
        registry: Registry,
        *,
        transport: Transport | None = None,
        on_error: Callable[[str, str], None] | None = None,
    ) -> KeyDirectory:
        """Load every ``key_directory`` the registry names, binding each to the entry's vendor.
        A directory that fails is reported to ``on_error`` and skipped."""
        directory = cls()
        seen: set[tuple[str, str]] = set()
        for agent in registry:
            if not agent.key_directory or (agent.key_directory, agent.vendor) in seen:
                continue
            seen.add((agent.key_directory, agent.vendor))
            try:
                directory.load(agent.key_directory, agent.vendor, transport=transport)
            except (TransportError, ValueError) as err:
                if on_error is not None:
                    on_error(agent.key_directory, str(err))
        return directory


def parse_signature_input(header: str) -> dict[str, Any] | None:
    """The first member of ``Signature-Input``, or ``None`` if it does not parse."""
    label, sep, value = header.partition("=")
    if not sep:
        return None
    label, value = label.strip(), value.strip()
    close = value.find(")")
    if close < 1 or not value.startswith("("):
        return None
    comma = value.find(",", close)
    params_value = value[: comma if comma >= 0 else len(value)].strip()
    components = [c.strip('"').lower() for c in value[1:close].split()]
    found: dict[str, Any] = {"label": label, "components": components, "params_value": params_value}
    for param in params_value[close + 1 :].split(";"):
        name, sep, raw = param.partition("=")
        if not sep:
            continue
        name, raw = name.strip(), raw.strip().strip('"')
        if name == "keyid":
            found["keyid"] = raw
        elif name == "alg":
            found["alg"] = raw.lower()
        elif name in ("created", "expires"):
            found[name] = int(raw) if _SECONDS.match(raw) else None
    return found


def signature_base(
    method: str | None, path: str | None, headers: Mapping[str, str], parsed: Mapping[str, Any]
) -> str | None:
    """The RFC 9421 signature base, or ``None``. ``headers`` has lower-case names; ``path`` has no
    query string."""
    lines = []
    for c in parsed["components"]:
        if c == "@method":
            value = (method if method is not None else "GET").upper()
        elif c == "@authority":
            if "host" not in headers:
                return None
            value = headers["host"].lower()
        elif c == "@path":
            value = path if path is not None else "/"
        elif c.startswith("@"):
            return None  # @query, @target-uri and the rest are not supported
        elif c in headers:
            value = headers[c].strip()
        else:
            return None
        lines.append('"%s": %s' % (c, value))
    lines.append('"@signature-params": ' + parsed["params_value"])
    return "\n".join(lines)


def _signature_bytes(header: str, label: str) -> bytes | None:
    for member in header.split(","):
        name, sep, value = member.partition("=")
        if not sep or name.strip() != label:
            continue
        value = value.strip()
        if len(value) < 2 or not (value.startswith(":") and value.endswith(":")):
            return None
        b64 = re.sub(r"[=\s]", "", value[1:-1])
        if not _B64.match(b64):
            return None
        try:
            return base64.b64decode(b64 + "=" * (-len(b64) % 4))
        except ValueError:
            return None
    return None


def verify_signed_request(
    method: str | None,
    path: str | None,
    headers: Mapping[str, str],
    keys: KeyDirectory | Mapping[str, tuple[Ed25519PublicKey, str]],
    vendor: str,
    now: int | None = None,
) -> SignatureResult:
    """Verify one request for a claimed agent of ``vendor``.

    ``headers`` maps names to values (any case). ``path`` must not include the query string.
    """
    held = keys.keys if isinstance(keys, KeyDirectory) else keys
    headers = {k.lower(): v for k, v in headers.items()}
    now = int(time.time()) if now is None else now
    sig_input, sig_header = headers.get("signature-input"), headers.get("signature")
    if sig_input is None or sig_header is None:
        return SignatureResult("no-evidence", None, "request is not signed")
    parsed = parse_signature_input(sig_input)
    if parsed is None:
        return SignatureResult("refuted", None, "unparseable Signature-Input")
    keyid = parsed.get("keyid")
    if keyid is None:
        m = re.search(r'keyid="*([^";,]+)', sig_input)
        keyid = m.group(1) if m else None
    if not keyid:
        return SignatureResult("refuted", None, "no keyid")
    if keyid not in held:
        return SignatureResult("no-evidence", keyid, "key not held")
    public_key, key_vendor = held[keyid]
    if parsed.get("alg") not in (None, "ed25519"):
        return SignatureResult("refuted", keyid, "alg " + str(parsed["alg"]))
    for c in REQUIRED:
        if c not in parsed["components"]:
            return SignatureResult("refuted", keyid, c + " not covered")
    created, expires = parsed.get("created"), parsed.get("expires")
    if created is None or expires is None:
        return SignatureResult("refuted", keyid, "created and expires are required")
    if expires <= created or expires - created > MAX_VALIDITY_SECS:
        return SignatureResult("refuted", keyid, "validity window")
    if created > now + MAX_SKEW_SECS or now > expires + MAX_SKEW_SECS:
        return SignatureResult("refuted", keyid, "outside validity window")
    sig = _signature_bytes(sig_header, parsed["label"])
    if sig is None or len(sig) != 64:
        return SignatureResult("refuted", keyid, "no usable signature for this label")
    base = signature_base(method, path, headers, parsed)
    if base is None:
        return SignatureResult("refuted", keyid, "a covered component is unsupported or absent")
    try:
        public_key.verify(sig, base.encode("utf-8"))
    except InvalidSignature:
        return SignatureResult("refuted", keyid, "bad signature")
    if key_vendor.lower() != vendor.lower():
        return SignatureResult("refuted", keyid, "key is registered to " + key_vendor)
    return SignatureResult("verified", keyid, "signature verified")


def verify_request(
    method: str,
    raw_path: str,
    headers: Mapping[str, str],
    registry: Registry,
    keys: KeyDirectory,
    now: int | None = None,
) -> tuple[Agent | None, SignatureResult]:
    """Claim an agent the way CrawlClick does, then verify the signature against its vendor.

    ``raw_path`` may include a query string; ``@path`` never does.
    """
    agent = registry.claimed_agent(headers)
    if agent is None:
        return None, SignatureResult("no-evidence", None, "no registry agent claimed")
    path = raw_path.split("?", 1)[0]
    return agent, verify_signed_request(method, path, headers, keys, agent.vendor, now)
