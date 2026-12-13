"""Identify and verify AI crawlers and agents with the CrawlClick registry and its rules.

* :mod:`.registry` — load ``crawlers.json`` and match a ``User-Agent`` or ``Signature-Agent`` (a claim).
* :mod:`.ip_ranges` — the vendor's published IP ranges (verified ``ip_range`` tier).
* :mod:`.web_bot_auth` — RFC 9421 Ed25519 request signatures (verified ``signature`` tier).
* :mod:`.reverse_dns` — forward-confirmed reverse DNS (verified ``rdns`` tier).

Overview of the tiers: https://docs.crawlclick.com/verification/
"""

from .ip_ranges import IpRangeResult, IpRanges, normalize_ip, parse_published
from .registry import (
    AD_ELIGIBLE_PHASES,
    REGISTRY_URL,
    Agent,
    Registry,
    load_registry,
    signature_agent_url,
)
from .reverse_dns import (
    CachedReverseDns,
    DnsNotFound,
    RdnsVerdict,
    Resolver,
    SocketResolver,
    verify_reverse_dns,
)
from .web_bot_auth import (
    KeyDirectory,
    SignatureResult,
    parse_signature_input,
    signature_base,
    thumbprint,
    verify_request,
    verify_signed_request,
)


def match_user_agent(registry: Registry, user_agent: str | None) -> Agent | None:
    """First registry entry, in file order, with a ``ua_match`` token in the lower-cased header."""
    return registry.match_user_agent(user_agent)


__all__ = [
    "AD_ELIGIBLE_PHASES",
    "REGISTRY_URL",
    "Agent",
    "CachedReverseDns",
    "DnsNotFound",
    "IpRangeResult",
    "IpRanges",
    "KeyDirectory",
    "RdnsVerdict",
    "Registry",
    "Resolver",
    "SignatureResult",
    "SocketResolver",
    "load_registry",
    "match_user_agent",
    "normalize_ip",
    "parse_published",
    "parse_signature_input",
    "signature_agent_url",
    "signature_base",
    "thumbprint",
    "verify_request",
    "verify_reverse_dns",
    "verify_signed_request",
]
