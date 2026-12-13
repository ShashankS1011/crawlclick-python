"""The CrawlClick crawler registry (``crawlers.json``) and how to match a request against it.

The registry is compiled into the CrawlClick API and published at
https://docs.crawlclick.com/crawlers.json; every entry cites the vendor's own documentation in
``docs``. Field meanings are on https://docs.crawlclick.com/verification/registry/.

A match is a *claim*, not an identity: anyone can send a ``User-Agent``. Turn it into an identity with
:mod:`crawlclick.verify.ip_ranges`, :mod:`crawlclick.verify.web_bot_auth` or
:mod:`crawlclick.verify.reverse_dns`.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from .._http import HttpRequest, Transport, default_transport

__all__ = [
    "AD_ELIGIBLE_PHASES",
    "REGISTRY_URL",
    "Agent",
    "Phase",
    "Registry",
    "load_registry",
    "signature_agent_url",
]

REGISTRY_URL = "https://docs.crawlclick.com/crawlers.json"

Phase = Literal["training", "search_index", "user_live", "agentic", "unknown"]

AD_ELIGIBLE_PHASES: frozenset[str] = frozenset({"search_index", "user_live", "agentic"})
"""Training crawls are never ad-eligible, whatever an entry's ``ad_eligible`` flag says."""


@dataclass(frozen=True)
class Agent:
    """One registry entry. See https://docs.crawlclick.com/verification/registry/ for each field."""

    id: str
    vendor: str
    product: str
    phase: str
    ad_eligible: bool
    ua_match: tuple[str, ...]
    rdns_suffixes: tuple[str, ...]
    ip_range_source: str | None
    supports_signature: bool
    signature_agent: str | None
    key_directory: str | None
    docs: str
    raw: Mapping[str, Any] = field(repr=False, compare=False, default_factory=dict)

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> Agent:
        return cls(
            id=str(entry["id"]),
            vendor=str(entry["vendor"]),
            product=str(entry["product"]),
            phase=str(entry["phase"]),
            ad_eligible=bool(entry["ad_eligible"]),
            ua_match=tuple(str(t) for t in entry.get("ua_match") or ()),
            rdns_suffixes=tuple(str(s) for s in entry.get("rdns_suffixes") or ()),
            ip_range_source=entry.get("ip_range_source") or None,
            supports_signature=bool(entry.get("supports_signature", False)),
            signature_agent=entry.get("signature_agent") or None,
            key_directory=entry.get("key_directory") or None,
            docs=str(entry.get("docs", "")),
            raw=dict(entry),
        )

    @property
    def phase_is_ad_eligible(self) -> bool:
        """Whether this agent could ever carry a placement: ``ad_eligible`` *and* an eligible phase.

        Necessary, not sufficient: a request is billed only once it also reaches a verified tier.
        """
        return self.ad_eligible and self.phase in AD_ELIGIBLE_PHASES


def signature_agent_url(header: str | None) -> str:
    """The URL in a ``Signature-Agent`` header, lower-cased with trailing slashes removed.

    Reads both spellings: the plain quoted URL (``"https://chatgpt.com"``) and the labelled dictionary
    form (``g="https://agent.bot.goog"``). Only the first member is read.
    """
    first = (header or "").split(",")[0].strip()
    label, sep, rest = first.partition("=")
    value = rest.strip() if sep and '"' not in label and ":" not in label else first
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value.strip().rstrip("/").lower()


@dataclass(frozen=True)
class Registry:
    """The registry, in file order. Order matters: entries run from most specific to most generic."""

    agents: tuple[Agent, ...]
    last_reviewed: str | None = None

    @classmethod
    def from_json(cls, doc: Mapping[str, Any]) -> Registry:
        agents = doc.get("agents")
        if not isinstance(agents, list):
            raise ValueError("not a crawler registry: no agents array")
        return cls(
            agents=tuple(Agent.from_json(a) for a in agents),
            last_reviewed=doc.get("last_reviewed"),
        )

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> Registry:
        with open(path, encoding="utf-8") as f:
            return cls.from_json(json.load(f))

    def __iter__(self) -> Iterator[Agent]:
        return iter(self.agents)

    def __len__(self) -> int:
        return len(self.agents)

    def get(self, agent_id: str) -> Agent | None:
        return next((a for a in self.agents if a.id == agent_id), None)

    def match_user_agent(self, user_agent: str | None) -> Agent | None:
        """The first entry, in registry order, with a ``ua_match`` token in the lower-cased header.

        This is what the API's ``match_user_agent`` does. Do not sort the entries first.
        """
        ua = (user_agent or "").lower()
        if not ua:
            return None
        for agent in self.agents:
            if any(token and token in ua for token in agent.ua_match):
                return agent
        return None

    def match_signature_agent(self, header: str | None) -> Agent | None:
        """The entry whose ``signature_agent`` equals the ``Signature-Agent`` URL, compared
        case-insensitively with trailing slashes removed."""
        named = signature_agent_url(header)
        if not named:
            return None
        for agent in self.agents:
            if agent.signature_agent and agent.signature_agent.rstrip("/").lower() == named:
                return agent
        return None

    def claimed_agent(self, headers: Mapping[str, str]) -> Agent | None:
        """The agent a request claims to be: by ``User-Agent`` first; failing that, only when the
        request carries both ``Signature`` and ``Signature-Input``, by ``Signature-Agent``.

        ``headers`` keys are compared case-insensitively.
        """
        lower = {k.lower(): v for k, v in headers.items()}
        agent = self.match_user_agent(lower.get("user-agent"))
        if agent is not None:
            return agent
        if "signature" not in lower or "signature-input" not in lower:
            return None
        return self.match_signature_agent(lower.get("signature-agent"))

    def range_sources(self) -> Sequence[str]:
        """Every distinct ``ip_range_source``, in first-seen order."""
        seen: dict[str, None] = {}
        for agent in self.agents:
            if agent.ip_range_source:
                seen.setdefault(agent.ip_range_source, None)
        return list(seen)


def load_registry(
    url: str = REGISTRY_URL, *, transport: Transport | None = None, timeout_s: float = 10.0
) -> Registry:
    """Fetch and parse the registry. Refresh it on the order of days, not per request."""
    response = (transport or default_transport())(
        HttpRequest(method="GET", url=url, headers={"Accept": "application/json"}, timeout=timeout_s)
    )
    if response.status != 200:
        raise OSError(f"{url}: HTTP {response.status}")
    return Registry.from_json(json.loads(response.body))
