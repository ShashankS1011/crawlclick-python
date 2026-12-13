"""Forward-confirmed reverse DNS (FCrDNS) with the rules CrawlClick's verifier uses.

See https://docs.crawlclick.com/verification/reverse-dns/. Three lookups, all of which must agree:

1. Reverse: the PTR names for the connecting address (IPv4-mapped IPv6 is unmapped first).
2. Suffix: lower-case each name, drop a trailing dot, keep the *first* that ends with one of the
   agent's ``rdns_suffixes`` (each starts with a dot, so ``evilgooglebot.com`` cannot match).
3. Forward: that name's A and AAAA records must include the original address.

A refutation (no PTR, no allowed suffix, forward lookup without the address) is authoritative. A DNS
*error* is not evidence: a resolver timeout must not turn a genuine crawler into a spoof, so it is
``no-evidence``, and it should not be cached.

CrawlClick's production edge does not use this method (published ranges cover every ad-eligible agent
that publishes suffixes); it remains a sound check for your own bot rules. Cache verdicts per address.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import ClassVar, Literal, Protocol

from .ip_ranges import normalize_ip

__all__ = [
    "CachedReverseDns",
    "DnsNotFound",
    "RdnsResult",
    "RdnsVerdict",
    "Resolver",
    "SocketResolver",
    "verify_reverse_dns",
]

RdnsResult = Literal["rdns", "refuted", "no-evidence"]


class DnsNotFound(LookupError):
    """The name or address has no record (NXDOMAIN / no data). Not a failure: an empty answer."""


class Resolver(Protocol):
    """Raise :class:`DnsNotFound` for "no record"; raise anything else for a failed lookup."""

    def reverse(self, ip: str) -> Sequence[str]: ...

    def forward(self, host: str) -> Sequence[str]: ...


class SocketResolver:
    """The system resolver via :mod:`socket`. Note that it consults ``/etc/hosts``; for an
    untrusted host file, supply a resolver that queries DNS directly."""

    _NOT_FOUND_H: ClassVar[frozenset[int]] = frozenset({1, 4})  # HOST_NOT_FOUND, NO_DATA

    def reverse(self, ip: str) -> Sequence[str]:
        try:
            name, aliases, _ = socket.gethostbyaddr(ip)
        except socket.herror as err:
            if err.errno in self._NOT_FOUND_H:
                raise DnsNotFound(ip) from err
            raise
        return [name, *aliases]

    def forward(self, host: str) -> Sequence[str]:
        not_found = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as err:
            if err.errno in not_found:
                raise DnsNotFound(host) from err
            raise
        return [str(info[4][0]) for info in infos]


@dataclass(frozen=True)
class RdnsVerdict:
    result: RdnsResult
    detail: str

    @property
    def verified(self) -> bool:
        return self.result == "rdns"


def verify_reverse_dns(ip: str, suffixes: Sequence[str], resolver: Resolver | None = None) -> RdnsVerdict:
    """Check ``ip`` (the connecting address) against an agent's ``rdns_suffixes``."""
    dns = resolver or SocketResolver()
    addr = normalize_ip(ip)
    if addr is None:
        return RdnsVerdict("refuted", f"not an IP address: {ip}")
    wanted = [s.lower() for s in suffixes if s]
    if not wanted:
        return RdnsVerdict("no-evidence", "the agent publishes no reverse-DNS suffixes")

    try:
        names = list(dns.reverse(str(addr)))
    except DnsNotFound:
        names = []
    except Exception as err:  # noqa: BLE001 - any resolver failure is "no evidence"
        return RdnsVerdict("no-evidence", f"reverse DNS failed: {err!r}")
    if not names:
        return RdnsVerdict("refuted", f"no PTR record for {addr}")

    # Only the first name with an allowed suffix is forward-checked.
    host = next(
        (h for h in (n.lower().rstrip(".") for n in names) if any(h.endswith(s) for s in wanted)),
        None,
    )
    if host is None:
        return RdnsVerdict("refuted", f"PTR {', '.join(names)} matched no suffix")

    try:
        answers = list(dns.forward(host))
    except DnsNotFound:
        answers = []
    except Exception as err:  # noqa: BLE001
        return RdnsVerdict("no-evidence", f"forward DNS failed for {host}: {err!r}")
    if any(normalize_ip(a) == addr for a in answers):
        return RdnsVerdict("rdns", host)
    return RdnsVerdict("refuted", f"forward lookup for {host} does not return {addr}")


class CachedReverseDns:
    """Per-address verdict cache. Failed lookups (``no-evidence``) are not cached."""

    def __init__(
        self,
        resolver: Resolver | None = None,
        ttl_s: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._resolver = resolver
        self._ttl = ttl_s
        self._clock = clock
        self._cache: dict[tuple[str, tuple[str, ...]], tuple[float, RdnsVerdict]] = {}

    def verify(self, ip: str, suffixes: Sequence[str]) -> RdnsVerdict:
        key = (ip, tuple(suffixes))
        hit = self._cache.get(key)
        now = self._clock()
        if hit is not None and hit[0] > now:
            return hit[1]
        verdict = verify_reverse_dns(ip, suffixes, self._resolver)
        if verdict.result != "no-evidence":
            self._cache[key] = (now + self._ttl, verdict)
        return verdict
