from __future__ import annotations

from collections.abc import Sequence

from crawlclick.verify import CachedReverseDns, DnsNotFound, verify_reverse_dns

SUFFIXES = [".googlebot.com", ".google.com"]


class FakeResolver:
    def __init__(self, ptr: dict[str, object], forward: dict[str, object]) -> None:
        self.ptr, self.fwd, self.calls = ptr, forward, 0

    def _answer(self, table: dict[str, object], key: str) -> Sequence[str]:
        self.calls += 1
        value = table.get(key, DnsNotFound(key))
        if isinstance(value, Exception):
            raise value
        return value  # type: ignore[return-value]

    def reverse(self, ip: str) -> Sequence[str]:
        return self._answer(self.ptr, ip)

    def forward(self, host: str) -> Sequence[str]:
        return self._answer(self.fwd, host)


GOOD = FakeResolver(
    {"66.249.66.1": ["crawl-66-249-66-1.googlebot.com."], "2001:4860:4801::1": ["x.GoogleBot.com"]},
    {"crawl-66-249-66-1.googlebot.com": ["66.249.66.1"], "x.googlebot.com": ["2001:4860:4801:0::1"]},
)


def test_confirmed() -> None:
    v = verify_reverse_dns("66.249.66.1", SUFFIXES, GOOD)
    assert v.result == "rdns" and v.detail == "crawl-66-249-66-1.googlebot.com" and v.verified


def test_ipv4_mapped_and_ipv6() -> None:
    assert verify_reverse_dns("::ffff:66.249.66.1", SUFFIXES, GOOD).result == "rdns"
    assert verify_reverse_dns("2001:4860:4801::1", SUFFIXES, GOOD).result == "rdns"


def test_refutations_are_authoritative() -> None:
    r = FakeResolver(
        {"1.1.1.1": [], "2.2.2.2": ["crawl.evilgooglebot.com"], "3.3.3.3": ["a.googlebot.com"]},
        {"a.googlebot.com": ["9.9.9.9"]},
    )
    assert verify_reverse_dns("1.1.1.1", SUFFIXES, r).result == "refuted"  # no PTR
    assert verify_reverse_dns("4.4.4.4", SUFFIXES, r).result == "refuted"  # NXDOMAIN
    assert verify_reverse_dns("2.2.2.2", SUFFIXES, r).result == "refuted"  # look-alike suffix
    assert verify_reverse_dns("3.3.3.3", SUFFIXES, r).result == "refuted"  # forward mismatch
    assert verify_reverse_dns("not-an-ip", SUFFIXES, r).result == "refuted"


def test_only_the_first_matching_name_is_forward_checked() -> None:
    r = FakeResolver(
        {"5.5.5.5": ["other.example", "a.googlebot.com", "b.googlebot.com"]},
        {"a.googlebot.com": ["6.6.6.6"], "b.googlebot.com": ["5.5.5.5"]},
    )
    assert verify_reverse_dns("5.5.5.5", SUFFIXES, r).result == "refuted"


def test_lookup_errors_are_no_evidence() -> None:
    r = FakeResolver(
        {"7.7.7.7": TimeoutError("timeout"), "8.8.8.8": ["a.googlebot.com"]},
        {"a.googlebot.com": OSError("SERVFAIL")},
    )
    assert verify_reverse_dns("7.7.7.7", SUFFIXES, r).result == "no-evidence"
    assert verify_reverse_dns("8.8.8.8", SUFFIXES, r).result == "no-evidence"
    assert verify_reverse_dns("8.8.8.8", [], r).result == "no-evidence"


def test_cache_keeps_verdicts_but_not_failures() -> None:
    now = [0.0]
    r = FakeResolver(
        {"66.249.66.1": ["crawl.googlebot.com"], "7.7.7.7": TimeoutError()},
        {"crawl.googlebot.com": ["66.249.66.1"]},
    )
    cache = CachedReverseDns(r, ttl_s=3600, clock=lambda: now[0])
    cache.verify("66.249.66.1", SUFFIXES)
    cache.verify("66.249.66.1", SUFFIXES)
    assert r.calls == 2  # one reverse + one forward, then served from cache
    cache.verify("7.7.7.7", SUFFIXES)
    cache.verify("7.7.7.7", SUFFIXES)
    assert r.calls == 4  # failures are retried
    now[0] = 3601
    cache.verify("66.249.66.1", SUFFIXES)
    assert r.calls == 6
