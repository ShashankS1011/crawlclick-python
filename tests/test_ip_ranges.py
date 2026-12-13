from __future__ import annotations

import json

import pytest

from crawlclick import TransportError
from crawlclick.verify import IpRanges, Registry, normalize_ip, parse_published

from .conftest import FakeTransport, response

GOOGLE_SHAPE = json.dumps(
    {
        "creationTime": "2026-07-01T00:00:00Z",
        "prefixes": [
            {"ipv4Prefix": "23.102.140.112/28"},
            {"ipv6Prefix": "2a01:111:2054::/48"},
            {"ipv4Prefix": "not-a-cidr"},
            {"somethingElse": "1.2.3.4/32"},
            {"ipv4Prefix": "203.0.113.0/24"},
            {"ipv4Prefix": "203.0.113.128/25"},
        ],
    }
)

AMAZON_PAGE = (
    "<html><body><pre>{&quot;createDate&quot;:&quot;2026-01-01&quot;,&quot;prefixes&quot;:["
    "{&quot;ip_prefix&quot;:&quot;x&quot;,&quot;ipv4Prefix&quot;:&quot;52.70.240.171&quot;},"
    "{&quot;ipv6Prefix&quot;:&quot;2600:1f18::1&quot;}]}</pre> &amp; more</body></html>"
)


def test_parse_google_shape_leaves_bad_cidrs_for_the_loader_to_drop() -> None:
    assert parse_published(GOOGLE_SHAPE) == [
        "23.102.140.112/28",
        "2a01:111:2054::/48",
        "not-a-cidr/32",
        "203.0.113.0/24",
        "203.0.113.128/25",
    ]


def test_parse_amazon_embedded_page_and_host_addresses() -> None:
    assert parse_published(AMAZON_PAGE) == ["52.70.240.171/32", "2600:1f18::1/128"]


def test_malformed_and_empty_are_different() -> None:
    with pytest.raises(ValueError):
        parse_published("<html>no list here</html>")
    with pytest.raises(ValueError):
        parse_published("<html>{&quot;prefixes&quot;:[]}</html>")  # embedded but empty
    assert parse_published('{"prefixes": []}') == []


@pytest.mark.parametrize(
    ("ip", "inside"),
    [
        ("23.102.140.112", True),
        ("23.102.140.127", True),
        ("23.102.140.128", False),
        ("::ffff:23.102.140.120", True),  # IPv4-mapped IPv6 is unmapped
        ("2a01:111:2054::1", True),
        ("2a01:111:2054:ffff:ffff:ffff:ffff:ffff", True),
        ("2a01:111:2055::", False),
        ("203.0.113.200", True),  # nested prefixes still match
        ("203.0.112.255", False),
        ("not an ip", False),
    ],
)
def test_contains_edges(ip: str, inside: bool) -> None:
    ranges = IpRanges.from_cidrs({"a": parse_published(GOOGLE_SHAPE)})
    assert ranges.contains("a", ip) is inside
    assert ranges.check("a", ip) == ("ip_range" if inside else "refuted")


def test_no_list_is_no_evidence() -> None:
    ranges = IpRanges.from_cidrs({"a": [], "b": ["bogus"]})
    assert not ranges.has("a") and not ranges.has("b")
    assert ranges.contains("a", "1.2.3.4") is None
    assert ranges.check("a", "1.2.3.4") == "no-evidence"


def test_normalize_ip() -> None:
    assert str(normalize_ip("::ffff:203.0.113.9")) == "203.0.113.9"
    assert str(normalize_ip(" 2001:db8::1 ")) == "2001:db8::1"
    assert normalize_ip("999.1.1.1") is None


def _registry() -> Registry:
    def agent(i: str, url: str | None, ua: str) -> dict:
        return {
            "id": i,
            "vendor": "V",
            "product": i,
            "phase": "user_live",
            "ad_eligible": True,
            "ua_match": [ua],
            "ip_range_source": url,
            "docs": "https://v",
        }

    return Registry.from_json(
        {
            "agents": [
                agent("one", "https://v.test/shared.json", "one-bot"),
                agent("two", "https://v.test/shared.json", "two-bot"),
                agent("three", "https://v.test/three.json", "three-bot"),
                agent("four", None, "four-bot"),
            ]
        }
    )


def test_load_fetches_each_url_once_and_shares_it() -> None:
    fake = FakeTransport(
        {
            "https://v.test/shared.json": response(200, '{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}'),
            "https://v.test/three.json": response(200, '{"prefixes":[{"ipv6Prefix":"2001:db8::/32"}]}'),
        }
    )
    ranges = IpRanges.load(_registry(), transport=fake)
    assert [r.url for r in fake.requests].count("https://v.test/shared.json") == 1
    assert sorted(ranges.agent_ids()) == ["one", "three", "two"]
    reg = _registry()
    assert ranges.check_request(reg, "x One-Bot/1", "198.51.100.7")[1] == "ip_range"
    assert ranges.check_request(reg, "x Two-Bot/1", "192.0.2.1")[1] == "refuted"
    assert ranges.check_request(reg, "x Four-Bot/1", "192.0.2.1")[1] == "no-evidence"
    assert ranges.check_request(reg, "Mozilla/5.0", "192.0.2.1") == (None, "not-claimed")


def test_failed_or_empty_refresh_keeps_the_previous_list() -> None:
    good = FakeTransport(
        {
            "https://v.test/shared.json": response(200, '{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}'),
            "https://v.test/three.json": response(200, '{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}'),
        }
    )
    first = IpRanges.load(_registry(), transport=good)
    errors: list = []
    bad = FakeTransport(
        {
            "https://v.test/shared.json": response(200, '{"prefixes":[]}'),
            "https://v.test/three.json": TransportError("down"),
        }
    )
    second = IpRanges.load(_registry(), previous=first, transport=bad, on_error=lambda u, e: errors.append(u))
    assert second.check("one", "198.51.100.1") == "ip_range"
    assert second.check("three", "192.0.2.1") == "ip_range"
    assert sorted(errors) == ["https://v.test/shared.json", "https://v.test/three.json"]
    assert len(second.errors) == 2
    # Without a previous list, a failure leaves the agent with no evidence either way.
    assert IpRanges.load(_registry(), transport=bad).check("one", "198.51.100.1") == "no-evidence"


def test_http_error_status_is_a_failed_fetch() -> None:
    fake = FakeTransport(
        {
            "https://v.test/shared.json": response(404, "nope"),
            "https://v.test/three.json": response(200, "garbage"),
        }
    )
    ranges = IpRanges.load(_registry(), transport=fake)
    assert ranges.agent_ids() == [] and len(ranges.errors) == 2


def test_real_registry_range_sources_are_distinct_urls(registry: Registry) -> None:
    sources = registry.range_sources()
    assert len(sources) == len(set(sources)) and all(s.startswith("https://") for s in sources)
