from __future__ import annotations

import json

import pytest

from crawlclick.verify import Registry, load_registry, match_user_agent, signature_agent_url

from .conftest import FIXTURES, FakeTransport, response


def test_fixture_is_the_published_shape(registry: Registry) -> None:
    assert registry.last_reviewed and len(registry) > 20
    ids = [a.id for a in registry]
    assert len(ids) == len(set(ids))
    for agent in registry:
        assert agent.phase in {"training", "search_index", "user_live", "agentic", "unknown"}
        assert all(t == t.lower() for t in agent.ua_match)
        assert all(s.startswith(".") for s in agent.rdns_suffixes)
        assert agent.docs.startswith("https://")


@pytest.mark.parametrize(
    ("ua", "expected"),
    [
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            "gptbot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
            "chatgpt-user",
        ),
        ("Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", "oai-searchbot"),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; "
            "+claudebot@anthropic.com)",
            "claudebot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
            "perplexitybot",
        ),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140 Safari/537.36", None),
        ("", None),
        (None, None),
    ],
)
def test_match_user_agent(registry: Registry, ua: str | None, expected: str | None) -> None:
    agent = match_user_agent(registry, ua)
    assert (agent.id if agent else None) == expected


def test_first_match_in_file_order_wins(registry: Registry) -> None:
    # Every entry's own tokens must resolve to that entry or to one listed before it.
    order = {a.id: i for i, a in enumerate(registry)}
    for agent in registry:
        for token in agent.ua_match:
            hit = registry.match_user_agent(f"Mozilla/5.0 ({token.upper()}/1.0)")
            assert hit is not None and order[hit.id] <= order[agent.id]


def test_no_sorting_dependency() -> None:
    doc = {
        "agents": [
            {
                "id": "specific",
                "vendor": "V",
                "product": "P",
                "phase": "user_live",
                "ad_eligible": True,
                "ua_match": ["bot-user"],
                "docs": "https://v",
            },
            {
                "id": "generic",
                "vendor": "V",
                "product": "P",
                "phase": "training",
                "ad_eligible": False,
                "ua_match": ["bot"],
                "docs": "https://v",
            },
        ]
    }
    reg = Registry.from_json(doc)
    assert reg.match_user_agent("x Bot-User y").id == "specific"  # type: ignore[union-attr]
    assert reg.match_user_agent("x Bot y").id == "generic"  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("header", "url"),
    [
        ('"https://chatgpt.com"', "https://chatgpt.com"),
        ('g="https://agent.bot.goog/"', "https://agent.bot.goog"),
        ('"HTTPS://ChatGPT.com/", x="y"', "https://chatgpt.com"),
        (None, ""),
    ],
)
def test_signature_agent_url(header: str | None, url: str) -> None:
    assert signature_agent_url(header) == url


def test_claimed_agent_by_signature_agent_only_when_signed(registry: Registry) -> None:
    browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140 Safari/537.36"
    signed = {
        "User-Agent": browser,
        "Signature-Agent": '"https://chatgpt.com"',
        "Signature": "sig1=:AA==:",
        "Signature-Input": 'sig1=("@method")',
    }
    assert registry.claimed_agent(signed).id == "chatgpt-agent"  # type: ignore[union-attr]
    unsigned = {"User-Agent": browser, "Signature-Agent": '"https://chatgpt.com"'}
    assert registry.claimed_agent(unsigned) is None
    google = {**signed, "signature-agent": 'g="https://agent.bot.goog"'}
    google.pop("Signature-Agent")
    assert registry.claimed_agent(google).id == "google-agent"  # type: ignore[union-attr]


def test_phase_eligibility(registry: Registry) -> None:
    for agent in registry:
        if agent.phase == "training":
            assert not agent.phase_is_ad_eligible
    assert not registry.get("googlebot").phase_is_ad_eligible  # type: ignore[union-attr]


def test_load_registry_over_a_fake_transport() -> None:
    body = (FIXTURES / "crawlers.json").read_bytes()
    fake = FakeTransport({"https://docs.crawlclick.com/crawlers.json": response(200, body)})
    assert len(load_registry(transport=fake)) == len(json.loads(body)["agents"])
    with pytest.raises(OSError):
        load_registry(transport=FakeTransport({"https://docs.crawlclick.com/crawlers.json": response(500)}))
    with pytest.raises(ValueError):
        Registry.from_json({"nope": []})
