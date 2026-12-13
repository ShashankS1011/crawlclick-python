from __future__ import annotations

import pytest

from crawlclick import HttpRequest, HttpResponse, TransportError
from crawlclick.publisher import (
    CRAWLER_USER_AGENT,
    HUMAN_USER_AGENT,
    IntegrationCheckError,
    integration_check,
    validate_path,
)

from .conftest import FakeTransport, response

SERVED = {"X-Crawlclick": "served", "Cache-Control": "private, no-store"}


def by_agent(crawler: HttpResponse, human: HttpResponse):  # type: ignore[no-untyped-def]
    def reply(request: HttpRequest) -> HttpResponse:
        return crawler if request.headers["User-Agent"] == CRAWLER_USER_AGENT else human

    return FakeTransport([reply, reply])


def test_ready_when_crawler_is_routed_and_human_is_not() -> None:
    fake = by_agent(response(200, "", SERVED), response(200, "", {"Cache-Control": "max-age=60"}))
    check = integration_check("https://WWW.Example.com", transport=fake, clock=lambda: 1796342400.5)
    assert check.to_dict() == {
        "host": "www.example.com",
        "path": "/",
        "ready": True,
        "crawler": {"status": 200, "crawlclick_routed": True, "cache_safe": True},
        "human": {"status": 200, "crawlclick_routed": False, "cache_safe": False},
        "message": "Worker routing and fail-safe human bypass are visible from the public Internet",
        "checked_at": 1796342400,
    }
    agents = [r.headers["User-Agent"] for r in fake.requests]
    assert agents == [CRAWLER_USER_AGENT, HUMAN_USER_AGENT]
    for r in fake.requests:
        assert r.url == "https://www.example.com/" and r.method == "GET"
        assert r.headers["Accept"] == "text/html,application/xhtml+xml"
        assert r.follow_redirects is False and r.timeout == 12.0


@pytest.mark.parametrize(
    ("crawler", "human"),
    [
        (response(200), response(200)),  # not attached
        (response(404), response(404)),  # 4xx falls back
        (response(200, "", {"X-Crawlclick": "served"}), response(200)),  # not cache-safe
        (response(503, "", SERVED), response(200)),  # 5xx
        (response(200, "", SERVED), response(200, "", SERVED)),  # human routed
        (response(200, "", {**SERVED, "X-Crawlclick": "Served"}), response(200)),  # exact value only
    ],
)
def test_not_ready(crawler: HttpResponse, human: HttpResponse) -> None:
    check = integration_check("www.example.com", transport=by_agent(crawler, human))
    assert not check.ready
    assert check.message.startswith("The public route is not ready")


def test_path_from_url_or_argument() -> None:
    fake = by_agent(response(200, "", SERVED), response(200))
    assert integration_check("https://example.com/blog/post?x=1", transport=fake).path == "/blog/post?x=1"
    fake = by_agent(response(200, "", SERVED), response(200))
    assert integration_check("example.com", "/a", transport=fake).path == "/a"


@pytest.mark.parametrize("path", ["", "a", "//evil", "/a#b", "/a\nb", "/" + "a" * 2048])
def test_path_rules(path: str) -> None:
    with pytest.raises(ValueError):
        validate_path(path)


def test_probe_failure_raises() -> None:
    with pytest.raises(IntegrationCheckError):
        integration_check("example.com", transport=FakeTransport([TransportError("tls")]))
