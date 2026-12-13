"""Hermetic test doubles: no test touches the network or sleeps."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from crawlclick import Headers, HttpRequest, HttpResponse, TransportError
from crawlclick.verify import Registry

FIXTURES = Path(__file__).parent / "fixtures"

Reply = HttpResponse | Exception | Callable[[HttpRequest], HttpResponse]


def response(status: int, body: Any = b"", headers: Mapping[str, str] | None = None) -> HttpResponse:
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return HttpResponse(status, Headers(headers or {}), body)


class FakeTransport:
    """Replies by URL (a list is consumed in order) or from one queue; records every request."""

    def __init__(self, replies: list[Reply] | Mapping[str, Reply | list[Reply]] | None = None) -> None:
        self.requests: list[HttpRequest] = []
        self._queue: list[Reply] = list(replies) if isinstance(replies, list) else []
        self._by_url: dict[str, Any] = dict(replies) if isinstance(replies, Mapping) else {}

    def __call__(self, request: HttpRequest) -> HttpResponse:
        self.requests.append(request)
        if self._by_url:
            if request.url not in self._by_url:
                raise TransportError(f"no fake for {request.url}")
            reply = self._by_url[request.url]
            if isinstance(reply, list):
                reply = reply.pop(0)
        else:
            if not self._queue:
                raise AssertionError("unexpected request: " + request.url)
            reply = self._queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if callable(reply) and not isinstance(reply, HttpResponse):
            return reply(request)
        return reply


class FakeClock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def registry() -> Registry:
    return Registry.from_file(FIXTURES / "crawlers.json")


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()
