"""Reproduce the CrawlClick publisher integration check from your own machine.

The console's "Check integration" requests ``https://<host><path>`` twice and checks that the edge
sends the crawler probe through CrawlClick and leaves the human probe on your origin. This module runs
the same two probes with the same headers and the same rules, as documented on
https://docs.crawlclick.com/publishers/integration-check/:

=========  ==============================================  ===============
Probe      ``User-Agent``                                  Expected path
=========  ==============================================  ===============
crawler    ``GPTBot/1.2 (+https://openai.com/gptbot)``     CrawlClick
human      ``Mozilla/5.0 (crawlclick integration check)``  Origin
=========  ==============================================  ===============

Both send ``Accept: text/html,application/xhtml+xml``, do not follow redirects and give up after 12 s.
``ready`` means the crawler probe is routed (``X-Crawlclick: served``) and cache-safe
(``Cache-Control`` contains ``private`` and ``no-store``) below 500, and the human probe is not routed,
below 500.

It tests routing only. ``X-Crawlclick: served`` does not mean verified: your machine is not on
OpenAI's published ranges, so the proxy treats the crawler probe as a spoof suspect, relays your page
unchanged, inserts nothing and bills nothing.
"""

from __future__ import annotations

import time
import urllib.parse
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ._http import Headers, HttpRequest, Transport, TransportError, default_transport

__all__ = [
    "CRAWLER_USER_AGENT",
    "HUMAN_USER_AGENT",
    "IntegrationCheck",
    "IntegrationCheckError",
    "Probe",
    "integration_check",
    "validate_path",
]

CRAWLER_USER_AGENT = "GPTBot/1.2 (+https://openai.com/gptbot)"
HUMAN_USER_AGENT = "Mozilla/5.0 (crawlclick integration check)"
ACCEPT = "text/html,application/xhtml+xml"
PROBE_TIMEOUT_S = 12.0
MAX_PATH = 2048
READY_MESSAGE = "Worker routing and fail-safe human bypass are visible from the public Internet"
NOT_READY_MESSAGE = "The public route is not ready; confirm the Worker route and current one-time credentials"


class IntegrationCheckError(Exception):
    """A probe could not complete (TLS failure, timeout, malformed response). The console's check
    answers ``502`` in this case."""


@dataclass(frozen=True)
class Probe:
    status: int
    crawlclick_routed: bool
    cache_safe: bool

    @classmethod
    def from_response(cls, status: int, headers: Headers) -> Probe:
        cache_control = headers.get("cache-control", "").lower()
        return cls(
            status=status,
            crawlclick_routed=headers.get("x-crawlclick") == "served",
            cache_safe="private" in cache_control and "no-store" in cache_control,
        )


@dataclass(frozen=True)
class IntegrationCheck:
    host: str
    path: str
    ready: bool
    crawler: Probe
    human: Probe
    message: str
    checked_at: int

    def to_dict(self) -> dict[str, Any]:
        """The same shape the console's check returns."""
        return asdict(self)


def validate_path(path: str) -> str:
    """Starts with ``/``, not ``//``, no ``#`` or control characters, at most 2,048 characters.
    Raises :class:`ValueError` otherwise (the console answers ``422``)."""
    if (
        not path.startswith("/")
        or path.startswith("//")
        or "#" in path
        or len(path) > MAX_PATH
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path)
    ):
        raise ValueError(
            "path must start with /, not //, contain no # or control characters, "
            f"and be at most {MAX_PATH} characters"
        )
    return path


def _split_site(site: str) -> tuple[str, str | None]:
    site = site.strip()
    if "://" not in site:
        site = "https://" + site
    parts = urllib.parse.urlsplit(site)
    if not parts.hostname:
        raise ValueError(f"not a host or URL: {site!r}")
    host = parts.hostname.lower() + (f":{parts.port}" if parts.port else "")
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    return host, path or None


def integration_check(
    site: str,
    path: str | None = None,
    *,
    transport: Transport | None = None,
    clock: Callable[[], float] = time.time,
) -> IntegrationCheck:
    """Run both probes against ``site`` (a host such as ``www.example.com`` or an ``https://`` URL).

    ``path`` defaults to the URL's path, or ``/``. Choose a path your origin answers with ``200``:
    a ``4xx`` from your origin always falls back to the origin path.
    """
    host, url_path = _split_site(site)
    path = validate_path(path if path is not None else (url_path or "/"))
    fetch = transport or default_transport()

    def probe(user_agent: str) -> Probe:
        try:
            response = fetch(
                HttpRequest(
                    method="GET",
                    url=f"https://{host}{path}",
                    headers={"User-Agent": user_agent, "Accept": ACCEPT},
                    timeout=PROBE_TIMEOUT_S,
                    follow_redirects=False,
                )
            )
        except TransportError as err:
            raise IntegrationCheckError(f"probe failed: {err}") from err
        return Probe.from_response(response.status, response.headers)

    crawler = probe(CRAWLER_USER_AGENT)
    human = probe(HUMAN_USER_AGENT)
    ready = (
        crawler.crawlclick_routed
        and crawler.cache_safe
        and crawler.status < 500
        and not human.crawlclick_routed
        and human.status < 500
    )
    return IntegrationCheck(
        host=host,
        path=path,
        ready=ready,
        crawler=crawler,
        human=human,
        message=READY_MESSAGE if ready else NOT_READY_MESSAGE,
        checked_at=int(clock()),
    )
