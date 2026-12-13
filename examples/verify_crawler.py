"""Classify one request the way CrawlClick does: claim by User-Agent or Signature-Agent, then verify
by published IP ranges and, for signed requests, Web Bot Auth.

    python examples/verify_crawler.py "Mozilla/5.0 (compatible; GPTBot/1.2)" 203.0.113.9

In a server, load the registry, ranges and keys once and refresh them hourly in the background;
never fetch on the request path. Use the connecting address, never X-Forwarded-For.
"""

from __future__ import annotations

import sys

from crawlclick.verify import IpRanges, KeyDirectory, load_registry, verify_request


def warn(url: str, error: str) -> None:
    print(f"warning: {url}: {error}", file=sys.stderr)


def main() -> None:
    user_agent, ip = sys.argv[1], sys.argv[2]
    registry = load_registry()
    ranges = IpRanges.load(registry, on_error=warn)
    keys = KeyDirectory.load_registry(registry, on_error=warn)

    headers = {"User-Agent": user_agent, "Host": "example.com"}
    agent = registry.claimed_agent(headers)
    if agent is None:
        print("not a registry agent")
        return
    print(f"claims {agent.id} ({agent.product}, {agent.vendor}), phase {agent.phase}")
    print("ip ranges:", ranges.check(agent, ip))
    _, signature = verify_request("GET", "/", headers, registry, keys)
    print("signature:", signature.outcome, "-", signature.reason)


if __name__ == "__main__":
    main()
