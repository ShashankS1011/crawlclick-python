"""One complete partner turn: decide, show, confirm. The SDK form of the docs' reference client.

    export CRAWLCLICK_DECISION_URL=…  CRAWLCLICK_PARTNER_KEY=ccp_…
    export CRAWLCLICK_RECEIPT_KEY=…   CRAWLCLICK_RECEIPT_KEY_ID=…
    python examples/partner_turn.py "best crm for a two-person startup"

Server-side only: never ship these values in an app or a browser.
"""

from __future__ import annotations

import sys

from crawlclick.partner import PartnerClient, jsonl_serve_log, render


def main() -> None:
    question = sys.argv[1] if len(sys.argv) > 1 else "best crm for a two-person startup"
    answer = "For two people, pick a CRM with a free tier and a shared inbox."  # your own answer

    client = PartnerClient.from_env(serve_log=jsonl_serve_log("crawlclick-serves.jsonl"))
    fill = client.decide(query=question, topics=["crm"], safe=True)
    print(render(answer, fill))  # this is where your product shows the answer
    if fill is None:
        return
    client.shown(fill)
    print("receipt:", client.confirm(fill), file=sys.stderr)


if __name__ == "__main__":
    main()
