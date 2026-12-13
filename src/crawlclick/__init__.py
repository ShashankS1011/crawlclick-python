"""CrawlClick SDK for Python.

* :mod:`crawlclick.partner` — the partner decision API: decide, show the disclosure, sign and send
  the Ed25519 receipt.
* :mod:`crawlclick.conversions` — capture ``cc_click`` and send the conversion postback.
* :mod:`crawlclick.verify` — identify and verify AI crawlers and agents: the registry, published IP
  ranges, Web Bot Auth signatures and forward-confirmed reverse DNS.
* :mod:`crawlclick.publisher` — reproduce the publisher integration check.

Docs: https://docs.crawlclick.com · Source: https://github.com/crawlclick/crawlclick-python
"""

from ._http import Headers, HttpRequest, HttpResponse, Transport, TransportError, UrllibTransport

__version__ = "0.1.0"

__all__ = [
    "Headers",
    "HttpRequest",
    "HttpResponse",
    "Transport",
    "TransportError",
    "UrllibTransport",
    "__version__",
]
