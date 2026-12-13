"""Keep cc_click on landing, report it on conversion. Standard-library WSGI, no framework.

    export CRAWLCLICK_CONVERSION_KEY=cck_…
    python examples/conversion_wsgi.py   # then open http://127.0.0.1:8000/?cc_click=<32 hex>

Until the CrawlClick Earn channel opens, the postback answers 404 not_found (ConversionRefused).
"""

from __future__ import annotations

from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server

from crawlclick.conversions import ConversionError, ConversionsClient, capture_click_id, is_click_id

CLIENT = ConversionsClient.from_env()
COOKIE = "cc_click"


def app(environ, start_response):  # type: ignore[no-untyped-def]
    headers = [("Content-Type", "text/plain; charset=utf-8")]
    click = capture_click_id(environ.get("QUERY_STRING", ""))
    if click:  # keep it with the visitor for your attribution window
        headers.append(
            ("Set-Cookie", f"{COOKIE}={click}; Max-Age=2592000; Path=/; HttpOnly; Secure; SameSite=Lax")
        )

    if environ["PATH_INFO"] == "/order" and environ["REQUEST_METHOD"] == "POST":
        cookie = SimpleCookie(environ.get("HTTP_COOKIE", ""))
        stored = cookie[COOKIE].value if COOKIE in cookie else None
        if is_click_id(stored):
            try:
                result = CLIENT.report(stored)  # accepted | pending | duplicate | unknown_click: all final
            except ConversionError as error:
                result = f"not reported: {error}"
            headers.append(("Set-Cookie", f"{COOKIE}=; Max-Age=0; Path=/"))
        else:
            result = "no CrawlClick click"
        start_response("200 OK", headers)
        return [f"order placed; crawlclick conversion: {result}\n".encode()]

    start_response("200 OK", headers)
    return [b"landing page; POST /order to convert\n"]


if __name__ == "__main__":
    make_server("127.0.0.1", 8000, app).serve_forever()
