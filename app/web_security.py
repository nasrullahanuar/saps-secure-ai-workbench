"""Browser-facing protections applied by the server to every request."""

from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

# "testserver" is the fixed in-process host name used by FastAPI's TestClient.
ALLOWED_HOSTS = ["127.0.0.1", "localhost", "testserver"]
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
}


def is_cross_site(request: Request) -> bool:
    """Browsers attach Origin to form POSTs, so a different Origin means another site sent it."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return False
    if request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}:
        return True
    origin = request.headers.get("origin")
    return origin is not None and urlsplit(origin).netloc != request.headers.get("host")


def add_web_security(application: FastAPI) -> None:
    @application.middleware("http")
    async def protect(request: Request, call_next):
        if is_cross_site(request):
            response = PlainTextResponse("Cross-site request blocked", status_code=403)
        else:
            response = await call_next(request)
        response.headers.update(HEADERS)
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    application.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS, www_redirect=False)
