"""Browser-facing protections applied by the server to every request."""

import base64
import hmac
import os
import re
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


def add_web_security(application: FastAPI, *, public_host: str = "") -> None:
    tunnel_host = os.getenv("SAPS_CLOUDFLARE_TUNNEL_HOST", "").strip().lower()
    tunnel_passphrase = os.getenv("SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE", "")
    allowed_hosts = ALLOWED_HOSTS.copy()
    if public_host:
        dns_label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(public_host) > 253 or not re.fullmatch(rf"(?:{dns_label}\.)+{dns_label}", public_host):
            raise ValueError("SAPS_PUBLIC_HOST must be a single DNS hostname")
        allowed_hosts = [public_host]
        if tunnel_host:
            raise ValueError("Configure either SAPS_PUBLIC_HOST or the classroom tunnel")
    if tunnel_host:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com", tunnel_host):
            raise ValueError("SAPS_CLOUDFLARE_TUNNEL_HOST must be a single trycloudflare.com hostname")
        if len(tunnel_passphrase) < 24:
            raise ValueError("Configure a tunnel passphrase of at least 24 characters")
        allowed_hosts.append(tunnel_host)
    expected_token = base64.b64encode(f"lecturer:{tunnel_passphrase}".encode())

    @application.middleware("http")
    async def protect(request: Request, call_next):
        host = request.headers.get("host", "").split(":", 1)[0].lower()
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if tunnel_host and host == tunnel_host and (
            scheme.lower() != "basic" or not hmac.compare_digest(token.encode(), expected_token)
        ):
            response = PlainTextResponse(
                "Demo passphrase required", status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="SAPS classroom demo"'},
            )
        elif is_cross_site(request):
            response = PlainTextResponse("Cross-site request blocked", status_code=403)
        else:
            response = await call_next(request)
        response.headers.update(HEADERS)
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    application.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts, www_redirect=False)
