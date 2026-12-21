"""Keep local HTTP test clients isolated from developer tunnel configuration."""

import os


# A developer may run pytest with an HTTPS classroom tunnel in .env. Starlette
# then marks session cookies Secure, which plain HTTP TestClient instances will
# not send back. Tests that exercise HTTPS/public-host behavior set these values
# explicitly with monkeypatch; all other tests use the local HTTP default.
os.environ["SAPS_PUBLIC_HOST"] = ""
os.environ["SAPS_CLOUDFLARE_TUNNEL_HOST"] = ""
