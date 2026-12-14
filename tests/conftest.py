"""Shared test setup: keep tests independent of the host's deployment settings."""

import pytest


@pytest.fixture(autouse=True)
def isolate_deployment_settings(monkeypatch):
    # A host .env may name a public host or classroom tunnel. Those settings make session
    # cookies HTTPS-only, so tests start from loopback defaults and opt in explicitly.
    monkeypatch.setenv("SAPS_PUBLIC_HOST", "")
    monkeypatch.setenv("SAPS_CLOUDFLARE_TUNNEL_HOST", "")
    monkeypatch.setenv("SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE", "")
