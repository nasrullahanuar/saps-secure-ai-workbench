"""Phase 1 upgrade: async egress, login abuse, browser protections, citations, and ledger rules."""

import asyncio
import json
from pathlib import Path
import secrets
import socket
import time

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.database import initialize_database
from app.egress_guard import EgressBlockedError
from app.ledger_checks import ledger_exceptions
from app.main import create_app
from app.models import AuditLog, Client, Document, Draft, Engagement, User
from app.ollama_client import claims_schema, format_claims
from app.operations import secure_delete_client


def record_pass(name: str, message: str) -> None:
    evidence = Path(__file__).parents[1] / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / f"hardening_{name}.txt").write_text(f"PASS: {message}\n", encoding="utf-8")
    print(f"PASS: {message}")


class StubVectors:
    def delete_client(self, client_id):
        return True

    def document_hash_matches(self, *args):
        return True

    def search(self, client_id, service_line, embedding, limit=5):
        return [{"text": "Synthetic ledger", "metadata": {"document_id": 1, "chunk_index": 0}}]


class StubOllama:
    def embed(self, texts):
        return [[0.1, 0.2] for _ in texts]

    def chat(self, messages, references):
        return f"- Synthetic model note [{references[0]}]"


@pytest.fixture
def lab(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'lab.db').as_posix()}"
    factory = initialize_database(db_url)
    password, totp_secret = secrets.token_urlsafe(24), pyotp.random_base32()
    stored = tmp_path / "documents" / "1" / "audit" / "ledger.csv"
    stored.parent.mkdir(parents=True)
    stored.write_text("date,description,amount_myr\n2026-10-10,Synthetic entry,5000.00\n", encoding="utf-8")
    with factory.begin() as session:
        client = Client(name="Client A (Fictional)", synthetic_code="SYNTH-A")
        user = User(username="demo_partner", password_hash=hash_password(password),
                    totp_secret=totp_secret, role="partner")
        session.add_all([client, user])
        session.flush()
        session.add(Engagement(user_id=user.id, client_id=client.id, service_line="audit"))
        session.add(Document(
            client_id=client.id, service_line="audit", filename="ledger.csv", classification="internal",
            storage_path="documents/1/audit/ledger.csv", content_hash="synthetic-hash",
            ingestion_status="accepted",
        ))
    app = create_app(db_url, session_secret=secrets.token_urlsafe(48), data_dir=tmp_path,
                     ollama_client=StubOllama(), vector_store=StubVectors())

    def login(browser, code=None, **kwargs):
        return browser.post("/login", data={
            "username": "demo_partner", "password": password,
            "totp_code": code or pyotp.TOTP(totp_secret).now(),
        }, follow_redirects=False, **kwargs)

    return factory, app, login, totp_secret, tmp_path


def test_public_host_requires_secure_sessions(monkeypatch, lab):
    _, _, login, _, storage = lab
    monkeypatch.setenv("SAPS_PUBLIC_HOST", "saps.example.org")
    monkeypatch.setenv("SAPS_CLOUDFLARE_TUNNEL_HOST", "")
    monkeypatch.setenv("SAPS_DEMO_MODE", "false")
    app = create_app(f"sqlite:///{(storage / 'lab.db').as_posix()}", data_dir=storage,
                     ollama_client=StubOllama(), vector_store=StubVectors())
    with TestClient(app, base_url="https://saps.example.org") as browser:
        assert browser.get("/login", headers={"Host": "localhost"}).status_code == 400
        assert browser.get("/login").status_code == 200
        response = login(browser)
        assert response.status_code == 303
        assert "; secure" in response.headers["set-cookie"].lower()


def test_quick_tunnel_requires_passphrase_and_secure_sessions(monkeypatch, lab):
    _, _, login, _, storage = lab
    host = "audit-demo.trycloudflare.com"
    passphrase = "synthetic-demo-passphrase-0123456789"
    monkeypatch.setenv("SAPS_PUBLIC_HOST", "")
    monkeypatch.setenv("SAPS_CLOUDFLARE_TUNNEL_HOST", host)
    monkeypatch.setenv("SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE", passphrase)
    monkeypatch.setenv("SAPS_DEMO_MODE", "false")
    app = create_app(f"sqlite:///{(storage / 'lab.db').as_posix()}", data_dir=storage,
                     ollama_client=StubOllama(), vector_store=StubVectors())
    with TestClient(app, base_url=f"https://{host}") as browser:
        assert browser.get("/login").status_code == 401
        authorized = browser.get("/login", auth=("lecturer", passphrase))
        assert authorized.status_code == 200
        response = login(browser, auth=("lecturer", passphrase))
        assert response.status_code == 303
        assert "; secure" in response.headers["set-cookie"].lower()


@pytest.mark.parametrize("connect", ["tcp", "udp"])
def test_async_sockets_cannot_bypass_egress_guard(connect):
    # 203.0.113.0/24 is reserved for documentation, so no real host can be contacted.
    async def attempt():
        if connect == "tcp":
            await asyncio.wait_for(asyncio.open_connection("203.0.113.9", 443), 1)
        else:
            await asyncio.get_running_loop().create_datagram_endpoint(
                asyncio.DatagramProtocol, remote_addr=("203.0.113.9", 443))

    with pytest.raises(EgressBlockedError):
        asyncio.run(attempt())
    record_pass(f"t3_async_{connect}", f"T3 asyncio {connect.upper()} to a non-loopback address is blocked")


def test_legacy_dns_calls_are_blocked():
    for lookup in (socket.gethostbyname, socket.gethostbyname_ex):
        with pytest.raises(EgressBlockedError):
            lookup("example.com")
    record_pass("t3_dns", "T3 gethostbyname lookups are blocked")


def test_one_time_code_cannot_be_reused(lab):
    factory, app, login, totp_secret, _ = lab
    code = pyotp.TOTP(totp_secret).now()
    assert login(TestClient(app), code).status_code == 303
    assert login(TestClient(app), code).status_code == 401
    record_pass("totp_replay", "a one-time code is accepted once and refused when replayed")


def test_repeated_failures_lock_login_then_expire(lab, monkeypatch):
    factory, app, login, totp_secret, _ = lab
    browser = TestClient(app)
    for _ in range(5):
        assert login(browser, "abcdef").status_code == 401
    assert login(browser).status_code == 429  # Even correct credentials wait out the lock.
    with factory() as session:
        assert session.scalar(select(AuditLog).where(AuditLog.event_type == "login_locked"))
    later = time.time() + 301
    monkeypatch.setattr("app.login_guard.time.time", lambda: later)
    assert login(browser, pyotp.TOTP(totp_secret).at(int(later))).status_code == 303
    record_pass("login_lock", "five failures lock the username, the lock is logged, and it expires")


def test_cross_site_posts_and_unknown_hosts_are_refused(lab):
    _, app, login, _, _ = lab
    browser = TestClient(app)
    for headers in ({"origin": "http://evil.example"}, {"origin": "null"},
                    {"origin": "http://testserver:9999"}, {"sec-fetch-site": "cross-site"}):
        assert login(browser, headers=headers).status_code == 403
    assert browser.get("/login", headers={"host": "evil.example"}).status_code == 400
    assert login(browser, headers={"origin": "http://testserver"}).status_code == 303
    record_pass("csrf", "cross-site POSTs and unknown Host headers are refused; same-origin is allowed")


def test_security_headers_and_no_api_docs(lab):
    _, app, _, _, _ = lab
    browser = TestClient(app)
    page = browser.get("/login")
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["cache-control"] == "no-store"
    assert browser.get("/docs").status_code == browser.get("/openapi.json").status_code == 404
    record_pass("headers", "security headers are sent and API docs are not exposed")


def test_logout_is_logged(lab):
    factory, app, login, _, _ = lab
    browser = TestClient(app)
    login(browser)
    browser.post("/logout")
    with factory() as session:
        assert session.scalar(select(AuditLog).where(AuditLog.event_type == "logout"))
    record_pass("logout", "logout is written to the audit log")


def test_deletion_certificate_and_no_reassignment(lab):
    factory, app, login, _, data_dir = lab
    with factory() as session:
        certificate = secure_delete_client(session, data_dir, 1, 1, vector_store=StubVectors())
        logged = session.scalar(select(AuditLog).where(AuditLog.event_type == "client_data_deleted"))
        assert json.loads(logged.metadata_json) == certificate
        assert certificate["certificate_id"] and len(certificate["manifest_sha256"]) == 64
    browser = TestClient(app)
    login(browser)
    response = browser.post("/admin/engagements/assign", data={
        "user_id": 1, "client_id": 1, "service_line": "audit"})
    assert response.status_code == 400
    record_pass("deletion", "deletion logs a hashed certificate and a deleted client cannot be reassigned")


def test_ledger_rules_flag_exact_rows():
    ledger = (
        "transaction_id,posting_date,description,amount_myr,reference\n"
        "SYN-1,2026-10-05,Ordinary,248.60,R1\n"
        "SYN-2,2026-10-10,Weekend,875.00,R2\n"
        "SYN-3,2026-10-12,Round,10000.00,R3\n"
        "SYN-4,2026-10-14,Duplicate,3200.00,R4\n"
        "SYN-5,2026-10-14,Duplicate,3200.00,R4\n"
        "SYN-6,2026-10-12,Same amount but different reference,10000.00,R6\n"
        "SYN-7,not-a-date,Bad row,NaN,R7\n"
    )
    found = ledger_exceptions(ledger)
    assert [line for line, _ in found] == [3, 4, 6, 7]
    assert "Saturday" in found[0][1] and "round amount" in found[1][1]
    assert "duplicate of line 5" in found[2][1]
    assert ledger_exceptions("name,notes\nno,ledger\n") == []
    record_pass("ledger", "rules flag exactly the weekend, round, and duplicate rows")


def test_audit_workflow_includes_cited_rule_findings(lab):
    factory, app, login, _, _ = lab
    with factory.begin() as session:
        session.get(User, 1).role = "audit_staff"
    browser = TestClient(app)
    assert login(browser).status_code == 303
    assert browser.post("/workflows/generate", data={"client_service": "1:audit"}).status_code == 200
    with factory() as session:
        content = session.scalar(select(Draft)).content
    assert "Line 2 (2026-10-10, MYR 5000.00): weekend posting, Saturday [D1:C0]" in content
    assert "round amount" in content and "Synthetic model note [D1:C0]" in content
    record_pass("t5_audit", "T5 audit draft has cited rule findings kept separate from model notes")


def test_model_can_only_cite_authorized_sources():
    allowed = ["D4:C0"]
    item = claims_schema(allowed)["properties"]["claims"]["items"]
    assert item["properties"]["source"]["enum"] == allowed
    assert format_claims('{"claims":[{"text":"ok\\nline","source":"D4:C0"}]}', allowed) == "- ok line [D4:C0]"
    for bad in ('{"claims":[{"text":"x","source":"D99:C0"}]}', '{"claims":[{"text":"x"}]}',
                '{"claims":[{"text":"cut off', '[]', '{"claims":[{"text":null,"source":"D4:C0"}]}'):
        with pytest.raises(ValueError):
            format_claims(bad, allowed)
    record_pass("t5_citations", "T5 forged, missing, or truncated citations are rejected")
