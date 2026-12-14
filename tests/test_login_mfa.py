"""Authentication checks for password-only demo and MFA-required sessions."""

import json
import re
import time
from types import SimpleNamespace

import pytest
import pyotp
import secrets
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.config import get_settings
from app.database import initialize_database
from app.main import create_app
from app.models import AuditLog, Client, Engagement, User


def make_client(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'auth.db').as_posix()}"
    factory = initialize_database(db_url)
    password = secrets.token_urlsafe(24)
    totp_secret = pyotp.random_base32()
    with factory.begin() as session:
        client = Client(name="Client A (Fictional)", synthetic_code="SYNTH-A")
        session.add(client)
        user = User(
            username="demo_audit",
            password_hash=hash_password(password),
            totp_secret=totp_secret,
            role="audit_staff",
        )
        session.add(user)
        session.flush()
        session.add(Engagement(user_id=user.id, client_id=client.id, service_line="audit"))
    app = create_app(db_url, session_secret=secrets.token_urlsafe(48), session_timeout_seconds=1800)
    return TestClient(app), password, totp_secret


def test_dashboard_requires_login(tmp_path):
    client, _, _ = make_client(tmp_path)
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_valid_password_and_totp_open_assigned_dashboard(tmp_path):
    client, password, totp_secret = make_client(tmp_path)
    code = pyotp.TOTP(totp_secret).now()
    response = client.post("/login", data={
        "username": "demo_audit", "password": password, "totp_code": code,
    }, follow_redirects=True)
    assert response.status_code == 200
    assert "Audit Staff" in response.text and "MFA verified" in response.text
    assert "Client A (Fictional)" in response.text and "Audit" in response.text


def test_invalid_password_or_totp_is_denied(tmp_path):
    client, password, _ = make_client(tmp_path)
    response = client.post("/login", data={
        "username": "demo_audit", "password": password, "totp_code": "abcdef",
    })
    assert response.status_code == 401
    assert "Login failed" in response.text

@pytest.fixture
def demo_accounts(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPS_DEMO_MODE", "true")
    monkeypatch.setenv("MFA_REQUIRED", "false")
    db_url = f"sqlite:///{(tmp_path / 'local-demo.db').as_posix()}"
    factory = initialize_database(db_url)
    credentials = {}
    with factory.begin() as session:
        for username, role in (
            ("demo_partner", "partner"), ("demo_audit", "audit_staff"),
            ("demo_accounting", "accounting_staff"), ("demo_cosec", "cosec_staff"),
            ("demo_it_admin", "it_admin"), ("inactive_demo", "audit_staff"),
        ):
            password, secret = secrets.token_urlsafe(24), pyotp.random_base32()
            credentials[username] = (password, secret)
            session.add(User(username=username, role=role, password_hash=hash_password(password),
                             totp_secret=secret, is_active=username != "inactive_demo"))
    return factory, db_url, credentials


def local_browser(app, **kwargs):
    return TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000), **kwargs)


def test_profile_manual_access_for_each_role(demo_accounts):
    _, db_url, credentials = demo_accounts
    app = create_app(db_url)
    for path in ("/profile/manual", "/profile/manual/audit", "/profile/manual/audit/samples/demo_dbms_audit.txt",
                 "/admin/system-documentation", "/versions"):
        response = local_browser(app).get(path, follow_redirects=False)
        assert response.status_code == 303 and response.headers["location"] == "/login"

    for username in credentials.keys() - {"inactive_demo"}:
        browser = local_browser(app)
        password, _ = credentials[username]
        dashboard = browser.post("/login", data={"username": username, "password": password})
        assert 'href="/profile/manual"' in dashboard.text
        manual = browser.get("/profile/manual")
        assert manual.status_code == 200 and "<h1>User Manual</h1>" in manual.text
        admin = username == "demo_it_admin"
        has_audit = admin or username == "demo_audit"
        role_heading = {
            "demo_partner": "Partner manual", "demo_audit": "Audit Staff manual",
            "demo_accounting": "Accounting Staff manual", "demo_cosec": "Company Secretarial Staff manual",
            "demo_it_admin": "IT Administrator manual",
        }[username]
        # Each role receives its own manual, never another role's manual.
        for heading in ("Partner manual", "Audit Staff manual", "Accounting Staff manual",
                        "Company Secretarial Staff manual", "IT Administrator manual"):
            assert (f"<strong>{heading}</strong>" in manual.text) == (heading == role_heading), (username, heading)
        for marker, visible in (
            ('id="implementation"', True),
            ('id="dbms-sdlc"', True),
            ('aria-label="Human Resources audit steps"', username == "demo_audit"),
            ('aria-label="Human Resources review steps"', username == "demo_partner"),
            ('id="dept-sales"', username in {"demo_audit", "demo_partner"}),
            ('id="dept-purchases"', username in {"demo_audit", "demo_partner"}),
            ("Run structured checks", username == "demo_accounting"),
            ('aria-label="Company Secretarial workflow diagram"', username == "demo_cosec"),
            ('aria-label="Partner review workflow diagram"', username == "demo_partner"),
            ('aria-label="Workbench SDLC diagram"', admin),
            ('id="users"', admin),
        ):
            assert (marker in manual.text) == visible, (username, marker)
        assert ('href="/profile/manual/audit"' in dashboard.text) == has_audit
        guide = browser.get("/profile/manual/audit")
        sample = browser.get("/profile/manual/audit/samples/demo_sdlc_traceability_audit.txt")
        assert guide.status_code == sample.status_code == (200 if has_audit else 403)
        if has_audit:
            for scenario in ("Quarterly access review", "Weekend posting", "Round amount", "Possible duplicate",
                             "Privileged access review", "Requirements traceability"):
                assert scenario in guide.text
            assert "attachment" in sample.headers["Content-Disposition"]
            assert "FICTIONAL WORKING PAPER" in sample.text
            assert browser.get("/profile/manual/audit/samples/.env").status_code == 404
            assert ('href="/ai/audit">Open System Audit AI' in guide.text) == (username == "demo_audit")
        system = browser.get("/admin/system-documentation")
        if username == "demo_it_admin":
            assert system.status_code == 200
            assert 'aria-label="Infrastructure diagram"' in system.text
            assert "MASB MFRS / MPERS" in system.text
        else:
            assert system.status_code == 403
            assert 'href="/admin/system-documentation"' not in dashboard.text
        versions = browser.get("/versions")
        assert versions.status_code == 200 and "Running release" in versions.text
        assert 'href="/versions"' in dashboard.text


def test_password_only_demo_all_five_roles_and_denials(demo_accounts):
    factory, db_url, credentials = demo_accounts
    app = create_app(db_url)
    for username, heading, workspace in (
        ("demo_partner", "Management Dashboard", "Approvals"),
        ("demo_audit", "Dashboard", "System Audit AI"),
        ("demo_accounting", "Dashboard", "Accounting AI"),
        ("demo_cosec", "Company Secretarial Dashboard", "CoSec AI"),
        ("demo_it_admin", "System Dashboard", "User Management"),
    ):
        browser = local_browser(app)
        page = browser.get("/login")
        assert "Local demo mode. MFA is disabled." in page.text
        assert 'name="totp_code"' not in page.text
        password, _ = credentials[username]
        login = browser.post("/login", data={"username": username, "password": password}, follow_redirects=False)
        assert login.status_code == 303 and login.headers["location"] == "/dashboard"
        dashboard = browser.get(login.headers["location"])
        assert f"<h1>{heading}</h1>" in dashboard.text and workspace in dashboard.text
        assert "MFA disabled" in dashboard.text and "MFA verified" not in dashboard.text
        if username == "demo_it_admin":
            assert browser.get("/documents/1?client_id=1&service_line=audit").status_code == 403
        else:
            assert browser.get("/admin/users").status_code == 403
        if username == "demo_accounting":
            assert browser.post("/ai/audit/generate", data={"client_service": "1:audit"}).status_code == 403
    browser = local_browser(app)
    for username, password in (
        ("demo_audit", secrets.token_urlsafe(16)), ("inactive_demo", credentials["inactive_demo"][0]),
    ):
        response = browser.post("/login", data={"username": username, "password": password})
        assert response.status_code == 401 and "Login failed" in response.text
    with factory() as session:
        logs = session.scalars(select(AuditLog).where(AuditLog.event_type.in_(("login_success", "login_denied")))).all()
        assert sum(log.event_type == "login_success" for log in logs) == 5
        assert sum(log.event_type == "login_denied" for log in logs) == 2
        assert all(json.loads(log.metadata_json) == {"method": "password_only_demo"} for log in logs)
        assert all(credential not in log.metadata_json for log in logs
                   for account in credentials.values() for credential in account)


def test_password_only_session_logout_and_expiry(demo_accounts, monkeypatch):
    _, db_url, credentials = demo_accounts
    browser = local_browser(create_app(db_url, session_timeout_seconds=30), follow_redirects=False)
    password, _ = credentials["demo_audit"]
    sign_in = {"username": "demo_audit", "password": password}

    assert browser.post("/login", data=sign_in).status_code == 303
    assert browser.get("/").headers["location"] == "/dashboard"
    assert 'action="/logout" hx-boost="false"' in browser.get("/dashboard").text
    signed_out = browser.post("/logout", follow_redirects=True)
    assert signed_out.url.path == "/login"
    assert re.search(r'<div class="login-page">\s*<main class="login-wrap">', signed_out.text)
    assert browser.get("/dashboard").headers["location"] == "/login"

    assert browser.post("/login", data=sign_in).status_code == 303
    now = time.time()
    monkeypatch.setattr("app.main.time", SimpleNamespace(time=lambda: now + 31))
    expired = browser.get("/dashboard")
    assert expired.status_code == 303 and expired.headers["location"] == "/login"


def test_reenabled_mfa_rejects_password_only_session_and_accepts_existing_totp(demo_accounts, monkeypatch):
    _, db_url, credentials = demo_accounts
    session_secret = secrets.token_urlsafe(48)
    browser = local_browser(create_app(db_url, session_secret=session_secret), follow_redirects=False)
    password, secret = credentials["demo_partner"]
    data = {"username": "demo_partner", "password": password}
    assert browser.post("/login", data=data).status_code == 303

    monkeypatch.setenv("MFA_REQUIRED", "true")
    mfa_browser = local_browser(create_app(db_url, session_secret=session_secret),
                                follow_redirects=False, cookies=browser.cookies)
    assert mfa_browser.get("/dashboard").headers["location"] == "/login"
    assert 'name="totp_code"' in mfa_browser.get("/login").text
    assert mfa_browser.post("/login", data=data).status_code == 401
    result = mfa_browser.post("/login", data={**data, "totp_code": pyotp.TOTP(secret).now()})
    assert result.status_code == 303
    assert "MFA verified" in mfa_browser.get("/dashboard").text


def test_non_loopback_requests_still_require_mfa(demo_accounts):
    _, db_url, credentials = demo_accounts
    app = create_app(db_url)
    password, _ = credentials["demo_audit"]
    data = {"username": "demo_audit", "password": password}
    browser = TestClient(app, base_url="http://127.0.0.1:8000", client=("192.0.2.20", 50000))
    assert 'name="totp_code"' in browser.get("/login").text
    assert browser.post("/login", data=data).status_code == 401
    untrusted = TestClient(app, base_url="http://demo.example", client=("127.0.0.1", 50000))
    assert untrusted.get("/login").status_code == 400
    assert untrusted.post("/login", data=data).status_code == 400


@pytest.mark.parametrize(("demo_mode", "required"), [("", ""), ("false", "false"), ("true", ""), ("true", "typo")])
def test_mfa_requirement_fails_closed(monkeypatch, demo_mode, required):
    monkeypatch.setenv("SAPS_DEMO_MODE", demo_mode)
    monkeypatch.setenv("MFA_REQUIRED", required)
    assert get_settings().mfa_required


def test_demo_account_creation_and_password_recovery_leave_mfa_optional(demo_accounts):
    factory, db_url, credentials = demo_accounts
    browser = local_browser(create_app(db_url))
    assert browser.post("/login", data={
        "username": "demo_it_admin", "password": credentials["demo_it_admin"][0],
    }, follow_redirects=False).status_code == 303
    assert 'name="admin_totp"' not in browser.get("/admin/users").text
    created = browser.post("/admin/users", data={"username": "synthetic_new_user", "role": "audit_staff"})
    assert created.status_code == 200
    assert "Optional authenticator setup" in created.text
    password = re.search(r"<dt>Demo password</dt><dd><code>([^<]+)</code>", created.text).group(1)
    app = browser.app
    new_browser = local_browser(app)
    assert new_browser.post("/login", data={"username": "synthetic_new_user", "password": password},
                            follow_redirects=False).status_code == 303
    with factory() as session:
        audit_id = session.scalar(select(User.id).where(User.username == "demo_audit"))
        assert session.scalar(select(User.totp_secret).where(User.username == "synthetic_new_user"))
    recovered = browser.post(f"/admin/users/{audit_id}/recover", data={"admin_password": credentials["demo_it_admin"][0]})
    assert recovered.status_code == 200
    with factory() as session:
        assert session.get(User, audit_id).totp_secret == credentials["demo_audit"][1]
