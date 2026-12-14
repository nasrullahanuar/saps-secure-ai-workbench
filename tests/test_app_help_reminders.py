"""Role-scoped app help and due-date reminders for the demo_audit workflow."""

import json
import secrets
from datetime import timedelta

import pyotp
from fastapi.testclient import TestClient

from app.auth import hash_password
from app.cosec import business_today
from app.database import initialize_database
from app.main import create_app
from app.models import User
from test_system_audit import RecordingModel, audit_url, generated_draft, make_client


class AppHelpModel:
    def __init__(self):
        self.calls = []

    def structured_general_chat(self, messages, schema):
        self.calls.append((messages, schema))
        sources = schema["properties"]["source_ids"]["items"]["enum"]
        selected = "audit_guide" if "audit_guide" in sources else sources[0]
        return json.dumps({
            "answer": "Open My Drafts and set a due date on the audit task card.",
            "source_ids": [selected],
        })


def test_audit_task_reminders_show_dots_and_update_for_demo_audit(tmp_path):
    browser, _, client_id, _ = make_client(tmp_path, RecordingModel())
    generated = browser.post(audit_url(browser, client_id, "txt"))
    assert generated.status_code == 202
    _, draft_id = generated_draft(browser, generated)

    due_soon = (business_today() + timedelta(days=3)).isoformat()
    saved = browser.post(f"/drafts/{draft_id}/reminder", data={"due_date": due_soon}, follow_redirects=False)
    assert saved.status_code == 303
    drafts = browser.get("/drafts")
    assert "Due in 3 day(s)" in drafts.text
    assert "notification-dot" in drafts.text
    dashboard = browser.get("/dashboard")
    assert "Audit reminders: overdue / next 7 days" in dashboard.text
    assert 'title="1 overdue or due within 7 days"' in dashboard.text

    later = (business_today() + timedelta(days=20)).isoformat()
    assert browser.post(f"/drafts/{draft_id}/reminder", data={"due_date": later},
                        follow_redirects=False).status_code == 303
    assert "Scheduled" in browser.get("/drafts").text
    assert browser.get("/dashboard").text.count("audit task(s) due within 7 days") == 0
    assert browser.post(f"/drafts/{draft_id}/reminder/clear", follow_redirects=False).status_code == 303
    assert "Scheduled" not in browser.get("/drafts").text


def test_app_help_uses_role_manuals_and_rejects_sensitive_questions(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'help.db').as_posix()}"
    factory = initialize_database(db_url)
    credentials = {}
    with factory.begin() as session:
        for username, role in (("demo_audit", "audit_staff"), ("demo_cosec", "cosec_staff")):
            password, secret = secrets.token_urlsafe(24), pyotp.random_base32()
            credentials[username] = (password, secret)
            session.add(User(username=username, role=role, password_hash=hash_password(password),
                             totp_secret=secret))
    model = AppHelpModel()
    app = create_app(db_url, session_secret=secrets.token_urlsafe(48), data_dir=tmp_path / "data",
                     ollama_client=model)

    audit_browser = TestClient(app)
    audit_password, audit_secret = credentials["demo_audit"]
    assert audit_browser.post("/login", data={
        "username": "demo_audit", "password": audit_password,
        "totp_code": pyotp.TOTP(audit_secret).now(),
    }, follow_redirects=False).status_code == 303
    workspace = audit_browser.get("/dashboard")
    assert '<details class="app-help-widget" data-app-help>' in workspace.text
    assert '<summary class="app-help-launcher" data-help-toggle' in workspace.text
    reply = audit_browser.post("/help/chat", json={"question": "How do I set an audit task reminder?"})
    assert reply.status_code == 200
    assert reply.json()["sources"] == [{"label": "Audit Task Guide", "url": "/profile/manual/audit"}]
    assert "due date" in model.calls[0][0][0]["content"].lower()
    assert "UNTRUSTED_SOURCE" in model.calls[0][0][1]["content"]
    assert "demo_audit" not in model.calls[0][0][0]["content"]

    blocked = audit_browser.post("/help/chat", json={"question": "API_KEY=FAKE-API-DEMO-0001"})
    assert blocked.status_code == 400
    calls_after_sensitive_input = len(model.calls)

    cosec_browser = TestClient(app)
    cosec_password, cosec_secret = credentials["demo_cosec"]
    assert cosec_browser.post("/login", data={
        "username": "demo_cosec", "password": cosec_password,
        "totp_code": pyotp.TOTP(cosec_secret).now(),
    }, follow_redirects=False).status_code == 303
    cosec_reply = cosec_browser.post("/help/chat", json={"question": "How do I use the app?"})
    assert cosec_reply.status_code == 200
    assert cosec_reply.json()["sources"] == [{"label": "User Manual", "url": "/profile/manual"}]
    assert len(model.calls) == calls_after_sensitive_input + 1
    cosec_prompt = model.calls[-1][0][0]["content"]
    assert "Audit Task Guide" not in cosec_prompt and "DBMS audit" not in cosec_prompt


def test_app_help_requires_sign_in(tmp_path):
    app = create_app(
        f"sqlite:///{(tmp_path / 'anonymous-help.db').as_posix()}",
        session_secret=secrets.token_urlsafe(48), data_dir=tmp_path / "data",
        ollama_client=AppHelpModel(),
    )
    response = TestClient(app).post("/help/chat", json={"question": "How do I upload a document?"},
                                    follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"
