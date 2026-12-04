"""CoSec routes, calendar, cited corporate drafts, and independent approval."""

from datetime import date
import re
import secrets

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.audit_chain import verify_audit_chain
from app.auth import hash_password
from app.database import initialize_database
from app.main import create_app
from app.models import AuditLog, Client, ComplianceTask, CorporateDocumentProfile, Document, Draft, Engagement, ReportVersion, User

MINUTES = b"""SYNTHETIC BOARD MEETING MINUTES
Company name: Example Governance Sdn. Bhd.
Company registration number: TRAINING-C-001
Incorporation date: 2020-06-04
Meeting date: 2026-11-20
Attendees: Director A Example
Absentees: Director B Sample
Agenda: Director appointment
Decision: Propose the appointment of Director C Example for separate verification.
Responsible person: CoSec staff
Action item: Verify and obtain the supporting consent.
Follow-up date: 2026-12-03
Consent letter not provided.
"""


class Model:
    calls = 0

    def structured_general_chat(self, messages, schema):
        self.calls += 1
        ref = re.search(r'<UNTRUSTED_SOURCE ref="([^"]+)">"Decision:', messages[1]["content"])[1]
        return ('{"title":"Director appointment","wording":"Consider the proposed appointment of Director C Example.",'
                f'"decision_reference":"{ref}","recommendations":['
                f'{{"question":"Has the supporting consent been recorded?","reference":"{ref}"}},'
                f'{{"question":"Is the statutory deadline 2099-01-01?","reference":"{ref}"}}]}}')


def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("SAPS_DEMO_MODE", "true")
    monkeypatch.setenv("MFA_REQUIRED", "false")
    monkeypatch.setattr("app.main.business_today", lambda: date(2026, 12, 3))
    url = f"sqlite:///{(tmp_path / 'workspace.db').as_posix()}"
    factory = initialize_database(url)
    passwords = {username: secrets.token_urlsafe(24) for username in ("demo_cosec", "demo_partner", "demo_audit")}
    with factory.begin() as session:
        client = Client(name="Synthetic Client C", synthetic_code="SYNTH-C")
        second = Client(name="Unassigned Corporate Client", synthetic_code="SYNTH-D")
        session.add_all((client, second))
        session.flush()
        ids = {}
        for username, role in (("demo_cosec", "cosec_staff"), ("demo_partner", "partner"), ("demo_audit", "audit_staff")):
            actor = User(username=username, role=role, password_hash=hash_password(passwords[username]))
            session.add(actor)
            session.flush()
            ids[username] = actor.id
        session.add(Engagement(user_id=ids["demo_cosec"], client_id=client.id, service_line="cosec"))
        client_id, other_id = client.id, second.id
    model = Model()
    app = create_app(url, data_dir=tmp_path / "files", ollama_client=model)

    def sign_in(username):
        browser = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50111), follow_redirects=False)
        result = browser.post("/login", data={"username": username, "password": passwords[username]})
        assert result.status_code == 303
        return browser

    return factory, sign_in, client_id, other_id, ids, model


def upload(browser, factory, client_id, content=MINUTES):
    page = browser.post("/documents/upload", data={"client_service": f"{client_id}:cosec"},
                        files={"file": ("minutes.txt", content)})
    assert page.status_code == 200
    with factory() as session:
        return session.scalar(select(Document.id).order_by(Document.id.desc()))


def test_cosec_workspace_report_and_partner_review(tmp_path, monkeypatch):
    factory, sign_in, client_id, other_id, ids, model = setup(tmp_path, monkeypatch)
    staff, partner, audit = (sign_in(name) for name in ("demo_cosec", "demo_partner", "demo_audit"))
    assert "Company Secretarial Dashboard" in staff.get("/dashboard").text
    assert "CoSec Engagements" in staff.get("/dashboard").text
    assert "Accounting AI" not in staff.get("/dashboard").text
    for route in ("/ai/audit", "/ai/accounting", "/approvals", "/admin/users", "/admin/engagements",
                  "/admin/independence", "/admin/deletion", "/admin/logs"):
        assert staff.get(route).status_code == 403
    assert audit.get("/cosec/ai").status_code == 403
    assert partner.get("/cosec/calendar").status_code == 403
    doc = upload(staff, factory, client_id)
    with factory() as session:
        assert session.get(CorporateDocumentProfile, doc).kind == "Board meeting minutes"
    assert "Board meeting minutes" in staff.get("/cosec/documents").text
    assert f'value="{doc}"' in staff.get("/cosec/ai").text
    assert staff.post("/cosec/ai", data={"client_id": other_id, "document_ids": doc}).status_code == 403
    assert model.calls == 0
    generated = staff.post("/cosec/ai", data={"client_id": client_id, "document_ids": doc})
    assert generated.status_code == 303, generated.text
    with factory() as session:
        report = session.scalar(select(Draft))
        draft_id, original = report.id, report.content
        assert report.status == "draft" and report.prepared_by == ids["demo_cosec"]
        for expected in ("Example Governance Sdn. Bhd.", "TRAI", "Director C Example", "Board meeting minutes",
                         "Proposed board resolutions", "Signature placeholders", "Consent letter not provided",
                         "Compliance checklist", "No verified regulatory requirement"):
            assert expected in original
        assert "2099" not in original
    assert "Submit to partner" in staff.get("/drafts").text
    assert staff.post(f"/drafts/{draft_id}/submit").status_code == 409
    with factory.begin() as session:
        session.add(Engagement(user_id=ids["demo_partner"], client_id=client_id, service_line="cosec"))
    assert staff.post(f"/drafts/{draft_id}/submit").status_code == 303
    assert "Pending Approval" in staff.get("/cosec/approval-status").text
    assert f"Report #{draft_id}" in partner.get("/approvals?department=cosec").text
    assert f"Report #{draft_id}" not in partner.get("/approvals?department=audit").text
    assert staff.get(f"/drafts/{draft_id}/export").status_code == 409
    assert staff.post(f"/drafts/{draft_id}/approve", data={"version": 1}).status_code == 403
    assert partner.post(f"/drafts/{draft_id}/revise", data={"content": original}).status_code == 403
    assert staff.post(f"/drafts/{draft_id}/revise", data={"content": original}).status_code == 409
    assert partner.post(f"/drafts/{draft_id}/review", data={"version": 1}).status_code == 303
    assert partner.post(f"/drafts/{draft_id}/reject", data={"version": 1, "comments": "Clarify the pending consent."}).status_code == 303
    assert "Clarify the pending consent." in staff.get("/cosec/approval-status").text
    revised = original.replace("Evidence gaps warrant professional review.",
                               "Confirm the supporting consent before professional review.")
    assert staff.post(f"/drafts/{draft_id}/revise", data={"content": revised}).status_code == 303
    assert staff.post(f"/drafts/{draft_id}/submit").status_code == 303
    assert partner.post(f"/drafts/{draft_id}/review", data={"version": 2}).status_code == 303
    assert partner.post(f"/drafts/{draft_id}/approve", data={"version": 2}).status_code == 303
    download = staff.get(f"/drafts/{draft_id}/export")
    assert download.status_code == 200
    assert "Approved for internal use" in download.text and "demo_cosec" in download.text and "demo_partner" in download.text
    assert "Confirmed statutory approval" not in download.text and "Confirm the supporting consent" in download.text
    assert "Export approved draft" in staff.get("/cosec/approved-reports").text
    with factory() as session:
        assert [version.number for version in session.scalars(select(ReportVersion).order_by(ReportVersion.number))] == [1, 2]
        assert verify_audit_chain(session)[0]


def test_cosec_calendar_uses_documented_dates_and_deterministic_status(tmp_path, monkeypatch):
    factory, sign_in, client_id, other_id, _, _ = setup(tmp_path, monkeypatch)
    staff = sign_in("demo_cosec")
    doc = upload(staff, factory, client_id)
    selection = staff.get(f"/cosec/calendar?client_id={client_id}&document_id={doc}")
    assert "Follow-up date: 2026-12-03" in selection.text
    values = {"client_id": client_id, "title": "Obtain consent", "description": "Check the source record.",
              "due_date": "2026-12-03", "source_kind": "documented", "document_id": doc}
    assert staff.post("/cosec/calendar/tasks", data={**values, "client_id": other_id}).status_code == 403
    assert staff.post("/cosec/calendar/tasks", data={**values, "due_date": "2099-01-01"}).status_code == 422
    assert staff.post("/cosec/calendar/tasks", data=values).status_code == 303
    for due, title in (("2026-12-02", "Previous check"), ("2026-12-04", "Upcoming check")):
        assert staff.post("/cosec/calendar/tasks", data={**values, "source_kind": "internal",
                          "title": title, "due_date": due}).status_code == 303
    statutory = {**values, "source_kind": "statutory", "source_reference": "Synthetic verified reference"}
    assert staff.post("/cosec/calendar/tasks", data=statutory).status_code == 422
    assert staff.post("/cosec/calendar/tasks", data={**statutory, "verified": True}).status_code == 303
    page = staff.get("/cosec/calendar")
    assert all(f"<td>{status}</td>" in page.text for status in ("Due Today", "Overdue", "Upcoming"))
    with factory() as session:
        task = session.scalar(select(ComplianceTask).where(ComplianceTask.source_kind == "documented"))
        task_id = task.id
        assert task.source_reference == "Follow-up date: 2026-12-03"
    assert staff.post(f"/cosec/calendar/tasks/{task_id}/complete", data={
        "completed_date": "2026-12-03", "evidence": "Consent evidence checked", "evidence_document_id": doc,
    }).status_code == 303
    assert "<td>Completed</td>" in staff.get("/cosec/calendar").text
    with factory() as session:
        assert session.get(ComplianceTask, task_id).evidence_document_id == doc
        assert session.scalar(select(AuditLog.id).where(AuditLog.event_type == "compliance_task_completed"))



def test_verified_source_comparison_requires_source_and_staff_confirmation(tmp_path, monkeypatch):
    factory, sign_in, client_id, _, _, model = setup(tmp_path, monkeypatch)
    staff = sign_in("demo_cosec")
    minutes = upload(staff, factory, client_id)
    requirement = upload(staff, factory, client_id,
                         b"SYNTHETIC COMPLIANCE RECORD\nTraining review requirement: retain supporting consent.")
    payload = {"client_id": client_id, "document_ids": [minutes, requirement],
               "verified_document_id": requirement, "expected_evidence": "consent letter"}
    assert staff.post("/cosec/ai", data=payload).status_code == 422
    assert staff.post("/cosec/ai", data={**payload, "verified": True,
                                         "verified_excerpt": "invented requirement"}).status_code == 422
    assert model.calls == 0
    result = staff.post("/cosec/ai", data={**payload, "verified": True,
                        "verified_excerpt": "Training review requirement: retain supporting consent."})
    assert result.status_code == 303, result.text
    with factory() as session:
        report = session.scalar(select(Draft))
        assert "Staff-verified requirement excerpt" in report.content
        assert "Evidence comparison against verified requirement" in report.content
        assert "Consent letter not provided" in report.content
        assert "whether the supplied evidence satisfies the requirement" in report.content
