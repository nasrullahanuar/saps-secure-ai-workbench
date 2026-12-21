from datetime import date
import json
from pathlib import Path
import re
import secrets

import pyotp

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select

from app.auth import hash_password
from app.database import initialize_database
from app.main import create_app
from app.models import AuditLog, Client, DbmsEvidence, Document, Draft, DraftCitation, Engagement, HrAuditException, HrAuditFinding, HrAuditPlan, HrWorkingPaper, ReportVersion, User


def setup(tmp_path, monkeypatch):
    for key, value in {
        "SAPS_DEMO_MODE": "true", "MFA_REQUIRED": "false",
        "SAPS_CLOUDFLARE_TUNNEL_HOST": "", "SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE": "",
        "SAPS_PUBLIC_HOST": "",
    }.items():
        monkeypatch.setenv(key, value)
    url = f"sqlite:///{(tmp_path / 'dbms-hr.db').as_posix()}"
    factory = initialize_database(url)
    passwords = {name: secrets.token_urlsafe(18) for name in ("auditor", "unassigned", "partner", "unassigned_partner", "cosec")}
    with factory.begin() as session:
        client = Client(name="Fictional HR Client", synthetic_code="SYNTH-HR")
        other = Client(name="Unassigned Fictional Client", synthetic_code="SYNTH-OTHER")
        session.add_all((client, other))
        session.flush()
        actors = {}
        totp_secrets = {}
        for name, role in (("auditor", "audit_staff"), ("unassigned", "audit_staff"),
                           ("partner", "partner"), ("unassigned_partner", "partner"), ("cosec", "cosec_staff")):
            totp_secrets[name] = pyotp.random_base32()
            user = User(username=name, role=role, password_hash=hash_password(passwords[name]),
                        totp_secret=totp_secrets[name])
            session.add(user)
            session.flush()
            actors[name] = user.id
        session.add_all((
            Engagement(user_id=actors["auditor"], client_id=client.id, service_line="audit"),
            Engagement(user_id=actors["partner"], client_id=client.id, service_line="audit"),
        ))
        client_id, other_id = client.id, other.id
    class NeverCallOllama:
        def __getattr__(self, name):
            raise AssertionError(f"HR CAAT workflow must not call Ollama ({name})")

    application = create_app(url, data_dir=tmp_path / "store", ollama_client=NeverCallOllama())

    def sign_in(username):
        browser = TestClient(application, base_url="http://127.0.0.1", follow_redirects=False)
        response = browser.post("/login", data={"username": username, "password": passwords[username],
                                "totp_code": pyotp.TOTP(totp_secrets[username]).now()})
        assert response.status_code == 303
        return browser

    return factory, sign_in, client_id, other_id


def upload(browser, client_id, category, filename, content):
    return browser.post("/dbms/hr/evidence", data={"client_id": client_id, "category": category},
                        files={"file": (filename, content, "text/csv")})


def test_hr_page_uses_existing_assignment_and_denies_other_roles(tmp_path, monkeypatch):
    _, sign_in, client_id, other_id = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    assert auditor.get("/dbms/hr").status_code == 200
    assert "User access" in auditor.get(f"/dbms/hr?client_id={client_id}").text
    assert "Missing" in auditor.get(f"/dbms/hr?client_id={client_id}").text
    assert auditor.get(f"/dbms/hr?client_id={other_id}").status_code == 403
    assert auditor.post("/dbms/hr/run", data={"client_id": other_id}).status_code == 403
    assert sign_in("cosec").get("/dbms/hr").status_code == 403


def test_hr_knowledge_base_is_linked_and_covers_current_rules(tmp_path, monkeypatch):
    _, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    workspace = auditor.get(f"/dbms/hr?client_id={client_id}")
    assert "HR Audit Help and Knowledge Base" in workspace.text

    response = auditor.get("/dbms/hr/help")
    assert response.status_code == 200
    for section_id in (
        "overview", "objectives-scope", "planning-instructions", "risks-controls",
        "evidence-instructions", "caat-procedures", "exception-investigation",
        "classification-guidance", "working-papers", "formal-findings",
        "report-generation", "partner-review", "faq", "troubleshooting",
    ):
        assert f'id="{section_id}"' in response.text
    for rule_id in (
        "incomplete_columns", "incomplete_record", "duplicate_record",
        "resigned_active_access", "invalid_change_timestamp", "out_of_hours_change",
        "salary_no_approval", "salary_self_approved", "backup_failed",
        "backup_not_restore_tested",
    ):
        assert rule_id in response.text
    assert "never selects a classification automatically" in response.text
    assert sign_in("cosec").get("/dbms/hr/help").status_code == 403



def test_document_requests_are_logged_only_for_assigned_audit_scope(tmp_path, monkeypatch):
    factory, sign_in, client_id, other_id = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    denied = auditor.post("/dbms/hr/request", data={"client_id": other_id, "category": ["staff"]})
    assert denied.status_code == 403
    accepted = auditor.post("/dbms/hr/request", data={"client_id": client_id, "category": ["staff", "change_log"]})
    assert accepted.status_code == 303
    with factory() as session:
        events = list(session.scalars(select(AuditLog).where(AuditLog.event_type == "dbms_hr_evidence_requested")))
        assert len(events) == 1
        assert str(client_id) in events[0].metadata_json
        assert "staff" in events[0].metadata_json and "change_log" in events[0].metadata_json
def test_upload_is_scoped_and_scanned_before_storage(tmp_path, monkeypatch):
    factory, sign_in, client_id, other_id = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    staff = b"staff_id,status,end_date\nSTAFF-001,Active,\nSTAFF-002,Resigned,2026-11-10\n"
    response = upload(auditor, other_id, "staff", "staff.csv", staff)
    assert response.status_code == 403
    response = upload(auditor, client_id, "staff", "staff.csv",
                      staff + b"STAFF-003,Active,,MYINVOIS_CLIENT_SECRET=FAKE-HR-SECRET\n")
    assert response.status_code == 303
    with factory() as session:
        evidence = session.scalar(select(DbmsEvidence))
        document = session.get(__import__("app.models", fromlist=["Document"]).Document, evidence.document_id)
        stored = (tmp_path / "store" / document.storage_path).read_text()
        assert "MYINVOIS_CLIENT_SECRET" in stored
        assert "FAKE-HR-SECRET" not in stored
        events = list(session.scalars(select(AuditLog).where(AuditLog.event_type == "dbms_hr_evidence_uploaded")))
        assert len(events) == 1


def test_invalid_hr_files_are_rejected_without_storing_evidence_and_source_is_scoped(tmp_path, monkeypatch):
    factory, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    invalid_extension = auditor.post("/dbms/hr/evidence", data={
        "client_id": client_id, "category": "staff",
    }, files={"file": ("roster.txt", b"staff_id,status,end_date\nSTAFF-001,Active,\n", "text/plain")})
    assert invalid_extension.status_code == 415
    invalid_bytes = upload(auditor, client_id, "staff", "roster.csv", b"\xff\xfe\x00\x80")
    assert invalid_bytes.status_code == 422
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(DbmsEvidence)) == 0

    accepted = upload(auditor, client_id, "staff", "roster.csv",
                      b"staff_id,status,end_date\nSTAFF-001,Active,\n")
    assert accepted.status_code == 303
    with factory() as session:
        evidence = session.scalar(select(DbmsEvidence))
        document_id = evidence.document_id
    assert auditor.get(f"/documents/{document_id}?client_id={client_id}&service_line=audit").status_code == 200
    assert sign_in("unassigned").get(
        f"/documents/{document_id}?client_id={client_id}&service_line=audit").status_code == 403


def test_hr_upload_rejects_missing_columns_and_preserves_duplicate_rows_for_review(tmp_path, monkeypatch):
    factory, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    missing = upload(auditor, client_id, "staff", "staff.csv", b"staff_id,status\nSTAFF-001,Active\n")
    assert missing.status_code == 422
    assert "end_date" in missing.text
    assert upload(auditor, client_id, "staff", "staff.csv",
                  b"staff_id,status,end_date\nSTAFF-001,Active,\nSTAFF-001,Resigned,2026-11-10\n").status_code == 303
    with factory() as session:
        record = session.scalar(select(DbmsEvidence))
        assert record.upload_status == "review_required"
        assert record.record_count == 2
        assert record.duplicate_count == 1
        assert record.invalid_row_count == 1
    page = auditor.get(f"/dbms/hr?client_id={client_id}")
    assert "2 data rows" in page.text and "1 duplicate keys" in page.text


def test_initialize_database_safely_migrates_existing_hr_evidence_rows(tmp_path, monkeypatch):
    factory, _, client_id, _ = setup(tmp_path, monkeypatch)
    with factory.begin() as session:
        user = session.scalar(select(User).where(User.username == "auditor"))
        document = Document(client_id=client_id, service_line="audit", filename="legacy.csv",
            classification="internal", storage_path="documents/legacy.csv", content_hash="a" * 64,
            ingestion_status="accepted", created_by=user.id)
        session.add(document)
        session.flush()
        evidence = DbmsEvidence(document_id=document.id, client_id=client_id,
            evidence_category="staff", created_by=user.id)
        session.add(evidence)
        session.add(AuditLog(actor_user_id=user.id, event_type="legacy_hr_event", metadata_json='{"kept":true}'))
        session.flush()
        evidence_id, document_id = evidence.id, document.id
        legacy_log_id = session.scalar(select(AuditLog.id).where(AuditLog.event_type == "legacy_hr_event"))
    database_path = tmp_path / "dbms-hr.db"
    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    with engine.begin() as connection:
        for column in ("missing_columns", "invalid_row_count", "duplicate_count", "record_count", "upload_status"):
            connection.exec_driver_sql(f'ALTER TABLE dbms_evidence DROP COLUMN "{column}"')
    engine.dispose()
    migrated = initialize_database(f"sqlite:///{database_path.as_posix()}")
    with migrated() as session:
        evidence = session.get(DbmsEvidence, evidence_id)
        assert evidence.document_id == document_id
        assert evidence.evidence_category == "staff"
        assert evidence.upload_status == "accepted" and evidence.record_count == 0
        assert session.get(Document, document_id).filename == "legacy.csv"
        assert session.get(AuditLog, legacy_log_id).event_type == "legacy_hr_event"


def test_hr_plan_is_persisted_and_engagement_scoped(tmp_path, monkeypatch):
    factory, sign_in, client_id, other_id = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    payload = {
        "client_id": client_id, "period_start": "2026-01-01", "period_end": "2026-12-31",
        "objectives": "Assess HR access and payroll change controls.",
        "scope": "Staff roster, database user roster, HR changes, salary approvals and recovery logs.",
        "criteria": "Approved access, salary and recovery policies.",
        "risks": "Leaver accounts remain active | High | High | Reconcile terminations to prompt access revocation\nSalary changes are unauthorized | Medium | High | Require independent documented approvals",
        "audit_programme": "Match resigned employees to active accounts.\nTrace salary changes to approvals.",
    }
    saved = auditor.post("/dbms/hr/plan", data=payload)
    assert saved.status_code == 303
    page = auditor.get(f"/dbms/hr?client_id={client_id}")
    assert page.status_code == 200 and "Leaver accounts remain active" in page.text
    with factory() as session:
        plan = session.scalar(select(HrAuditPlan))
        plan_id, engagement_id = plan.id, plan.engagement_id
        assert plan.client_id == client_id and plan.audit_period_end.isoformat() == "2026-12-31"
        assert len(__import__("json").loads(plan.risks_json)) == 2
        assert len(__import__("json").loads(plan.audit_programme_json)) == 2
        assert session.scalar(select(Engagement.id).where(Engagement.id == engagement_id)) is not None
    payload["objectives"] = "Updated objective for the same plan."
    assert auditor.post("/dbms/hr/plan", data=payload).status_code == 303
    with factory() as session:
        assert session.scalar(select(HrAuditPlan.id)) == plan_id
        assert session.get(HrAuditPlan, plan_id).objectives == payload["objectives"]
    assert auditor.post("/dbms/hr/plan", data={**payload, "client_id": other_id}).status_code == 403
    assert sign_in("cosec").post("/dbms/hr/plan", data=payload).status_code == 403
    assert auditor.post("/dbms/hr/plan", data={**payload, "period_start": "2027-01-01", "period_end": "2026-01-01"}).status_code == 422


def test_five_csv_workflow_does_not_turn_confirmed_flags_into_findings_without_workpapers(tmp_path, monkeypatch):
    factory, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    root = Path(__file__).resolve().parents[1] / "demo_uploads" / "dbms_hr"
    samples = {
        "staff": "staff_list.csv", "database_users": "database_users.csv",
        "change_log": "change_log.csv", "salary_approvals": "salary_approvals.csv",
        "backup_restore": "backup_restore_log.csv",
    }
    for category, filename in samples.items():
        response = upload(auditor, client_id, category, filename, (root / filename).read_bytes())
        assert response.status_code == 303
    page = auditor.get(f"/dbms/hr?client_id={client_id}")
    assert page.status_code == 200
    assert page.text.count("Received") >= 4
    assert "CHG-001" in page.text and "B2" in page.text
    run = auditor.post("/dbms/hr/run", data={
        "client_id": client_id, "office_start": "09:00", "office_end": "18:00",
        "weekdays": ["0", "1", "2", "3", "4"],
    })
    assert run.status_code == 200
    for expected in ("resigned_active_access", "out_of_hours_change", "salary_no_approval",
                     "salary_self_approved", "duplicate_record", "backup_failed"):
        assert expected.replace("_", " ").title() in run.text
    exception_ids = re.findall(r'name="exception_id" value="(HRX-[A-F0-9]+)"', run.text)
    assert exception_ids
    assert "not confirmed findings" in run.text
    repeated_run = auditor.post("/dbms/hr/run", data={"client_id": client_id})
    assert repeated_run.status_code == 200
    repeated_ids = re.findall(r'name="exception_id" value="(HRX-[A-F0-9]+)"', repeated_run.text)
    assert repeated_ids == exception_ids  # stable identities across deterministic reruns
    for exception_id in exception_ids:
        saved = auditor.post("/dbms/hr/exception/investigate", data={
            "client_id": client_id, "exception_id": exception_id,
            "classification": "confirmed_control_deficiency",
            "investigation_notes": "Compared source row with approved synthetic HR policy.",
            "management_explanation": "Fictional manager stated that the record is being corrected.",
        })
        assert saved.status_code == 303
    with factory() as session:
        records = list(session.scalars(select(HrAuditException)))
        assert records and all(record.classification == "confirmed_control_deficiency" for record in records)
        assert all(record.source_document_id is not None and record.investigation_notes for record in records)
        assert {record.exception_id for record in records} == set(exception_ids)
        assert all(session.scalar(select(DbmsEvidence.document_id).where(
            DbmsEvidence.evidence_category == record.evidence_category)) == record.source_document_id
            for record in records)
        assert session.scalar(select(func.count()).select_from(HrAuditException)) == len(set(exception_ids))
    result = auditor.post("/dbms/hr/report", data={"client_id": client_id})
    assert result.status_code == 422
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(Draft).where(Draft.draft_type == "dbms_hr_caat_report")) == 0


def test_rule_flags_cannot_enter_report_until_explicitly_confirmed(tmp_path, monkeypatch):
    factory, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    assert upload(auditor, client_id, "staff", "staff.csv",
        b"staff_id,status,end_date\nSTAFF-002,Resigned,2026-11-10\n").status_code == 303
    assert upload(auditor, client_id, "database_users", "database_users.csv",
        b"db_user_id,staff_id,status\nDB-USER-002,STAFF-002,Active\n").status_code == 303
    run = auditor.post("/dbms/hr/run", data={"client_id": client_id})
    assert run.status_code == 200 and "not confirmed findings" in run.text
    denied_report = auditor.post("/dbms/hr/report", data={"client_id": client_id})
    assert denied_report.status_code == 422
    exception_id = re.search(r'name="exception_id" value="(HRX-[A-F0-9]+)"', run.text).group(1)
    bad = auditor.post("/dbms/hr/exception/investigate", data={
        "client_id": client_id, "exception_id": exception_id,
        "classification": "confirmed_control_deficiency", "investigation_notes": "Validated the active account.",
        "corroborating_document_id": 999999,
    })
    assert bad.status_code == 422
    other = sign_in("unassigned").post("/dbms/hr/exception/investigate", data={
        "client_id": client_id, "exception_id": exception_id, "classification": "cleared",
        "investigation_notes": "No access remained.",
    })
    assert other.status_code == 403
    with factory() as session:
        evidence_id = session.scalar(select(DbmsEvidence.document_id).where(DbmsEvidence.evidence_category == "database_users"))
    for classification in ("cleared", "unresolved_evidence_gap", "confirmed_control_deficiency"):
        assert auditor.post("/dbms/hr/exception/investigate", data={
            "client_id": client_id, "exception_id": exception_id, "classification": classification,
            "investigation_notes": f"Auditor recorded {classification} after review.",
            "management_explanation": "Synthetic management response: review completed.",
            "corroborating_document_id": evidence_id,
        }).status_code == 303
        assert auditor.post("/dbms/hr/findings/save", data={
            "client_id": client_id, "exception_id": exception_id, "title": "Validation finding",
        }).status_code == 409
        with factory() as session:
            record = session.scalar(select(HrAuditException).where(HrAuditException.exception_id == exception_id))
            assert record.classification == classification
            assert record.corroborating_document_id == evidence_id
    confirmed_report = auditor.post("/dbms/hr/report", data={
        "client_id": client_id, "owner_0": "ROLE-ACCESS-01", "due_date_0": "2027-01-31",
    })
    assert confirmed_report.status_code == 422












def test_hr_report_rejects_the_person_involved_as_finding_owner(tmp_path, monkeypatch):
    _, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor = sign_in("auditor")
    assert upload(auditor, client_id, "staff", "staff.csv",
        b"staff_id,status,end_date\nSTAFF-002,Resigned,2026-11-10\n").status_code == 303
    assert upload(auditor, client_id, "database_users", "database_users.csv",
        b"db_user_id,staff_id,status\nDB-USER-002,STAFF-002,Active\n").status_code == 303
    run = auditor.post("/dbms/hr/run", data={"client_id": client_id})
    assert run.status_code == 200
    assert "Person involved:</strong> STAFF-002" in run.text
    exception_id = re.search(r'name="exception_id" value="(HRX-[A-F0-9]+)"', run.text).group(1)
    assert auditor.post("/dbms/hr/exception/investigate", data={
        "client_id": client_id, "exception_id": exception_id,
        "classification": "confirmed_control_deficiency", "investigation_notes": "Confirmed account remained active after termination.",
    }).status_code == 303
    rejected = auditor.post("/dbms/hr/report", data={
        "client_id": str(client_id), "owner_0": "STAFF-002", "due_date_0": "2027-01-31",
    })
    assert rejected.status_code == 422


def test_hr_working_paper_persists_links_requires_supported_conclusion_and_partner_review(tmp_path, monkeypatch):
    factory, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor, partner = sign_in("auditor"), sign_in("partner")
    plan_payload = {
        "client_id": client_id, "period_start": "2026-01-01", "period_end": "2026-12-31",
        "objectives": "Assess access termination controls.", "scope": "Fictional staff and database users.",
        "criteria": "Synthetic offboarding policy.",
        "risks": "Leaver access persists | High | High | Disable database access promptly after HR termination",
        "audit_programme": "Compare staff leavers to active database users.",
    }
    assert auditor.post("/dbms/hr/plan", data=plan_payload).status_code == 303
    assert upload(auditor, client_id, "staff", "staff.csv",
        b"staff_id,status,end_date\nSTAFF-004,Resigned,2026-10-10\n").status_code == 303
    assert upload(auditor, client_id, "database_users", "database_users.csv",
        b"db_user_id,staff_id,status\nDB-USER-004,STAFF-004,Active\n").status_code == 303
    run = auditor.post("/dbms/hr/run", data={"client_id": client_id})
    exception_id = re.search(r'name="exception_id" value="(HRX-[A-F0-9]+)"', run.text).group(1)
    draft_payload = {"client_id": client_id, "exception_id": exception_id, "title": "Potential access issue"}
    assert auditor.post("/dbms/hr/findings/save", data=draft_payload).status_code == 409
    assert auditor.post("/dbms/hr/exception/investigate", data={
        **draft_payload, "classification": "cleared", "investigation_notes": "No access retained after inspection.",
    }).status_code == 303
    assert auditor.post("/dbms/hr/findings/save", data=draft_payload).status_code == 409
    assert auditor.post("/dbms/hr/exception/investigate", data={
        "client_id": client_id, "exception_id": exception_id,
        "classification": "unresolved_evidence_gap",
        "investigation_notes": "The available export does not include a complete revocation trail.",
    }).status_code == 303
    with factory() as session:
        corroboration_id = session.scalar(select(DbmsEvidence.document_id).where(DbmsEvidence.evidence_category == "staff"))
        exception = session.scalar(select(HrAuditException).where(HrAuditException.exception_id == exception_id))
        exception_record_id = exception.id
        plan_id = session.scalar(select(HrAuditPlan.id))
    fields = {
        "client_id": client_id, "exception_id": exception_id, "audit_area": "User access",
        "audit_objective": "Assess timely removal of terminated staff access.",
        "identified_risk": "Departed users may retain access.",
        "expected_control": "HR leavers are reconciled to access revocation logs.",
        "procedure_performed": "Compared the termination roster and current user export.",
        "population_details": "All synthetic terminations during 2026.",
        "sample_details": "One exception selected from the roster.",
        "test_results": "Active account found; revocation history not supplied.",
        "auditor_observations": "The source exports are not sufficient to establish timely removal.",
        "investigation_details": "Requested the missing revocation log; not received.",
        "conclusion_type": "cleared_exception", "conclusion": "No deficiency identified.",
        "additional_evidence_ids": str(corroboration_id),
    }
    unsupported = auditor.post("/dbms/hr/working-papers/save", data={**fields, "submit_for_review": "true"})
    assert unsupported.status_code == 422
    fields["conclusion_type"] = "unresolved_evidence_gap"
    draft = auditor.post("/dbms/hr/working-papers/save", data={**fields, "submit_for_review": "false"})
    assert draft.status_code == 303
    with factory() as session:
        paper = session.scalar(select(HrWorkingPaper))
        paper_id, wp_identifier = paper.id, paper.working_paper_id
        assert paper.review_status == "draft" and paper.exception_record_id == exception_record_id
        assert paper.plan_id == plan_id and paper.exception_id == exception_id
        assert {item["document_id"] for item in __import__("json").loads(paper.evidence_references_json)} == {corroboration_id, session.scalar(select(DbmsEvidence.document_id).where(DbmsEvidence.evidence_category == "database_users"))}
    page = auditor.get(f"/dbms/hr?client_id={client_id}")
    assert page.status_code == 200 and wp_identifier in page.text and "Unresolved Evidence Gap" in page.text
    assert wp_identifier not in partner.get("/approvals").text  # drafts are not review-queue items
    fields["paper_id"] = str(paper_id)
    fields["conclusion_type"] = "unresolved_evidence_gap"
    submitted = auditor.post("/dbms/hr/working-papers/save", data={**fields, "submit_for_review": "true"})
    assert submitted.status_code == 303
    assert auditor.post("/dbms/hr/working-papers/save", data={
        **fields, "paper_id": str(paper_id), "auditor_observations": "Attempted edit after submission.",
    }).status_code == 409
    review_page = partner.get("/approvals")
    assert review_page.status_code == 200 and wp_identifier in review_page.text
    assert "MYT" in review_page.text
    for required_text in ("Fictional HR Client", "Audit engagement", "Prepared by", "Submitted",
                          "Audit objective:", "Risk:", "Expected control:", "Procedure performed:",
                          "Test results:", "Investigation details:", "Conclusion:", f"DOC-{corroboration_id}"):
        assert required_text in review_page.text
    evidence_link = re.search(r'href="(/documents/\d+\?client_id=\d+&amp;service_line=audit)">DOC-' + str(corroboration_id), review_page.text)
    assert evidence_link
    assert partner.get(evidence_link.group(1).replace("&amp;", "&")).status_code == 200
    other_partner = sign_in("unassigned_partner")
    assert other_partner.get("/approvals").status_code == 200
    assert wp_identifier not in other_partner.get("/approvals").text
    assert other_partner.get("/dbms/hr/working-papers/review").status_code == 200
    assert wp_identifier not in other_partner.get("/dbms/hr/working-papers/review").text
    assert other_partner.get(evidence_link.group(1).replace("&amp;", "&")).status_code == 403
    assert other_partner.post(f"/dbms/hr/working-papers/{paper_id}/review", data={
        "decision": "approved", "comments": "Unauthorized test attempt.",
    }).status_code == 403
    assert partner.post(f"/dbms/hr/working-papers/{paper_id}/review", data={"decision": "returned", "comments": "Clarify why revocation evidence is absent."}).status_code == 303
    with factory() as session:
        paper = session.get(HrWorkingPaper, paper_id)
        assert paper.review_status == "returned" and paper.reviewer_id is not None
        assert paper.conclusion_type == "unresolved_evidence_gap"
    fields["auditor_observations"] = "Revocation evidence remains unavailable; limitation is retained."
    auditor_page = auditor.get(f"/dbms/hr?client_id={client_id}")
    assert "Clarify why revocation evidence is absent." in auditor_page.text
    assert auditor.post("/dbms/hr/working-papers/save", data={**fields, "submit_for_review": "true"}).status_code == 303
    with factory() as session:
        paper = session.get(HrWorkingPaper, paper_id)
        assert paper.review_status == "submitted"
        assert paper.review_comments == "Clarify why revocation evidence is absent."
    resubmission_page = partner.get("/approvals")
    assert wp_identifier in resubmission_page.text
    assert "Resubmitted" in resubmission_page.text
    assert "Clarify why revocation evidence is absent." in resubmission_page.text
    assert partner.post(f"/dbms/hr/working-papers/{paper_id}/review", data={"decision": "approved", "comments": "Evidence gap and limitation are clearly documented."}).status_code == 303
    with factory() as session:
        paper = session.get(HrWorkingPaper, paper_id)
        assert paper.review_status == "approved" and paper.reviewer_id is not None
        assert "Evidence gap" in paper.review_comments
        events = list(session.scalars(select(AuditLog).where(AuditLog.event_type.like("dbms_hr_working_paper%"))
            .order_by(AuditLog.id)))
        assert len(events) == 5
        review_events = [json.loads(event.metadata_json) for event in events if event.event_type == "dbms_hr_working_paper_reviewed"]
        assert [event["decision"] for event in review_events] == ["returned", "approved"]
        assert review_events[0]["comments"] == "Clarify why revocation evidence is absent."
    approved_queue = partner.get("/approvals")
    assert wp_identifier in approved_queue.text and "Approved" in approved_queue.text
    assert auditor.post("/dbms/hr/working-papers/save", data={
        **fields, "paper_id": str(paper_id), "submit_for_review": "false",
    }).status_code == 409


def test_formal_hr_finding_requires_confirmed_exception_and_workpaper_and_versions_report(tmp_path, monkeypatch):
    factory, sign_in, client_id, _ = setup(tmp_path, monkeypatch)
    auditor, partner = sign_in("auditor"), sign_in("partner")
    plan_payload = {
        "client_id": client_id, "period_start": "2026-01-01", "period_end": "2026-12-31",
        "objectives": "Assess timely revocation of HR leaver access.", "scope": "Fictional leaver and user records.",
        "criteria": "Approved synthetic offboarding policy.",
        "risks": "Leaver access remains active | High | High | Disable accounts promptly after HR exit notification",
        "audit_programme": "Compare termination records to active accounts and revocation logs.",
    }
    assert auditor.post("/dbms/hr/plan", data=plan_payload).status_code == 303
    assert upload(auditor, client_id, "staff", "staff.csv",
        b"staff_id,status,end_date\nSTAFF-008,Resigned,2026-10-10\n").status_code == 303
    assert upload(auditor, client_id, "database_users", "database_users.csv",
        b"db_user_id,staff_id,status\nDB-USER-008,STAFF-008,Active\n").status_code == 303
    run = auditor.post("/dbms/hr/run", data={"client_id": client_id})
    exception_id = re.search(r'name="exception_id" value="(HRX-[A-F0-9]+)"', run.text).group(1)
    assert auditor.post("/dbms/hr/exception/investigate", data={
        "client_id": client_id, "exception_id": exception_id,
        "classification": "confirmed_control_deficiency",
        "investigation_notes": "Access export was checked against the synthetic termination record.",
        "management_explanation": "Synthetic management response: revocation request was delayed.",
    }).status_code == 303
    with factory() as session:
        source_user = session.scalar(select(DbmsEvidence.document_id).where(DbmsEvidence.evidence_category == "database_users"))
        source_staff = session.scalar(select(DbmsEvidence.document_id).where(DbmsEvidence.evidence_category == "staff"))
    wp_data = {
        "client_id": client_id, "exception_id": exception_id, "audit_area": "User access",
        "audit_objective": "Assess timely revocation of HR leaver access.",
        "identified_risk": "Former staff may retain database access.",
        "expected_control": "Terminations are reconciled to access removal records.",
        "procedure_performed": "Compared the leaver roster to active users and requested revocation logs.",
        "population_details": "Fictional HR terminations recorded in 2026.", "sample_details": "One exception traced.",
        "test_results": "One active account matched a resigned employee; revocation evidence was not available.",
        "auditor_observations": "The employee account remained enabled in the user export.",
        "investigation_details": "Matched the source roster and recorded management explanation.",
        "conclusion_type": "control_deficiency", "conclusion": "Evidence supports a control deficiency against stated criteria.",
        "additional_evidence_ids": [source_staff],
    }
    assert auditor.post("/dbms/hr/working-papers/save", data={**wp_data, "submit_for_review": "true"}).status_code == 303
    with factory() as session:
        paper = session.scalar(select(HrWorkingPaper))
        paper_id, paper_ref = paper.id, paper.working_paper_id
    assert partner.post(f"/dbms/hr/working-papers/{paper_id}/review", data={"decision": "approved", "comments": "Procedure and unresolved limitations reviewed."}).status_code == 303
    formal = {
        "client_id": client_id, "exception_id": exception_id, "title": "Leaver account remained active",
        "risk_rating": "High",
    }
    assert auditor.post("/dbms/hr/findings/save", data=formal).status_code == 303
    with factory() as session:
        finding = session.scalar(select(HrAuditFinding))
        finding_row_id, finding_id = finding.id, finding.finding_id
        assert finding.condition == "" and finding.cause == "" and finding.effect == ""
        assert finding.working_paper_id == paper_id
    assert auditor.post("/dbms/hr/report", data={"client_id": client_id, "finding_ids": [finding_row_id]}).status_code == 409
    complete = {
        **formal, "finding_row_id": finding_row_id,
        "criteria": "Approved policy requires timely account removal after termination.",
        "condition": "The roster marked STAFF-008 resigned while DB-USER-008 remained active.",
        "cause": "Management identified a delayed notification between HR and IT.",
        "effect": "A former worker could retain unauthorized access to HR systems.",
        "recommendation": "Reconcile daily HR terminations to access status and escalate overdue removals.",
        "management_response": "Synthetic management accepts the control gap and will add a daily review.",
        "responsible_person": "ROLE-HR-01", "target_completion_date": "2027-02-28",
    }
    assert auditor.post("/dbms/hr/findings/save", data=complete).status_code == 303
    with factory() as session:
        assert session.scalar(select(HrAuditFinding.id)) == finding_row_id
        assert session.get(HrAuditFinding, finding_row_id).cause == complete["cause"]
    report = auditor.post("/dbms/hr/report", data={"client_id": client_id, "finding_ids": [finding_row_id]})
    assert report.status_code == 303
    draft_id = int(re.search(r"draft-(\d+)", report.headers["location"])[1])
    with factory() as session:
        draft = session.get(Draft, draft_id)
        assert draft.draft_type == "dbms_hr_caat_report"
        for text in (finding_id, complete["criteria"], complete["condition"], complete["cause"],
                     complete["effect"], complete["management_response"], paper_ref):
            assert text in draft.content
        citations = list(session.scalars(select(DraftCitation).where(DraftCitation.draft_id == draft_id)))
        assert {citation.document_id for citation in citations} == {source_user, source_staff}
        assert session.get(HrAuditFinding, finding_row_id).report_draft_id == draft_id
    partner_workpapers = partner.get("/dbms/hr/working-papers/review")
    assert partner_workpapers.status_code == 200 and paper_ref in partner_workpapers.text
    draft_path = f"/drafts/{draft_id}"
    assert auditor.post(draft_path + "/submit").status_code == 303
    assert partner.post(draft_path + "/review", data={"version": 1}).status_code == 303
    assert partner.post(draft_path + "/reject", data={"version": 1, "comments": "Clarify the effect wording."}).status_code == 303
    with factory() as session:
        current = session.scalar(select(ReportVersion).where(ReportVersion.draft_id == draft_id).order_by(ReportVersion.number.desc()))
        revised_content = current.content + f" Auditor clarified impact. [D{source_user}:C0]"
    assert auditor.post(draft_path + "/revise", data={"content": revised_content}).status_code == 303
    assert auditor.post(draft_path + "/submit").status_code == 303
    assert partner.post(draft_path + "/review", data={"version": 2}).status_code == 303
    assert partner.post(draft_path + "/approve", data={"version": 2}).status_code == 303
    with factory() as session:
        versions = list(session.scalars(select(ReportVersion).where(ReportVersion.draft_id == draft_id).order_by(ReportVersion.number)))
        assert [version.number for version in versions] == [1, 2]
        assert session.get(Draft, draft_id).status == "approved"
        event_types = set(session.scalars(select(AuditLog.event_type).where(AuditLog.event_type.in_({
            "dbms_hr_plan_saved", "dbms_hr_evidence_uploaded", "dbms_hr_caats_run",
            "dbms_hr_exception_investigated", "dbms_hr_working_paper_submitted",
            "dbms_hr_working_paper_reviewed", "dbms_hr_finding_saved",
            "dbms_hr_formal_report_created", "draft_submitted", "draft_rejected", "draft_approved",
        }))))
        assert {
            "dbms_hr_plan_saved", "dbms_hr_evidence_uploaded", "dbms_hr_caats_run",
            "dbms_hr_exception_investigated", "dbms_hr_working_paper_submitted",
            "dbms_hr_working_paper_reviewed", "dbms_hr_finding_saved",
            "dbms_hr_formal_report_created", "draft_submitted", "draft_rejected", "draft_approved",
        } <= event_types
