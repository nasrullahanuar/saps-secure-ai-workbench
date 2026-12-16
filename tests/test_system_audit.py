"""Exercise authorized upload, extraction, model input, report and failure paths."""

from io import BytesIO
import copy
import json
import os
import re
import secrets
from decimal import Decimal

import pymupdf
import pyotp
import pytest
from sqlalchemy import select
from docx import Document
from openpyxl import Workbook

from app.auth import hash_password
from app.audit_fees import calculate_audit_fee
from app.database import initialize_database
from app.models import Document as AuditDocument, Draft, Engagement, User
from app.audit_programs import PROGRAMS
from app.system_audit import AuditReport
from test_ingestion_gate import make_client


SOURCE = "Nimbus payroll is exported each Friday. The same operator prepares and approves the export."


def document_bytes(extension):
    stream = BytesIO()
    if extension == "pdf":
        with pymupdf.open() as pdf:
            pdf.new_page().insert_text((35, 50), SOURCE)
            return pdf.tobytes()
    if extension == "docx":
        document = Document()
        document.add_table(rows=1, cols=1).cell(0, 0).text = SOURCE
        document.save(stream)
    elif extension == "xlsx":
        workbook = Workbook()
        workbook.active.title = "Payroll"
        workbook.active.append([SOURCE])
        workbook.save(stream)
    else:
        return SOURCE.encode()
    return stream.getvalue()


class RecordingModel:
    def __init__(self):
        self.calls = []
        self.failure = None

    def structured_chat(self, messages, schema):
        self.calls.append((messages, schema))
        if self.failure == "offline":
            raise ConnectionError
        if self.failure == "timeout":
            raise TimeoutError
        allowed = schema["$defs"]["AuditProcedure"]["properties"]["framework_alignment"].get("enum")
        alignment = allowed[1] if allowed else "COSO control activities"
        if self.failure == "bad_objective":
            alignment = "APO99"
        reference = re.search(r"(L\d+) [^\\]*" + re.escape(SOURCE), messages[1]["content"])[1]
        return json.dumps({
            "summary": "Weekly payroll export",
            "purpose_and_scope": "Nimbus payroll exports",
            "processes_and_systems": "Nimbus payroll preparation and approval",
            "administrative_controls": "Approval is documented",
            "physical_controls": "Physical safeguards are undocumented",
            "technical_controls": "Enforcement is undocumented",
            "overall_risk": "High",
            "overall_justification": "Pay data can be changed and approved by the same person.",
            "missing_information": ["Obtain the Nimbus approval log."],
            "procedures": [{
                "area": "Nimbus payroll",
                "identified_risk": "Self-approved changes to export amounts",
                "documented_observation": "One operator prepares and approves the export.",
                "source_excerpt": reference if self.failure != "ungrounded" else "L999",
                "existing_control": "Operator approval",
                "control_weakness": "Approval lacks segregation",
                "risk_level": "High",
                "impact": "Incorrect payroll disbursements",
                "likelihood": "Credible given shared preparation and approval",
                "risk_justification": "Each weekly export is exposed",
                "objective": "Confirm independent export approval",
                "steps": ["Obtain the last four Friday export logs.", "Compare preparer and approver IDs and record matches."],
                "technique": "Inspection and reconciliation",
                "required_evidence": "Nimbus export and approval logs",
                "expected_condition": "Different IDs for preparation and approval",
                "recommendation": "Require approval by another payroll officer if confirmed",
                "framework_alignment": alignment,
            }],
        })


def upload(client, client_id, extension, content):
    return client.post("/documents/upload", data={"client_service": f"{client_id}:audit"},
                       files={"file": (f"unrelated-name.{extension}", content)})


def audit_url(client, client_id, extension):
    response = upload(client, client_id, extension, document_bytes(extension))
    assert response.status_code == 200, response.text
    assert "Generate Audit Procedures" in response.text
    link = re.search(r'href="(/documents/\d+)\?client_id=\d+&amp;service_line=audit#system-audit"', response.text)
    assert link
    path = link[1]
    scope = f"?client_id={client_id}&service_line=audit"
    document = client.get(path + scope)
    assert "Generate Audit Procedures" in document.text
    assert "Analysing the document" in document.text
    assert SOURCE in document.text
    return path + "/audit" + scope


def generated_draft(client, response):
    job = re.search(r'data-audit-job="(\d+)"', response.text)
    assert job, response.text
    status = client.get(f"/audit-jobs/{job[1]}")
    assert status.status_code == 200, status.text
    result = status.json()
    assert result["status"] == "completed", result
    return result["draft_url"], int(result["draft_url"].rsplit("-", 1)[1])


def test_audit_fee_estimate_requires_partner_approval_before_client_export(tmp_path):
    model = RecordingModel()
    browser, db_url, client_id, _ = make_client(tmp_path, model)
    result = browser.post(audit_url(browser, client_id, "txt"))
    assert result.status_code == 202
    _, draft_id = generated_draft(browser, result)
    draft_url = f"/drafts/{draft_id}"
    assert "Audit hours and client fee estimate" in browser.get("/drafts").text

    form = {
        "planning_hours": "5", "fieldwork_hours": "16", "review_hours": "4",
        "reporting_hours": "3", "hourly_rate": "250", "direct_costs": "300",
    }
    assert browser.post(f"{draft_url}/audit-fee/submit", data={**form, "fieldwork_hours": "-1"}).status_code == 422
    assert browser.post(f"{draft_url}/audit-fee/submit", data=form, follow_redirects=False).status_code == 303
    assert browser.post(f"{draft_url}/audit-fee/submit", data={**form, "hourly_rate": "1"}).status_code == 409
    drafts = browser.get("/drafts")
    assert "28.00 hours" in drafts.text and "RM 7300.00" in drafts.text
    assert browser.get(f"{draft_url}/audit-fee/export").status_code == 409

    password = secrets.token_urlsafe()
    totp_secret = pyotp.random_base32()
    factory = initialize_database(db_url)
    with factory.begin() as session:
        reviewer = User(username="demo_fee_partner", password_hash=hash_password(password),
                        totp_secret=totp_secret, role="partner")
        session.add(reviewer)
        session.flush()
        session.add(Engagement(user_id=reviewer.id, client_id=client_id, service_line="audit"))
    browser.post("/logout", follow_redirects=False)
    login = browser.post("/login", data={
        "username": "demo_fee_partner", "password": password,
        "totp_code": pyotp.TOTP(totp_secret).now(),
    }, follow_redirects=False)
    assert login.status_code == 303
    approvals = browser.get("/approvals")
    assert "Audit fee proposals awaiting review" in approvals.text
    assert "RM 7300.00" in approvals.text
    assert browser.post(f"{draft_url}/audit-fee/decision?decision=approve", data={"version": 1},
                        follow_redirects=False).status_code == 303
    proposal = browser.get(f"{draft_url}/audit-fee/export")
    assert proposal.status_code == 200
    assert "Client A (Fictional)" in proposal.text
    assert "RM 7300.00" in proposal.text
    assert "before applicable taxes" in proposal.text


def test_audit_fee_calculation_uses_decimal_arithmetic_and_validates_inputs():
    estimate = calculate_audit_fee(
        planning_hours="5", fieldwork_hours="16", review_hours="4", reporting_hours="3",
        hourly_rate="250.25", direct_costs="300.10",
    )
    assert estimate["total_hours"] == 28
    assert estimate["professional_fee"] == 7007
    assert estimate["total_fee"] == Decimal("7307.10")
    with pytest.raises(ValueError):
        calculate_audit_fee(
            planning_hours="0", fieldwork_hours="0", review_hours="0", reporting_hours="0",
            hourly_rate="250", direct_costs="0",
        )


@pytest.mark.parametrize("extension", ["pdf", "docx", "xlsx", "csv", "txt"])
def test_upload_to_rendered_report(tmp_path, extension):
    model = RecordingModel()
    client, _, client_id, _ = make_client(tmp_path, model)
    response = client.post(audit_url(client, client_id, extension))
    assert response.status_code == 202, response.text
    generated_draft(client, response)
    messages, schema = model.calls[0]
    assert SOURCE in messages[1]["content"]
    assert "unrelated-name" not in messages[1]["content"]
    assert "procedures" in schema["required"]
    draft_page = client.get("/drafts")
    for label in ["Expected control condition", "Audit conclusion status", "Audit Evidence", "Procedure flow"]:
        assert label in draft_page.text


def test_audit_and_ingestion_errors(tmp_path):
    model = RecordingModel()
    client, _, client_id, other_id = make_client(tmp_path, model)
    for extension, content, status in [("exe", b"fake", 415), ("txt", b"  ", 422), ("pdf", b"broken", 422)]:
        response = upload(client, client_id, extension, content)
        assert response.status_code == status
        assert 'role="alert"' in response.text
    url = audit_url(client, client_id, "txt")
    assert client.post(url.replace(f"client_id={client_id}", f"client_id={other_id}")).status_code == 403
    assert not model.calls
    model.failure = "offline"
    failed = client.post(url)
    assert failed.status_code == 202
    offline_job = re.search(r'data-audit-job="(\d+)"', failed.text)
    assert offline_job
    offline_status = client.get(f"/audit-jobs/{offline_job[1]}")
    assert offline_status.json()["status"] == "failed"
    assert "Ollama" in offline_status.json()["error"]
    assert client.get(f"/audit-jobs/{offline_job[1]}").status_code == 200
    model.failure = "timeout"
    timed_out = client.post(url)
    timeout_job = re.search(r'data-audit-job="(\d+)"', timed_out.text)
    assert timeout_job
    timeout_status = client.get(f"/audit-jobs/{timeout_job[1]}")
    assert timeout_status.json()["status"] == "failed"
    assert "timed out" in timeout_status.json()["error"]
    model.failure = "ungrounded"
    ungrounded = client.post(url)
    ungrounded_job = re.search(r'data-audit-job="(\d+)"', ungrounded.text)
    assert ungrounded_job
    assert client.get(f"/audit-jobs/{ungrounded_job[1]}").json()["status"] == "failed"
    assert "incomplete or ungrounded" in client.get(f"/audit-jobs/{ungrounded_job[1]}").json()["error"]


def test_draft_register_opens_legacy_audit_reports_after_generation_limits_change(tmp_path):
    model = RecordingModel()
    browser, db_url, client_id, _ = make_client(tmp_path, model)
    result = browser.post(audit_url(browser, client_id, "txt"))
    _, draft_id = generated_draft(browser, result)
    factory = initialize_database(db_url)
    with factory.begin() as session:
        draft = session.get(Draft, draft_id)
        legacy = json.loads(draft.content)
        procedure = legacy["procedures"][0]
        procedure["identified_risk"] = "Prior version detail " + ("x" * 300)
        procedure["steps"] = ["step one", "step two", "step three", "step four"]
        legacy["procedures"] = [copy.deepcopy(procedure) for _ in range(3)]
        draft.content = json.dumps(legacy)
    register = browser.get("/drafts")
    assert register.status_code == 200, register.text
    assert f"Draft #{draft_id}" in register.text
    assert "Prior version detail" in register.text


def test_scanned_pdf_uses_ocr_and_explains_missing_ocr(tmp_path, monkeypatch):
    model = RecordingModel()
    client, _, client_id, _ = make_client(tmp_path, model)
    with pymupdf.open(stream=document_bytes("pdf")) as source, pymupdf.open() as scan:
        source_page = source[0]
        pixmap = source_page.get_pixmap()
        scan_page = scan.new_page()
        scan_page.insert_image(scan_page.rect, pixmap=pixmap)
        scanned = scan.tobytes(deflate=True)
        ocr_calls = []

        def simulated_ocr(page, **options):
            ocr_calls.append(page.number)
            text_page = source_page.get_textpage()
            text_page.parent = page
            return text_page

        def unavailable_ocr(page, **options):
            raise RuntimeError("OCR language data unavailable")

        monkeypatch.setattr(pymupdf.Page, "get_textpage_ocr", simulated_ocr)
        result = upload(client, client_id, "pdf", scanned)
        assert result.status_code == 200, result.text
        assert ocr_calls == [0]
        monkeypatch.setattr(pymupdf.Page, "get_textpage_ocr", unavailable_ocr)
        blocked = upload(client, client_id, "pdf", scanned)
        assert blocked.status_code == 422
        assert "requires OCR" in blocked.text


@pytest.mark.parametrize(("focus", "heading", "guidance"), [
    (None, "General information systems audit", None),
    ("hr", "HR systems and access audit", "joiner, mover and leaver records"),
    ("dbms", "Database management system (DBMS) audit", "backup and restore evidence"),
    ("sdlc", "Software development life cycle (SDLC) audit", "deployment approval"),
    ("purchases", "Purchases and payables audit", "goods receipt"),
    ("sales", "Sales and revenue audit", "subsequent credits and returns"),
])
def test_report_download_after_independent_approval(tmp_path, focus, heading, guidance):
    model = RecordingModel()
    client, db_url, client_id, other_id = make_client(tmp_path, model)
    url = audit_url(client, client_id, "txt")
    if focus is None:
        assert client.post(url, data={"audit_focus": "unsupported"}).status_code == 422
        assert not model.calls
    result = client.post(url, data={"audit_focus": focus} if focus else None)
    assert result.status_code == 202
    draft_url_fragment, draft_id = generated_draft(client, result)
    draft_page = client.get("/drafts")
    assert f"<h2>Preliminary {heading} report</h2>" in draft_page.text
    instructions = model.calls[0][0][0]["content"]
    if guidance:
        assert f'value="{focus}" selected' in result.text
        assert "Selected audit focus:" in instructions and guidance in instructions
    else:
        assert "Selected audit focus:" not in instructions
    if focus in {"dbms", "sdlc"}:
        allowed = model.calls[0][1]["$defs"]["AuditProcedure"]["properties"]["framework_alignment"]["enum"]
        assert allowed == (["", "DSS05", "BAI06", "DSS04"] if focus == "dbms" else
                           ["", "BAI02", "BAI03", "BAI06", "BAI07"])
        assert "Suggested COBIT 2019 objective" in draft_page.text
        model.failure = "bad_objective"
        rejected = client.post(url, data={"audit_focus": focus})
        rejected_job = re.search(r'data-audit-job="(\d+)"', rejected.text)
        assert rejected.status_code == 202 and rejected_job
        rejected_status = client.get(f"/audit-jobs/{rejected_job[1]}")
        assert rejected_status.json()["status"] == "failed"
        assert "incomplete or ungrounded" in rejected_status.json()["error"]
    if focus == "hr":
        allowed = model.calls[0][1]["$defs"]["AuditProcedure"]["properties"]["framework_alignment"]["enum"]
        assert allowed == ["", "APO07", "DSS05"]
        assert "HR systems and access audit" in client.get("/profile/manual/audit").text
    if focus in {"purchases", "sales"}:
        assert "Auditor assessment pending." in draft_page.text
        assert "Information to obtain" in draft_page.text
    draft_url = f"/drafts/{draft_id}"
    assert client.get(draft_url + "/export").status_code == 409
    assert client.post(draft_url + "/review").status_code == 403

    password = secrets.token_urlsafe()
    totp_secret = pyotp.random_base32()
    factory = initialize_database(db_url)
    with factory.begin() as session:
        reviewer = User(username="demo_reviewer", password_hash=hash_password(password),
                        totp_secret=totp_secret, role="partner")
        session.add(reviewer)
        session.flush()
        session.add(Engagement(user_id=reviewer.id, client_id=client_id, service_line="audit"))
    assert client.post(draft_url + "/submit", follow_redirects=False).status_code == 422
    with initialize_database(db_url)() as session:
        evidence_id = session.scalar(select(AuditDocument.id).where(
            AuditDocument.client_id == client_id, AuditDocument.service_line == "audit",
        ))
    with initialize_database(db_url).begin() as session:
        other_document = AuditDocument(
            client_id=other_id, service_line="audit", filename="other_scope.txt",
            classification="internal", storage_path="documents/2/audit/other.txt",
            content_hash="synthetic-other-scope-hash", ingestion_status="accepted",
        )
        session.add(other_document)
        second_document = AuditDocument(
            client_id=client_id, service_line="audit", filename="second_evidence.txt",
            classification="internal", storage_path="documents/1/audit/second.txt",
            content_hash="synthetic-second-evidence-hash", ingestion_status="accepted",
        )
        session.add(second_document)
        session.flush()
        other_evidence_id = other_document.id
        second_evidence_id = second_document.id
    program = PROGRAMS.get(focus)
    with initialize_database(db_url)() as session:
        report = AuditReport.model_validate_json(session.get(Draft, draft_id).content)
        procedure_count = len(report.procedures)
    for procedure_index in range(procedure_count):
        evaluation = {
            "procedure_index": procedure_index,
            "criterion_source": "Entity policy or procedure",
            "criterion_reference": "POL-AUDIT-01 version 2",
            "criterion_description": "The approved policy requires independent review by the next business day.",
            "population": "All synthetic records in the uploaded sample period",
            "period": "1 September through 30 September 2026",
            "selection_basis": "Full population of the supplied fictional sample; scope reconciled to the file.",
            "work_performed": "Compared the source records to the stated requirement and recorded the observed result.",
            "auditor_conclusion": "no_exception",
            "decision_rationale": "The referenced records support the requirement for the period tested.",
        }
        assert client.post(draft_url + "/audit-evaluation", data={
            **evaluation, "supporting_document_ids": str(other_evidence_id),
        }).status_code == 422
        if program:
            # Department decision standard: one document and no core evidence cannot support "no exception".
            assert client.post(draft_url + "/audit-evaluation", data={
                **evaluation, "supporting_document_ids": str(evidence_id),
            }).status_code == 422
            evaluation["evidence_obtained"] = [item.key for item in program.core_evidence]
        saved = client.post(draft_url + "/audit-evaluation", data={
            **evaluation,
            "supporting_document_ids": [str(evidence_id), str(second_evidence_id)],
        }, follow_redirects=False)
        assert saved.status_code == 303, saved.text
    if focus in {"purchases", "sales"}:
        assert "Auditor assessment recorded." in client.get("/drafts").text
    assert client.post(draft_url + "/submit", follow_redirects=False).status_code == 303
    client.post("/logout")
    login = client.post("/login", data={
        "username": "demo_reviewer", "password": password, "totp_code": pyotp.TOTP(totp_secret).now(),
    }, follow_redirects=False)
    assert login.status_code == 303
    approvals = client.get("/approvals")
    assert "Nimbus payroll" in approvals.text
    assert f"<h2>Preliminary {heading} report</h2>" in approvals.text
    assert client.post(f"{draft_url}/review", data={"version": 1}, follow_redirects=False).status_code == 303
    assert client.post(f"{draft_url}/approve", data={
        "version": 1, "comments": "Reviewed the criteria and evidence for the recorded procedures.",
    }, follow_redirects=False).status_code == 422
    assert client.post(f"{draft_url}/approve", data={
        "version": 1, "comments": "Reviewed the criteria and evidence for the recorded procedures.",
        "criteria_reviewed": "true",
    }, follow_redirects=False).status_code == 303
    report = client.get(draft_url + "/export")
    assert report.status_code == 200
    assert "attachment" in report.headers["Content-Disposition"]
    assert "Nimbus export and approval logs" in report.text
    assert f"<title>Reviewed {heading} report</title>" in report.text
    assert "No exception identified" in report.text
    if focus in {"dbms", "sdlc"}:
        assert "Suggested COBIT 2019 objective" in report.text
    if focus in {"purchases", "sales"}:
        assert "Auditor assessment recorded." in report.text
    assert "<summary>Procedure flow</summary>" not in report.text


@pytest.mark.skipif(not os.getenv("SAPS_TEST_LIVE_AUDIT"), reason="Requires a running local Ollama model")
def test_live_ollama_audit_workflow(tmp_path):
    client, _, client_id, _ = make_client(tmp_path)
    response = client.post(audit_url(client, client_id, "pdf"))
    assert response.status_code == 202, response.text
    _, draft_id = generated_draft(client, response)
    draft = client.get("/drafts")
    assert "Overall preliminary risk assessment" in draft.text
    assert "Nimbus" in draft.text.split('class="audit-report"', 1)[1].split("</article>", 1)[0]
