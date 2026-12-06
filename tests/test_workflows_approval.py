"""T5: workflow outputs are cited drafts with independent approval and gated export."""

import json
from pathlib import Path
import secrets

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.database import initialize_database
from app.main import create_app
from app.models import ReportReviewVersion, ReportVersion
from app.models import Approval, AuditLog, Client, Document, Draft, DraftCitation, Engagement, User
from app.retrieval import SourceChunk
from app.workflow_policy import valid_cited_claim_lines


def save_evidence(name: str, text: str) -> None:
    evidence_dir = Path(__file__).parents[1] / "evidence"
    evidence_dir.mkdir(exist_ok=True)
    (evidence_dir / name).write_text(text + "\n", encoding="utf-8")


class FakeVectors:
    def __init__(self, document_id):
        self.document_id = document_id
        self.source_text = "Synthetic ledger entry dated 2026-10-10 for MYR 10000.00."
        self.calls = []

    def document_hash_matches(self, *args):
        self.calls.append("hash")
        return True

    def remove_document(self, *args):
        self.calls.append("remove")

    def upsert_chunks(self, *args):
        self.calls.append("upsert")

    def search(self, client_id, service_line, embedding, limit=5):
        self.calls.append(("search", client_id, service_line))
        return [{
            "text": self.source_text,
            "metadata": {
                "client_id": client_id, "service_line": service_line,
                "document_id": self.document_id, "chunk_index": 0,
                "filename": "synthetic_ledger.csv", "classification": "internal",
            },
            "distance": 0.1,
        }]


class FakeOllama:
    def __init__(self):
        self.response = ""
        self.calls = []

    def embed(self, texts):
        self.calls.append("embed")
        return [[0.2, 0.3] for _ in texts]

    def chat(self, messages, references):
        self.calls.append("chat")
        return self.response


def make_demo(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'workflow.db').as_posix()}"
    factory = initialize_database(db_url)
    credentials = {}
    totp_secrets = {}
    with factory.begin() as session:
        client = Client(name="Client A (Fictional)", synthetic_code="SYNTH-A")
        session.add(client)
        session.flush()
        for username, role in (("demo_audit", "audit_staff"), ("demo_partner", "partner"),
                               ("demo_accounting", "accounting_staff"), ("demo_cosec", "cosec_staff")):
            password = secrets.token_urlsafe(24)
            totp_secret = pyotp.random_base32()
            user = User(username=username, password_hash=hash_password(password),
                        totp_secret=totp_secret, role=role)
            session.add(user)
            session.flush()
            credentials[username] = (password, user.id)
            totp_secrets[username] = totp_secret
            # Include legacy mismatched assignments to prove that role checks are independent.
            session.add(Engagement(user_id=user.id, client_id=client.id, service_line="audit"))
            if role == "cosec_staff":
                session.add(Engagement(user_id=user.id, client_id=client.id, service_line="accounting"))
        document = Document(
            client_id=client.id, service_line="audit", filename="synthetic_ledger.csv",
            classification="internal", storage_path="documents/1/audit/ledger.csv",
            content_hash="synthetic-content-hash", ingestion_status="accepted",
        )
        session.add(document)
        session.flush()
        document_id, client_id = document.id, client.id
    model = FakeOllama()
    model.response = f"- Synthetic audit risk note supported by the ledger [D{document_id}:C0]"
    vectors = FakeVectors(document_id)
    app = create_app(
        db_url, session_secret=secrets.token_urlsafe(48), data_dir=tmp_path / "data",
        ollama_client=model, vector_store=vectors,
    )
    return factory, credentials, totp_secrets, client_id, document_id, model, vectors, app


def login(browser, username, credentials, totp_secrets):
    password, _user_id = credentials[username]
    response = browser.post("/login", data={
        "username": username, "password": password,
        "totp_code": pyotp.TOTP(totp_secrets[username]).now(),
    }, follow_redirects=False)
    assert response.status_code == 303


def test_t5_cited_workflow_draft_requires_independent_review_and_approval(tmp_path):
    factory, credentials, totp_secrets, client_id, document_id, model, vectors, app = make_demo(tmp_path)
    preparer = TestClient(app)
    login(preparer, "demo_audit", credentials, totp_secrets)
    assert preparer.get("/workflows").status_code == 200

    generated = preparer.post("/workflows/generate", data={"client_service": f"{client_id}:audit"})
    assert generated.status_code == 200
    assert "AI-generated draft - not audit evidence / not an approved entry / not a filed document" in generated.text
    assert "Saved as Draft #1" in generated.text
    assert vectors.calls[-1] == ("search", client_id, "audit")
    assert "remove" not in vectors.calls and "upsert" not in vectors.calls

    with factory() as session:
        draft = session.scalar(select(Draft))
        assert draft is not None and draft.status == "draft"
        assert draft.prepared_by == credentials["demo_audit"][1]
        citations = session.scalars(select(DraftCitation).where(DraftCitation.draft_id == draft.id)).all()
        assert len(citations) == 1 and citations[0].document_id == document_id
        draft_id = draft.id
    assert preparer.get("/drafts").status_code == 200

    report = f"/drafts/{draft_id}"
    partner = TestClient(app)
    login(partner, "demo_partner", credentials, totp_secrets)
    assert preparer.get("/approvals").status_code == 403
    assert f"Report #{draft_id}" not in partner.get("/approvals").text
    assert partner.post(report + "/review", data={"version": 1}).status_code == 409
    assert partner.post(report + "/submit").status_code == 403

    assert preparer.post(report + "/submit", follow_redirects=False).status_code == 303
    assert preparer.post(report + "/submit").status_code == 409
    assert f"Report #{draft_id}" in partner.get("/approvals").text
    assert partner.post(report + "/approve", data={"version": 1}).status_code == 409
    assert partner.post(report + "/review", data={"version": 1}, follow_redirects=False).status_code == 303
    assert preparer.post(report + "/approve", data={"version": 1}).status_code == 403
    assert partner.post(report + "/reject", data={"version": 1, "comments": " "}).status_code == 422
    assert partner.get(report + "/export").status_code == 409
    assert partner.post(report + "/reject", data={
        "version": 1, "comments": "Clarify the ledger observation.",
    }, follow_redirects=False).status_code == 303
    assert "Clarify the ledger observation." in preparer.get("/drafts").text
    assert preparer.post(report + "/submit").status_code == 409
    assert preparer.post(report + "/revise", data={"content": "Claim without a citation"}).status_code == 422

    revised = f"- Revised synthetic ledger observation [D{document_id}:C0]"
    assert preparer.post(report + "/revise", data={"content": revised}, follow_redirects=False).status_code == 303
    assert preparer.post(report + "/submit", follow_redirects=False).status_code == 303
    assert partner.post(report + "/review", data={"version": 2}, follow_redirects=False).status_code == 303
    assert partner.post(report + "/approve", data={"version": 1}).status_code == 409
    assert partner.post(report + "/approve", data={
        "version": 2, "comments": "Approved for the demo.",
    }, follow_redirects=False).status_code == 303
    exported = partner.get(report + "/export")
    assert exported.status_code == 200
    assert revised in exported.text and model.response not in exported.text
    assert preparer.get(report + "/export").status_code == 200

    with factory() as session:
        assert session.get(Draft, draft_id).status == "approved"
        versions = session.scalars(select(ReportVersion).where(ReportVersion.draft_id == draft_id)
                                   .order_by(ReportVersion.number)).all()
        assert [version.content for version in versions] == [model.response, revised]
        assert all(version.citations[0]["document_id"] == document_id for version in versions)
        decisions = session.execute(
            select(Approval.decision, ReportVersion.number)
            .join(ReportReviewVersion, ReportReviewVersion.approval_id == Approval.id)
            .join(ReportVersion, ReportVersion.id == ReportReviewVersion.version_id)
            .where(Approval.draft_id == draft_id).order_by(Approval.id)
        ).all()
        assert decisions == [("under_review", 1), ("rejected", 1), ("under_review", 2), ("approved", 2)]
        assert session.scalar(select(AuditLog).where(AuditLog.event_type == "draft_exported")) is not None
    save_evidence(
        "workflow_t5_approval.txt",
        "PASS: staff submission, independent partner review, comments on rejection, "
        "preparer revision, version-specific partner approval, and approved-only release.",
    )
    print("PASS: T5 citations, independent approval states, and approved-only export are enforced")


def test_role_denials_apply_before_document_retrieval_or_generation(tmp_path):
    factory, credentials, totp_secrets, client_id, document_id, model, vectors, app = make_demo(tmp_path)
    partner = TestClient(app)
    accounting = TestClient(app)
    cosec = TestClient(app)
    login(partner, "demo_partner", credentials, totp_secrets)
    login(accounting, "demo_accounting", credentials, totp_secrets)
    login(cosec, "demo_cosec", credentials, totp_secrets)

    audit_url = f"/documents/{document_id}/audit?client_id={client_id}&service_line=audit"
    assert partner.post(audit_url).status_code == 403
    assert partner.get("/workflows").status_code == 403
    assert partner.get("/documents/upload").status_code == 403
    assert partner.get(audit_url.replace("/audit?", "?")).status_code == 403
    assert accounting.post(audit_url).status_code == 403
    assert accounting.post("/workflows/generate", data={"client_service": f"{client_id}:audit"}).status_code == 403
    assert cosec.post("/workflows/generate", data={"client_service": f"{client_id}:accounting"}).status_code == 403
    assert not model.calls
    assert not vectors.calls
    with factory() as session:
        denied = session.scalars(select(AuditLog).where(
            AuditLog.event_type.in_(("access_denied", "retrieval_denied")),
        )).all()
        assert len(denied) == 7


def test_department_pages_and_structured_accounting_workflow(tmp_path):
    factory, credentials, totp_secrets, client_id, _document_id, model, vectors, app = make_demo(tmp_path)
    with factory.begin() as session:
        session.add(Engagement(
            user_id=credentials["demo_accounting"][1], client_id=client_id, service_line="accounting",
        ))
    accounting, cosec = TestClient(app), TestClient(app)
    login(accounting, "demo_accounting", credentials, totp_secrets)
    login(cosec, "demo_cosec", credentials, totp_secrets)
    assert "Accounting Documents" in accounting.get("/dashboard").text
    assert "System Audit AI" not in accounting.get("/dashboard").text
    assert accounting.get("/ai/audit").status_code == 403
    assert cosec.get("/ai/accounting").status_code == 403
    assert cosec.post("/ai/accounting/generate", data={"client_service": f"{client_id}:accounting"}).status_code == 403

    accounting_page = accounting.get("/ai/accounting")
    assert accounting_page.status_code == 200
    assert "Accounting AI" in accounting_page.text and "Run structured checks" in accounting_page.text
    scope = {"client_service": f"{client_id}:accounting"}
    invoice_content = (
        "supplier,invoice_number,currency,invoice_total\n"
        "Example Stationery,INV-A,MYR,100.00\n"
        "Example Stationery,INV-A,MYR,100.00\n"
        "Example Stationery,INV-B,MYR,250.00\n"
    )
    ledger_content = (
        "supplier,invoice_number,currency,posted_amount\n"
        "Example Stationery,INV-A,MYR,100.00\n"
        "Example Stationery,INV-B,MYR,240.00\n"
        "Example Stationery,INV-C,MYR,80.00\n"
    )
    for name, content in (("invoices.csv", invoice_content), ("ledger.csv", ledger_content)):
        response = accounting.post("/documents/upload", data=scope, files={"file": (name, content.encode())})
        assert response.status_code == 200
    generated = accounting.post("/ai/accounting/generate", data={**scope, "task": "reconcile"})
    assert generated.status_code == 200, generated.text
    assert "Possible duplicate invoice" in generated.text
    assert "Difference (invoice minus ledger): 10.00" in generated.text
    assert "Unmatched ledger entry" in generated.text
    assert model.calls == vectors.calls == []
    with factory() as session:
        draft = session.scalar(select(Draft).where(Draft.draft_type == "accounting_reconciliation"))
        assert len(session.scalars(select(DraftCitation).where(DraftCitation.draft_id == draft.id)).all()) == 6


def test_accounting_journal_accepts_only_balanced_cited_proposals(tmp_path):
    factory, credentials, totp_secrets, client_id, _document_id, model, vectors, app = make_demo(tmp_path)
    with factory.begin() as session:
        session.add(Engagement(
            user_id=credentials["demo_accounting"][1], client_id=client_id, service_line="accounting",
        ))
    browser = TestClient(app)
    login(browser, "demo_accounting", credentials, totp_secrets)
    scope = {"client_service": f"{client_id}:accounting"}
    assert browser.post("/documents/upload", data=scope, files={
        "file": ("invoice.txt", b"Fictional office stationery invoice total MYR 120.00"),
    }).status_code == 200
    with factory() as session:
        vectors.document_id = session.scalar(select(Document.id).where(Document.service_line == "accounting"))
    reference = f"D{vectors.document_id}:C0"
    model.structured_general_chat = lambda _messages, _schema: json.dumps({
        "transactions": [{"text": "Fictional office stationery invoice total MYR 120.00", "references": [reference]},
                         {"text": "Unsupported fee", "references": ["D99:C0"]}],
        "possible_duplicates": [],
        "journal_proposals": [
            {"currency": "MYR", "references": [reference], "lines": [
                {"account": "Office stationery", "side": "debit", "amount": "120.00"},
                {"account": "Accounts payable", "side": "credit", "amount": "120.00"},
            ]},
            {"currency": "MYR", "references": [reference], "lines": [
                {"account": "Unbalanced fee", "side": "debit", "amount": "121.00"},
                {"account": "Accounts payable", "side": "credit", "amount": "120.00"},
            ]},
        ],
        "verification": [],
    })
    generated = browser.post("/ai/accounting/generate", data=scope)
    assert generated.status_code == 200, generated.text
    assert "Proposed debit: Office stationery MYR 120.00" in generated.text
    assert "Proposed credit: Accounts payable MYR 120.00" in generated.text
    assert "unposted" in generated.text
    assert "Unsupported fee" not in generated.text and "Unbalanced fee" not in generated.text


def test_compliance_workflow_quotes_source_dates_and_filters_invented_deadlines(tmp_path):
    factory, credentials, totp_secrets, client_id, _document_id, model, vectors, app = make_demo(tmp_path)
    with factory.begin() as session:
        session.add(Engagement(user_id=credentials["demo_cosec"][1], client_id=client_id, service_line="cosec"))
    browser = TestClient(app)
    login(browser, "demo_cosec", credentials, totp_secrets)
    assert "Corporate Documents" in browser.get("/dashboard").text
    scope = {"client_service": f"{client_id}:cosec"}
    source = "Meeting date: 2026-09-15.\nTraining reminder date: 2026-11-30."
    assert browser.post("/documents/upload", data=scope, files={"file": ("minutes.txt", source.encode())}).status_code == 200
    with factory() as session:
        vectors.document_id = session.scalar(select(Document.id).where(Document.service_line == "cosec"))
    vectors.source_text = source
    reference = f"[D{vectors.document_id}:C0]"
    model.response = (
        f"- Proposed resolution: Approve the proposed training budget for review. {reference}\n"
        f"- Verify: Does the record establish who approved the resolution? {reference}\n"
        f"- Verify: Does the statutory filing deadline fall on 2099-01-01? {reference}"
    )
    generated = browser.post("/ai/compliance/generate", data=scope)
    assert generated.status_code == 200, generated.text
    assert "Draft board resolution" in generated.text
    assert "Training reminder date: 2026-11-30." in generated.text
    assert "Checklist for professional verification" in generated.text
    assert "Does the record establish who approved the resolution?" in generated.text
    assert "2099-01-01" not in generated.text


def test_each_workflow_claim_line_requires_a_returned_source_citation():
    source = SourceChunk("D4:C0", 4, "synthetic.txt", "Synthetic source", "internal", False)
    assert valid_cited_claim_lines("- Supported synthetic claim [D4:C0]", (source,))
    assert not valid_cited_claim_lines("- Unsupported synthetic claim", (source,))
    assert not valid_cited_claim_lines("- Forged citation [D99:C8]", (source,))
    print("PASS: every saved factual claim line must cite a chunk actually returned by retrieval")


def test_independence_review_blocks_conflicting_assignment_until_partner_clears(tmp_path):
    factory, credentials, totp_secrets, client_id, _doc, _model, _vectors, app = make_demo(tmp_path)
    partner = TestClient(app)
    login(partner, "demo_partner", credentials, totp_secrets)
    assert partner.get("/admin/engagements").status_code == 200
    accounting_user_id = credentials["demo_accounting"][1]
    denied = partner.post("/admin/engagements/assign", data={
        "user_id": accounting_user_id, "client_id": client_id, "service_line": "accounting",
    })
    assert denied.status_code == 409
    review = partner.post("/admin/engagements/independence-review", data={
        "client_id": client_id, "decision": "cleared",
        "review_text": "Synthetic independence review completed before assignment.",
    }, follow_redirects=False)
    assert review.status_code == 303
    assigned = partner.post("/admin/engagements/assign", data={
        "user_id": accounting_user_id, "client_id": client_id, "service_line": "accounting",
    }, follow_redirects=False)
    assert assigned.status_code == 303
    with factory() as session:
        assert session.scalar(select(Engagement.id).where(
            Engagement.user_id == accounting_user_id, Engagement.client_id == client_id,
            Engagement.service_line == "accounting",
        )) is not None
        assert session.scalar(select(AuditLog).where(
            AuditLog.event_type == "independence_assignment_blocked",
        )) is not None
        assert session.scalar(select(AuditLog).where(
            AuditLog.event_type == "independence_review_recorded",
        )) is not None
    save_evidence(
        "workflow_independence.txt",
        "PASS: conflicting audit/non-audit assignment blocked before partner review; partner clearance recorded; assignment then allowed",
    )
    print("PASS: conflicting assignments require a documented partner independence review")
