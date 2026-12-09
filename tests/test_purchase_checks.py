"""Phase P1: purchase (procure-to-pay) control checks on a synthetic purchase ledger.

PASS criteria:
- Each purchase rule flags exactly the planted synthetic rows, and clean rows stay clean.
- The privacy scanner does not alter the demo purchase file, so findings survive ingestion.
- The audit workflow draft contains the purchase findings with source citations.
"""

from pathlib import Path
import re
import secrets

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.database import initialize_database
from app.main import create_app
from app.models import Client, Document, Draft, Engagement, User
from app.purchase_checks import purchase_exceptions
from app.scanner import scan_text

DEMO_FILE = Path(__file__).parents[1] / "demo_uploads" / "demo_purchase_audit.csv"


def record_pass(name: str, message: str) -> None:
    evidence = Path(__file__).parents[1] / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / f"purchase_{name}.txt").write_text(f"PASS: {message}\n", encoding="utf-8")
    print(f"PASS: {message}")


def notes_for(findings: list[tuple[int, str]], line: int) -> str:
    return " | ".join(note for found_line, note in findings if found_line == line)


def test_purchase_rules_flag_exactly_the_planted_rows():
    findings = purchase_exceptions(DEMO_FILE.read_text(encoding="utf-8"))
    assert [line for line, _ in findings] == [3, 4, 5, 6, 7, 7, 8, 9]
    for line in (3, 4, 5):
        assert "possible split purchase, lines 3, 4, 5" in notes_for(findings, line)
        assert "MYR 13,450.00" in notes_for(findings, line)
    assert "segregation of duties" in notes_for(findings, 6)
    assert "no purchase order" in notes_for(findings, 7) and "no approver" in notes_for(findings, 7)
    assert "after the invoice" in notes_for(findings, 8)
    assert "same supplier invoice number as line 2" in notes_for(findings, 9)
    # Line 2 (normal) and line 11 (above limit but properly approved) are clean.
    assert notes_for(findings, 2) == "" and notes_for(findings, 11) == ""
    record_pass("rules", "split purchase, self-approval, missing PO/approver, late PO and "
                         "duplicate supplier invoice each flag exactly the planted rows")


def test_purchase_notes_do_not_repeat_names_from_the_file():
    text = DEMO_FILE.read_text(encoding="utf-8")
    notes = " ".join(note for _, note in purchase_exceptions(text))
    for name in ("Sdn Bhd", "staff.", "manager.", "ES-INV", "PO-2026"):
        assert name not in notes
    record_pass("no_free_text", "finding notes cite line numbers only and repeat no supplier, staff or document names")


def test_purchase_rules_skip_files_without_purchase_columns():
    assert purchase_exceptions("date,description,amount_myr\n2026-10-10,Entry,5000.00\n") == []
    # Approver column absent: approval checks do not run, so nothing is flagged.
    minimal = "invoice_date,supplier,amount_myr\n2026-10-05,Example (SYNTHETIC),100.00\n"
    assert purchase_exceptions(minimal) == []
    record_pass("skip", "general ledgers and files without approval columns are not falsely flagged")


def test_scanner_leaves_demo_purchase_file_unchanged():
    text = DEMO_FILE.read_text(encoding="utf-8")
    result = scan_text(text)
    assert result.findings == () and result.redacted_text == text
    record_pass("scanner", "the privacy scanner does not redact any value in the synthetic purchase file")


class StubVectors:
    def document_hash_matches(self, *args):
        return True

    def search(self, client_id, service_line, embedding, limit=5):
        return [{"text": "Synthetic purchase ledger", "metadata": {"document_id": 1, "chunk_index": 0}}]


class StubOllama:
    def embed(self, texts):
        return [[0.1, 0.2] for _ in texts]

    def chat(self, messages, references):
        return f"- Synthetic model note [{references[0]}]"


def test_audit_workflow_draft_includes_cited_purchase_findings(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'lab.db').as_posix()}"
    factory = initialize_database(db_url)
    password, totp_secret = secrets.token_urlsafe(24), pyotp.random_base32()
    stored = tmp_path / "documents" / "1" / "audit" / "purchases.csv"
    stored.parent.mkdir(parents=True)
    stored.write_text(DEMO_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    with factory.begin() as session:
        client = Client(name="Client A (Fictional)", synthetic_code="SYNTH-A")
        user = User(username="demo_audit", password_hash=hash_password(password),
                    totp_secret=totp_secret, role="audit_staff")
        session.add_all([client, user])
        session.flush()
        session.add(Engagement(user_id=user.id, client_id=client.id, service_line="audit"))
        session.add(Document(
            client_id=client.id, service_line="audit", filename="purchases.csv", classification="internal",
            storage_path="documents/1/audit/purchases.csv", content_hash="synthetic-hash", ingestion_status="accepted",
        ))
    app = create_app(db_url, session_secret=secrets.token_urlsafe(48), data_dir=tmp_path,
                     ollama_client=StubOllama(), vector_store=StubVectors())
    browser = TestClient(app)
    browser.post("/login", data={"username": "demo_audit", "password": password,
                                 "totp_code": pyotp.TOTP(totp_secret).now()})

    assert browser.post("/workflows/generate", data={"client_service": "1:audit"}).status_code == 200
    with factory() as session:
        draft = session.scalar(select(Draft))
    assert draft.status == "draft"
    assert "possible split purchase" in draft.content and "segregation of duties" in draft.content
    assert "possible double payment" in draft.content and "weekend posting" in draft.content
    rule_lines = [line for line in draft.content.splitlines() if line.startswith("- Line ")]
    # The file spans more than one chunk, so each finding cites whichever chunk holds its row.
    assert rule_lines and all(re.search(r"\[D1:C\d+\]$", line) for line in rule_lines)
    record_pass("workflow", "the audit workflow saves purchase findings as a cited DRAFT alongside ledger rules")
