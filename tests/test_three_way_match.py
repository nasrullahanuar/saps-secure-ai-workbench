"""Phase P2: three-way match of synthetic purchase orders, goods received notes and supplier invoices.

PASS criteria:
- Each mismatch type flags exactly the planted synthetic line, and matching lines stay clean.
- The match does not run unless all three document types are present (no misleading results).
- The privacy scanner leaves the demo files unchanged, so findings survive ingestion.
- The audit workflow saves the mismatches as a DRAFT with a citation to the flagged row.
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
from app.scanner import scan_text
from app.three_way_match import three_way_exceptions

DEMO = Path(__file__).parents[1] / "demo_uploads"
FILES = {
    1: DEMO / "demo_match_1_purchase_orders.csv",
    2: DEMO / "demo_match_2_goods_received.csv",
    3: DEMO / "demo_match_3_supplier_invoices.csv",
}
PO, GRN, INVOICE = 1, 2, 3


def record_pass(name: str, message: str) -> None:
    evidence = Path(__file__).parents[1] / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / f"three_way_{name}.txt").write_text(f"PASS: {message}\n", encoding="utf-8")
    print(f"PASS: {message}")


def demo_texts() -> dict[int, str]:
    return {document_id: path.read_text(encoding="utf-8") for document_id, path in FILES.items()}


def note(findings, document_id: int, line: int) -> str:
    return " | ".join(text for doc, found_line, text in findings if (doc, found_line) == (document_id, line))


def test_three_way_match_flags_exactly_the_planted_mismatches():
    findings = three_way_exceptions(demo_texts())
    assert [(doc, line) for doc, line, _ in findings] == [
        (GRN, 5), (INVOICE, 3), (INVOICE, 4), (INVOICE, 5), (INVOICE, 6),
    ]
    assert "total received 60 exceeds ordered quantity 50 (D1 line 6), over-delivery" in note(findings, GRN, 5)
    assert "total invoiced 10 exceeds quantity received 8 (D2 line 3)" in note(findings, INVOICE, 3)
    assert "MYR 3,450.00 differs from purchase order price MYR 3,200.00 (D1 line 4), +7.81%" in note(findings, INVOICE, 4)
    assert "no goods received note" in note(findings, INVOICE, 5)
    assert "no matching purchase order line" in note(findings, INVOICE, 6)
    # Fully matched lines stay clean: paper (line 2) and cables invoiced within the quantity received (line 7).
    assert note(findings, INVOICE, 2) == "" and note(findings, INVOICE, 7) == ""
    record_pass("rules", "over-delivery, over-billing, price difference, missing GRN and missing PO "
                         "each flag exactly the planted line; matched lines stay clean")


def test_small_price_differences_within_tolerance_are_accepted():
    texts = demo_texts()
    texts[INVOICE] = texts[INVOICE].replace("ES-INV-501,PO-2026-101,ITEM-PAPER,2026-10-07,100,12.50",
                                            "ES-INV-501,PO-2026-101,ITEM-PAPER,2026-10-07,100,12.60")
    assert note(three_way_exceptions(texts), INVOICE, 2) == ""  # 0.8% is within the 1% tolerance
    record_pass("tolerance", "a 0.8% price difference is within the 1% tolerance and is not flagged")


def test_match_does_not_run_without_all_three_document_types():
    texts = demo_texts()
    for missing in FILES:
        partial = {doc: text for doc, text in texts.items() if doc != missing}
        assert three_way_exceptions(partial) == []
    record_pass("requires_all", "with any one document type missing, the match reports nothing instead of false mismatches")


def test_notes_do_not_repeat_names_or_codes_from_the_files():
    notes = " ".join(text for _, _, text in three_way_exceptions(demo_texts()))
    for name in ("Sdn Bhd", "ITEM-", "PO-2026", "GRN-2026", "INV-"):
        assert name not in notes
    record_pass("no_free_text", "notes cite document and line numbers only, not supplier names or document codes")


def test_scanner_leaves_demo_match_files_unchanged():
    for text in demo_texts().values():
        result = scan_text(text)
        assert result.findings == () and result.redacted_text == text
    record_pass("scanner", "the privacy scanner does not redact any value in the three synthetic match files")


class StubVectors:
    def document_hash_matches(self, *args):
        return True

    def search(self, client_id, service_line, embedding, limit=5):
        return [{"text": "Synthetic purchase order", "metadata": {"document_id": 1, "chunk_index": 0}}]


class StubOllama:
    def embed(self, texts):
        return [[0.1, 0.2] for _ in texts]

    def chat(self, messages, references):
        return f"- Synthetic model note [{references[0]}]"


def test_audit_workflow_draft_includes_cited_three_way_findings(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'lab.db').as_posix()}"
    factory = initialize_database(db_url)
    password, totp_secret = secrets.token_urlsafe(24), pyotp.random_base32()
    with factory.begin() as session:
        client = Client(name="Client A (Fictional)", synthetic_code="SYNTH-A")
        user = User(username="demo_audit", password_hash=hash_password(password),
                    totp_secret=totp_secret, role="audit_staff")
        session.add_all([client, user])
        session.flush()
        session.add(Engagement(user_id=user.id, client_id=client.id, service_line="audit"))
        for document_id, path in FILES.items():
            stored = tmp_path / "documents" / "1" / "audit" / path.name
            stored.parent.mkdir(parents=True, exist_ok=True)
            stored.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
            session.add(Document(
                id=document_id, client_id=client.id, service_line="audit", filename=path.name,
                classification="internal", storage_path=f"documents/1/audit/{path.name}",
                content_hash=f"synthetic-hash-{document_id}", ingestion_status="accepted",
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
    content = draft.content
    assert re.search(r"Goods received line 5: .*over-delivery \[D2:C\d+\]", content)
    assert re.search(r"Supplier invoice line 4: unit price .* \[D3:C\d+\]", content)
    assert "no goods received note" in content and "no matching purchase order line" in content
    record_pass("workflow", "the audit workflow saves three-way mismatches as a DRAFT citing the flagged document row")
