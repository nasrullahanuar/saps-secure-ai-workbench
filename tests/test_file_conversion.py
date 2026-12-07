"""Phase P5: Excel (.xlsx) and PDF uploads are converted to text, then scanned like any upload.

PASS criteria:
- An Excel purchase ledger gives exactly the same audit findings as the CSV version.
- A fake secret and NRIC-pattern number hidden in a hidden sheet are redacted before storage.
- Macro workbooks, "zip bomb" workbooks, PDFs with no text and corrupt files are refused and logged.
- A text PDF is stored as scanned text; the log records the source type and original-file hash, never content.
"""

import hashlib
import io
import json
from pathlib import Path
import secrets
import zipfile

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.database import initialize_database
from app.file_conversion import ConversionRejected, convert_upload
from app.ledger_checks import ledger_exceptions
from app.main import create_app
from app.models import AuditLog, Client, Engagement, User
from app.purchase_checks import purchase_exceptions
from scripts.make_demo_office_files import INVOICE_LINES, make_text_pdf, make_xlsx

DEMO = Path(__file__).parents[1] / "demo_uploads"
FAKE_SECRET = "api_key=FAKE-DEMO-ONLY-XLSX-0000"
FAKE_NRIC = "900101-01-1234"


def record_pass(name: str, message: str) -> None:
    evidence = Path(__file__).parents[1] / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / f"conversion_{name}.txt").write_text(f"PASS: {message}\n", encoding="utf-8")
    print(f"PASS: {message}")


@pytest.fixture
def lab(tmp_path):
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
    app = create_app(db_url, session_secret=secrets.token_urlsafe(48), data_dir=tmp_path)
    browser = TestClient(app)
    browser.post("/login", data={"username": "demo_audit", "password": password,
                                 "totp_code": pyotp.TOTP(totp_secret).now()})

    def upload(name: str, data: bytes):
        return browser.post("/documents/upload", data={"client_service": "1:audit"}, files={"file": (name, data)})

    def stored_text() -> str:
        return "".join(path.read_text(encoding="utf-8") for path in (tmp_path / "documents").rglob("*.*"))

    def last_log():
        with factory() as session:
            entry = session.scalars(select(AuditLog).order_by(AuditLog.id.desc())).first()
            return entry.event_type, json.loads(entry.metadata_json)

    return upload, stored_text, last_log, tmp_path


def test_excel_purchase_ledger_gives_the_same_findings_as_csv(tmp_path):
    workbook = make_xlsx(DEMO / "demo_purchase_audit.csv", tmp_path / "ledger.xlsx")
    text, suffix = convert_upload(".xlsx", workbook.read_bytes())
    original = (DEMO / "demo_purchase_audit.csv").read_text(encoding="utf-8")
    assert suffix == ".csv"
    assert [line for line, _ in purchase_exceptions(text)] == [line for line, _ in purchase_exceptions(original)]
    assert [line for line, _ in ledger_exceptions(text)] == [line for line, _ in ledger_exceptions(original)]
    record_pass("xlsx_findings", "an Excel purchase ledger converts to CSV and gives exactly the CSV findings")


def test_hidden_sheet_secrets_are_scanned_and_redacted(lab):
    upload, stored_text, last_log, tmp_path = lab
    workbook = make_xlsx(DEMO / "demo_purchase_audit.csv", tmp_path / "hidden.xlsx",
                         hidden_sheet_rows=[["note", FAKE_SECRET], ["id", FAKE_NRIC]])
    assert upload("hidden.xlsx", workbook.read_bytes()).status_code == 200
    stored = stored_text()
    assert "FAKE-DEMO-ONLY-XLSX-0000" not in stored and FAKE_NRIC not in stored
    assert "## Sheet: Hidden" in stored  # the hidden sheet was converted, so it was scanned
    event, metadata = last_log()
    assert event == "ingestion_redacted" and {"api_key", "mykad"} <= set(metadata["categories"])
    assert metadata["classification"] == "restricted"
    record_pass("hidden_sheet", "a fake secret and NRIC-pattern number in a hidden sheet are redacted before storage")


def test_macro_workbook_is_refused_and_logged(lab, tmp_path):
    upload, stored_text, last_log, _ = lab
    workbook = make_xlsx(DEMO / "demo_purchase_audit.csv", tmp_path / "macro.xlsx")
    with zipfile.ZipFile(workbook, "a") as archive:
        archive.writestr("xl/vbaProject.bin", b"synthetic macro placeholder")
    response = upload("macro.xlsx", workbook.read_bytes())
    assert response.status_code == 422 and "macros" in response.text
    assert last_log() == ("ingestion_blocked", {"client_id": 1, "service_line": "audit", "reason": "xlsx_contains_macros"})
    assert stored_text() == ""
    record_pass("macro", "a workbook containing a macro project is refused, logged and nothing is stored")


def test_zip_bomb_workbook_is_refused():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/worksheets/sheet1.xml", b"0" * (25 * 1024 * 1024))
    assert len(buffer.getvalue()) < 1024 * 1024  # small upload, huge when unpacked
    with pytest.raises(ConversionRejected) as rejected:
        convert_upload(".xlsx", buffer.getvalue())
    assert rejected.value.reason == "xlsx_too_large_unzipped"
    record_pass("zip_bomb", "a workbook under 1 MiB that expands to 25 MiB is refused before it is opened")


def test_text_pdf_is_stored_as_scanned_text_with_source_hash(lab, tmp_path):
    upload, stored_text, last_log, _ = lab
    pdf = make_text_pdf(INVOICE_LINES + [f"Director IC: {FAKE_NRIC}"], tmp_path / "invoice.pdf").read_bytes()
    assert upload("invoice.pdf", pdf).status_code == 200
    stored = stored_text()
    assert "Invoice total: MYR 1,250.40" in stored and FAKE_NRIC not in stored
    stored_files = list((tmp_path / "documents").rglob("*.*"))
    assert [path.suffix for path in stored_files] == [".txt"]  # the PDF bytes themselves are not kept
    event, metadata = last_log()
    assert event == "ingestion_redacted" and metadata["source_type"] == ".pdf"
    assert metadata["source_sha256"] == hashlib.sha256(pdf).hexdigest()
    assert "Invoice" not in json.dumps(metadata)  # metadata only, no content
    record_pass("pdf", "a text PDF is stored only as scanned text; the log keeps its type and SHA-256, not content")


def test_scanned_and_corrupt_files_are_refused(lab, tmp_path):
    upload, stored_text, last_log, _ = lab
    image_only = make_text_pdf([], tmp_path / "scan.pdf").read_bytes()
    cases = [("scan.pdf", image_only, "document_extraction_failed", 422),
             ("broken.pdf", b"%PDF-1.4 not really a pdf", "document_extraction_failed", 422),
             ("broken.xlsx", b"not a zip file", "invalid_xlsx", 422),
             ("tool.exe", b"MZ synthetic", "unsupported_file_type", 415)]
    for name, data, reason, status in cases:
        response = upload(name, data)
        assert response.status_code == status, name
        assert last_log()[1]["reason"] == reason
    assert stored_text() == ""
    record_pass("refused", "PDFs with no text, corrupt PDF/Excel files and other file types are refused and logged")


def test_windows_line_endings_keep_finding_line_numbers(lab):
    upload, stored_text, _, _ = lab
    unix = (DEMO / "demo_purchase_audit.csv").read_bytes().replace(b"\r\n", b"\n")
    windows = unix.replace(b"\n", b"\r\n")  # as saved by Excel on Windows
    assert upload("ledger.csv", windows).status_code == 200
    stored = stored_text()
    assert stored.splitlines() == unix.decode("utf-8").splitlines()  # no extra blank lines
    assert [line for line, _ in purchase_exceptions(stored)] == [line for line, _ in purchase_exceptions(unix.decode("utf-8"))]
    record_pass("crlf", "a CSV with Windows line endings is stored without extra blank lines, so finding line numbers match the file")
