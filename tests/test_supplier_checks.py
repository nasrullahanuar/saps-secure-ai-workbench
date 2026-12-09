"""Phase P3: supplier master checks with keyed fingerprints for bank account numbers.

PASS criteria:
- Each supplier rule flags exactly the planted synthetic rows; clean suppliers stay clean.
- Raw bank account numbers never reach storage; equal numbers give equal tokens, and
  the token depends on the secret key.
- Without a key, redacted values are never compared, so no false "same bank account" finding.
- Through the real upload page, the audit workflow drafts cited supplier findings.
- setup_env adds the new key to an existing .env without changing existing values.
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
from app.models import Client, Draft, Engagement, User
from app.scanner import NUMBER_TOKEN, scan_text
from app.supplier_checks import supplier_master_exceptions
from scripts.setup_env import create_env

DEMO = Path(__file__).parents[1] / "demo_uploads"
SUPPLIERS = (DEMO / "demo_supplier_master.csv").read_text(encoding="utf-8")
EMPLOYEES = (DEMO / "demo_employee_master.csv").read_text(encoding="utf-8")
KEY = b"synthetic-test-fingerprint-key"


def record_pass(name: str, message: str) -> None:
    evidence = Path(__file__).parents[1] / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / f"supplier_{name}.txt").write_text(f"PASS: {message}\n", encoding="utf-8")
    print(f"PASS: {message}")


def scanned(key: bytes | None = KEY) -> dict[int, str]:
    """The two demo files as they are stored after the upload scan."""
    return {1: scan_text(SUPPLIERS, key).redacted_text, 2: scan_text(EMPLOYEES, key).redacted_text}


def notes(findings, line: int) -> str:
    return " | ".join(text for doc, found_line, text in findings if (doc, found_line) == (1, line))


def test_supplier_rules_flag_exactly_the_planted_rows():
    findings = supplier_master_exceptions(scanned())
    assert [line for _, line, _ in findings] == [4, 4, 4, 6, 6, 6, 6, 7]
    assert "no SSM registration number" in notes(findings, 4)
    assert "created and approved by the same user" in notes(findings, 4)
    assert "bank account matches employee record (D2 line 4)" in notes(findings, 4)
    for text in ("same supplier name as line 5", "same SSM registration number as line 5",
                 "same bank account as supplier line 5", "set-up not approved"):
        assert text in notes(findings, 6)
    assert "address matches employee record (D2 line 3)" in notes(findings, 7)
    assert notes(findings, 2) == notes(findings, 3) == notes(findings, 5) == ""
    record_pass("rules", "missing SSM, duplicate supplier, shared bank account, self-approved set-up and "
                         "employee bank/address matches each flag exactly the planted rows")


def test_bank_numbers_are_fingerprinted_not_stored():
    stored = scanned()
    for number in ("800100200301", "800100200399", "900100200401"):
        assert number not in stored[1] and number not in stored[2]
    tokens = NUMBER_TOKEN.findall(stored[1])
    assert len(tokens) == 6 and tokens[3] == tokens[4]  # SUP-004 and SUP-005 share one account
    other_key = NUMBER_TOKEN.findall(scan_text(SUPPLIERS, b"a-different-key").redacted_text)
    assert other_key[0] != tokens[0]
    # Scanning stored text again finds nothing: tokens never look like numbers.
    assert scan_text(stored[1]).findings == ()
    record_pass("fingerprint", "raw bank numbers never reach storage; equal numbers share a keyed token "
                               "that changes with the key and is not re-flagged by the scanner")


def test_without_a_key_redacted_values_are_never_compared():
    findings = supplier_master_exceptions(scanned(key=None))
    text = " ".join(note for _, _, note in findings)
    assert "bank account" not in text
    assert "no SSM registration number" in text and "address matches employee" in text
    record_pass("no_key", "without a fingerprint key, no bank comparison runs; other checks still do")


def test_notes_do_not_repeat_names_or_codes_from_the_files():
    text = " ".join(note for _, _, note in supplier_master_exceptions(scanned()))
    for name in ("Sdn Bhd", "SUP-", "Jalan", "staff.", "REDACTED", "E-00"):
        assert name not in text
    record_pass("no_free_text", "notes cite line numbers only, not names, addresses, codes or tokens")


class StubVectors:
    def document_hash_matches(self, *args):
        return True

    def search(self, client_id, service_line, embedding, limit=5):
        return [{"text": "Synthetic supplier master", "metadata": {"document_id": 1, "chunk_index": 0}}]


class StubOllama:
    def embed(self, texts):
        return [[0.1, 0.2] for _ in texts]

    def chat(self, messages, references):
        return f"- Synthetic model note [{references[0]}]"


def test_upload_then_audit_workflow_drafts_cited_supplier_findings(tmp_path):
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
    app = create_app(db_url, session_secret=secrets.token_urlsafe(48), data_dir=tmp_path,
                     ollama_client=StubOllama(), vector_store=StubVectors(),
                     fingerprint_key="synthetic-test-fingerprint-key")
    browser = TestClient(app)
    browser.post("/login", data={"username": "demo_audit", "password": password,
                                 "totp_code": pyotp.TOTP(totp_secret).now()})
    for name, text in (("suppliers.csv", SUPPLIERS), ("employees.csv", EMPLOYEES)):
        upload = browser.post("/documents/upload", data={"client_service": "1:audit"},
                              files={"file": (name, text, "text/csv")})
        assert upload.status_code == 200
    stored = "".join(path.read_text(encoding="utf-8") for path in (tmp_path / "documents").rglob("*.csv"))
    assert "800100200399" not in stored and "[REDACTED-NUM-" in stored

    assert browser.post("/workflows/generate", data={"client_service": "1:audit"}).status_code == 200
    with factory() as session:
        draft = session.scalar(select(Draft))
    assert draft.status == "draft"
    assert re.search(r"Supplier line 4: bank account matches employee record \(D2 line 4\).* \[D1:C\d+\]", draft.content)
    assert "same supplier name as line 5" in draft.content
    assert "800100200399" not in draft.content
    record_pass("workflow", "uploaded supplier and employee files produce a cited DRAFT; no bank number reaches the draft")


def test_setup_env_adds_missing_key_without_changing_existing_values(tmp_path):
    (tmp_path / ".env.example").write_text(
        (Path(__file__).parents[1] / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")
    old = "SAPS_SESSION_SECRET=existing-session-value\nSAPS_BACKUP_KEY=existing-backup-value\n"
    (tmp_path / ".env").write_text(old, encoding="utf-8")
    assert create_env(tmp_path) is True
    updated = (tmp_path / ".env").read_text(encoding="utf-8")
    assert updated.startswith(old)
    assert re.search(r"^SAPS_FINGERPRINT_KEY=\S{20,}$", updated, re.MULTILINE)
    assert create_env(tmp_path) is False  # second run changes nothing
    record_pass("setup_env", "an existing .env keeps every value and only gains the missing fingerprint key")
