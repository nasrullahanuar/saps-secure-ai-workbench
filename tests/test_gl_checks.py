"""Phase P4: general-ledger completeness, materiality, state weekends and public holidays.

PASS criteria:
- Journal checks flag exactly the planted out-of-balance journal, sequence gap and two-sided line.
- Round amounts below the clearly-trivial threshold (5% of materiality) are not flagged.
- Weekends follow the client's state (Kedah: Friday-Saturday; Johor by date); holidays come
  from the uploaded calendar, including state-only holidays.
- Unreadable settings are reported in the draft, never silently ignored.
- The audit workflow draft lists the applied settings first, each finding cited.
"""

from datetime import date
from decimal import Decimal
from pathlib import Path
import re
import secrets

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.database import initialize_database
from app.gl_checks import engagement_settings, journal_exceptions
from app.ledger_checks import AuditSettings, ledger_exceptions, weekend_days
from app.main import create_app
from app.models import Client, Draft, Engagement, User
from app.scanner import scan_text

DEMO = Path(__file__).parents[1] / "demo_uploads"
FILES = {
    1: DEMO / "demo_gl_journal.csv",
    2: DEMO / "demo_audit_parameters.csv",
    3: DEMO / "demo_public_holidays_2026.csv",
}


def record_pass(name: str, message: str) -> None:
    evidence = Path(__file__).parents[1] / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / f"gl_{name}.txt").write_text(f"PASS: {message}\n", encoding="utf-8")
    print(f"PASS: {message}")


def texts() -> dict[int, str]:
    return {document_id: path.read_text(encoding="utf-8") for document_id, path in FILES.items()}


def gl_findings() -> list[tuple[int, str]]:
    files = texts()
    settings, _ = engagement_settings(files)
    return sorted(ledger_exceptions(files[1], settings) + journal_exceptions(files[1]), key=lambda item: item[0])


def notes(findings, line: int) -> str:
    return " | ".join(text for found_line, text in findings if found_line == line)


def test_settings_are_read_and_reported():
    settings, applied = engagement_settings(texts())
    assert settings.materiality == Decimal("50000") and settings.state == "kedah"
    assert date(2026, 8, 31) in settings.holidays
    applied_text = " ".join(note for _, _, note in applied)
    assert "materiality MYR 50,000.00 applied" in applied_text and "below MYR 2,500.00" in applied_text
    assert "client state Kedah applied; weekend is Friday and Saturday" in applied_text
    assert "4 public holiday date(s) loaded" in applied_text
    record_pass("settings", "materiality, client state and holiday calendar are read and reported in the draft")


def test_gl_rules_flag_exactly_the_planted_rows():
    findings = gl_findings()
    assert [line for line, _ in findings] == [4, 5, 6, 7, 8, 8, 10, 14, 14, 15, 15, 16]
    assert "public holiday" in notes(findings, 4)
    assert "weekend posting in Kedah, Friday" in notes(findings, 6)
    assert "journal out of balance (lines 8, 9)" in notes(findings, 8) and "difference MYR 100.00" in notes(findings, 8)
    assert "1 number(s) missing between journal numbers ending 4 and 6" in notes(findings, 10)
    assert "at or above materiality" in notes(findings, 14)
    assert "both a debit and a credit" in notes(findings, 16)
    # Round MYR 2,000.00 (lines 12-13) is below the clearly-trivial MYR 2,500.00.
    # Sunday (line 17) is a working day in Kedah.
    assert notes(findings, 12) == notes(findings, 13) == notes(findings, 17) == ""
    record_pass("rules", "holiday, state weekend, out-of-balance journal, sequence gap, materiality and "
                         "two-sided line flag exactly the planted rows; trivial and Kedah-Sunday rows stay clean")


def test_weekends_follow_state_and_date():
    friday, sunday = date(2026, 9, 4), date(2026, 9, 13)
    assert 4 in weekend_days("kedah", friday) and 6 not in weekend_days("kedah", sunday)
    assert weekend_days(None, friday) == {5, 6} and weekend_days("selangor", friday) == {5, 6}
    assert weekend_days("johor", date(2024, 6, 1)) == {4, 5}  # Friday-Saturday, 2014-2024
    assert weekend_days("johor", date(2025, 6, 1)) == {5, 6}  # back to Saturday-Sunday from 2025
    record_pass("weekends", "Kedah uses Friday-Saturday, Selangor Saturday-Sunday, and Johor changes on 1 January 2025")


def test_state_holiday_applies_only_to_that_state():
    calendar = "holiday_date,holiday_name,state\n2026-10-20,Synthetic state holiday,Kedah\n"
    ledger = "posting_date,description,amount_myr\n2026-10-20,Entry,12.34\n"
    for state, expected in (("kedah", True), ("selangor", False)):
        settings, _ = engagement_settings({1: calendar, 2: f"parameter,value\nclient_state,{state.title()}\n"})
        assert any("public holiday" in note for _, note in ledger_exceptions(ledger, settings)) is expected
    record_pass("state_holiday", "a Kedah-only holiday is flagged for a Kedah client and not for a Selangor client")


def test_invalid_settings_are_reported_not_ignored():
    settings, applied = engagement_settings({1: "parameter,value\nmateriality_myr,lots\nclient_state,Atlantis\n"})
    assert settings == AuditSettings()
    assert [note for _, _, note in applied] == [
        "Engagement setting line 2: not recognised or invalid, ignored",
        "Engagement setting line 3: not recognised or invalid, ignored",
    ]
    record_pass("invalid", "an unreadable materiality or unknown state is reported in the draft, and defaults apply")


def test_scanner_leaves_demo_files_unchanged():
    for text in texts().values():
        assert scan_text(text).findings == ()
    record_pass("scanner", "the privacy scanner does not redact any value in the three synthetic GL files")


class StubVectors:
    def document_hash_matches(self, *args):
        return True

    def search(self, client_id, service_line, embedding, limit=5):
        return [{"text": "Synthetic journal", "metadata": {"document_id": 1, "chunk_index": 0}}]


class StubOllama:
    def embed(self, texts):
        return [[0.1, 0.2] for _ in texts]

    def chat(self, messages, references):
        return f"- Synthetic model note [{references[0]}]"


def test_audit_workflow_lists_settings_first_then_cited_gl_findings(tmp_path):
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
                     ollama_client=StubOllama(), vector_store=StubVectors())
    browser = TestClient(app)
    browser.post("/login", data={"username": "demo_audit", "password": password,
                                 "totp_code": pyotp.TOTP(totp_secret).now()})
    for path in FILES.values():
        upload = browser.post("/documents/upload", data={"client_service": "1:audit"},
                              files={"file": (path.name, path.read_text(encoding="utf-8"), "text/csv")})
        assert upload.status_code == 200

    assert browser.post("/workflows/generate", data={"client_service": "1:audit"}).status_code == 200
    with factory() as session:
        content = session.scalar(select(Draft)).content
    rule_lines = [line for line in content.splitlines() if line.startswith("- ")]
    assert rule_lines[0].startswith("- Engagement setting line 2: materiality MYR 50,000.00")
    assert re.search(r"journal out of balance .* \[D1:C\d+\]", content)
    assert re.search(r"weekend posting in Kedah, Friday \[D1:C\d+\]", content)
    assert re.search(r"Holiday calendar: 4 public holiday date\(s\) loaded \[D3:C\d+\]", content)
    record_pass("workflow", "the audit draft lists the applied settings first, then cited GL findings")
