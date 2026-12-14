"""Department audit programmes: decision standard, evidence packs and Audit Coverage access.

PASS criteria:
- A "no exception" conclusion is refused without every core evidence item and two evidence documents.
- An "exception" is refused without core evidence; criteria outside the department's accepted list are refused.
- Every evidence pack file exists, is synthetic and passes the ingestion scanner without findings.
- Audit Coverage opens for Audit Staff and partners and is denied (and logged) for other roles.
"""

from pathlib import Path

import pytest
from sqlalchemy import select

from app.audit_chain import verify_audit_chain
from app.audit_programs import (
    DEPARTMENT_FOCUSES, EVIDENCE_PACK_FILES, IT_FOCUSES, MIN_NO_EXCEPTION_DOCUMENTS, PROGRAMS, evidence_rule_gaps,
)
from app.main import create_app
from app.models import AuditLog
from app.scanner import scan_text
from app.system_audit import AUDIT_CRITERION_SOURCES, AUDIT_PROFILES, program_for_report_type
from test_login_mfa import demo_accounts, local_browser  # noqa: F401 - pytest fixture import

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"


def write_evidence(name: str, lines: list[str]) -> None:
    EVIDENCE.mkdir(exist_ok=True)
    (EVIDENCE / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_every_department_and_it_focus_has_a_programme():
    assert set(DEPARTMENT_FOCUSES) == {"hr", "sales", "purchases"}
    assert set(IT_FOCUSES) == {"dbms", "sdlc"}
    for focus, program in PROGRAMS.items():
        assert focus in AUDIT_PROFILES
        assert program_for_report_type(AUDIT_PROFILES[focus].draft_type) is program
        assert len(program.roles_audited) >= 4 and len(program.core_evidence) >= 4
        assert set(program.accepted_criteria) <= set(AUDIT_CRITERION_SOURCES)
        assert program.expected_findings
    assert program_for_report_type(AUDIT_PROFILES["general"].draft_type) is None


@pytest.mark.parametrize("focus", sorted(PROGRAMS))
def test_decision_standard_is_enforced(focus):
    program = PROGRAMS[focus]
    core = [item.key for item in program.core_evidence]
    source = "Entity policy or procedure"

    def gaps(conclusion, obtained, documents, criterion=source):
        return evidence_rule_gaps(program, prefix="P1", criterion_source=criterion, conclusion=conclusion,
                                  evidence_obtained=obtained, document_count=documents)

    results = {
        "no_exception without core evidence": gaps("no_exception", core[:-1], 2),
        "no_exception with one document": gaps("no_exception", core, MIN_NO_EXCEPTION_DOCUMENTS - 1),
        "exception without core evidence": gaps("exception", [], 1),
        "unknown evidence item": gaps("exception", [*core, "not_in_programme"], 1),
        "complete no_exception": gaps("no_exception", core, MIN_NO_EXCEPTION_DOCUMENTS),
        "supported exception": gaps("exception", core[:1], 1),
        "insufficient evidence with a gap": gaps("insufficient_evidence", [], 0),
    }
    rejected_criteria = [criterion for criterion in AUDIT_CRITERION_SOURCES if criterion not in program.accepted_criteria]
    for criterion in rejected_criteria:
        results[f"criterion {criterion}"] = gaps("exception", core, 1, criterion)

    lines = [f"Department decision standard: {program.department}"]
    for name, found in results.items():
        expected_pass = name in {"complete no_exception", "supported exception", "insufficient evidence with a gap"}
        ok = (not found) == expected_pass
        lines.append(f"{'PASS' if ok else 'FAIL'} {name}: {'accepted' if not found else 'blocked - ' + found[0]}")
        assert ok, (name, found)
    write_evidence(f"decision_standard_{focus}.txt", lines)


def test_evidence_pack_files_are_synthetic_and_scanner_clean():
    lines = []
    for filename in sorted(EVIDENCE_PACK_FILES):
        text = (ROOT / "demo_uploads" / filename).read_text(encoding="utf-8")
        assert "SYNTHETIC" in text.upper() or "FICTIONAL" in text.upper(), filename
        result = scan_text(text)
        assert not result.findings, (filename, result.categories)
        lines.append(f"PASS {filename}: synthetic marker present; scanner findings 0")
    write_evidence("evidence_packs_scan.txt", lines)


def test_audit_coverage_access_by_role(demo_accounts):  # noqa: F811
    factory, db_url, credentials = demo_accounts
    app = create_app(db_url)
    lines = []
    for username, expected in (("demo_audit", 200), ("demo_partner", 200), ("demo_accounting", 403),
                               ("demo_cosec", 403), ("demo_it_admin", 403)):
        browser = local_browser(app)
        password, _ = credentials[username]
        browser.post("/login", data={"username": username, "password": password})
        response = browser.get("/audit/coverage")
        assert response.status_code == expected, username
        if expected == 200:
            for focus in PROGRAMS:
                assert f'id="{focus}"' in response.text
            assert "Decision standard applied by the server" in response.text
            assert ("Synthetic evidence pack" in response.text) == (username == "demo_audit")
        sample = browser.get("/profile/manual/audit/samples/hr_ev_access_listing.csv")
        assert sample.status_code == (200 if username in {"demo_audit", "demo_it_admin"} else 403)
        lines.append(f"PASS {username}: /audit/coverage -> {response.status_code}")
    with factory() as session:
        events = session.scalars(select(AuditLog.event_type)).all()
        assert "audit_coverage_viewed" in events and "access_denied" in events
        assert verify_audit_chain(session)[0]
    write_evidence("audit_coverage_access.txt", lines + ["PASS audit chain verifies after coverage access"])


def test_evidence_pack_loader_is_scoped_logged_and_idempotent(tmp_path, monkeypatch):
    from scripts.load_audit_evidence_packs import load
    from scripts.seed_demo_users import seed
    from app.database import initialize_database
    from app.models import Client, Document

    db_url = f"sqlite:///{(tmp_path / 'packs.db').as_posix()}"
    monkeypatch.setenv("SAPS_DATABASE_URL", db_url)
    monkeypatch.setenv("SAPS_DATA_DIR", str(tmp_path / "data"))
    seed(db_url)
    first = load("demo_audit", "SYNTH-A")
    assert first == len(EVIDENCE_PACK_FILES)
    assert load("demo_audit", "SYNTH-A") == 0
    with pytest.raises(SystemExit):
        load("demo_audit", "SYNTH-B")  # not assigned: refused before anything is stored
    with initialize_database(db_url)() as session:
        client_a = session.scalar(select(Client.id).where(Client.synthetic_code == "SYNTH-A"))
        documents = session.scalars(select(Document)).all()
        assert {document.client_id for document in documents} == {client_a}
        assert {document.service_line for document in documents} == {"audit"}
        assert all((tmp_path / "data" / document.storage_path).is_file() for document in documents)
        assert verify_audit_chain(session)[0]
    write_evidence("evidence_pack_loader.txt", [
        f"PASS loaded {first} evidence files into SYNTH-A audit only",
        "PASS second run loaded 0 files (idempotent)",
        "PASS unassigned client SYNTH-B refused",
        "PASS audit chain verifies",
    ])
