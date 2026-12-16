"""DBMS audit: fixed-rule tests for HR, Sales, Purchasing, Stock and database administration evidence.

PASS criteria:
- Each planted error in the synthetic files is flagged on the right line, and clean or boundary rows are not.
- A file the tests cannot evaluate completely is refused instead of being reported as clean.
- Running a test saves a draft with line citations; other roles and other clients are denied and logged.
"""

from datetime import time
from pathlib import Path
import re

import pytest
from sqlalchemy import select

from app.audit_chain import verify_audit_chain
from app.dbms_audit import BACKUP_RECOVERY, DATA_AREAS, TECHNIQUES, TOPIC_MAP
from app.dbms_tests import MODULE_TESTS, UnsupportedEvidence, build_report, run_tests
from app.main import create_app
from app.models import AuditLog, Client, Draft, DraftCitation, Engagement, User
from app.system_audit import AuditReport
from test_login_mfa import demo_accounts, local_browser  # noqa: F401 - pytest fixture import

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "demo_uploads"
EVIDENCE = ROOT / "evidence"

# test title -> flagged line numbers, for every test that must raise a flag
EXPECTED = {
    "dbms_trail_hr.csv": ("hr", {
        "Audit trail completeness": [9], "Changes outside office hours": [6, 8],
        "Approval and supporting document": [6, 8], "Changes made outside the application": [8],
        "Before and after value continuity": [9], "Employee changing their own record": [6],
        "Changes after termination": [8], "Large salary increase": [5]}),
    "dbms_trail_sales.csv": ("sales", {
        "Changes outside office hours": [8], "Approval and supporting document": [6, 8, 9],
        "Changes made outside the application": [9], "Invoice changed after posting": [8],
        "Discount above the limit": [6], "Invoice numbering and deletion": [7, 9]}),
    "dbms_trail_purchasing.csv": ("purchasing", {
        "Changes outside office hours": [10], "Approval and supporting document": [10],
        "Order, receipt and invoice match": [9, 9], "Split purchase orders": [7],
        "Supplier independence and payment details": [8, 11]}),
    "dbms_trail_stock.csv": ("stock", {
        "Changes outside office hours": [6], "Approval and supporting document": [6],
        "Before and after value continuity": [8], "Negative stock balance": [5],
        "Large stock adjustment": [6], "Stock movement recalculation": [7]}),
    "dbms_ev_privileged_accounts.csv": ("access", {
        "Privileged account approval and ownership": [4, 6, 7], "Excess database privilege": [6, 7],
        "Dormant privileged account": [6]}),
    "dbms_ev_change_register.csv": ("change", {
        "Change deployed before approval": [4], "Change approved by its deployer": [5]}),
    "dbms_ev_log_review_register.csv": ("log_review", {"Audit log review on schedule": [6]}),
    "dbms_ev_backup_restore_log.csv": ("backup", {"Restore test frequency": [6]}),
}


def write_evidence(name: str, lines: list[str]) -> None:
    EVIDENCE.mkdir(exist_ok=True)
    (EVIDENCE / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def flags(csv_text: str, title: str, **hours):
    _kind, _count, results = run_tests(csv_text, **hours)
    return next(result.flags for result in results if result.title == title)


@pytest.mark.parametrize("filename", sorted(EXPECTED))
def test_planted_errors_are_flagged_and_nothing_else(filename):
    kind, expected = EXPECTED[filename]
    found_kind, count, results = run_tests(sample(filename))
    found = {result.title: sorted(line for line, _note in result.flags) for result in results if result.flags}
    assert found_kind == kind and found == expected
    lines = [f"DBMS tests on {filename}: {count} rows"]
    lines += [f"PASS {result.title}: {len(result.flags)} flag(s) as planted" for result in results]
    write_evidence(f"dbms_tests_{kind}.txt", lines)


def trail(*rows: str, extra: str = "") -> str:
    header = ("event_id,module,record_id,action,field_changed,old_value,new_value,changed_at,changed_by,"
              "approved_by,document_ref,source")
    return "\n".join((header + extra, *rows)) + "\n"


def test_boundary_values_are_not_flagged():
    text = trail(
        "E-1,sales,INV-1,INSERT,invoice_total,,100,2026-10-05 08:30,U-1,M-1,DO-1,APP",
        "E-2,sales,INV-1,UPDATE,discount_pct,0,10,2026-10-05 17:30,U-1,M-1,DO-1,APP",
        "E-3,sales,INV-2,INSERT,invoice_total,,100,2026-10-05 17:31,U-1,M-1,DO-2,APP",
    )
    assert flags(text, "Discount above the limit") == ()
    assert [line for line, _ in flags(text, "Changes outside office hours")] == [4]
    assert flags(text, "Changes outside office hours", start=time(8, 0), end=time(18, 0)) == ()
    at_limit = trail("E-1,hr,EMP-1,UPDATE,monthly_salary_myr,1000,1200,2026-10-05 09:00,U-1,M-1,L-1,APP")
    assert flags(at_limit, "Large salary increase") == ()


def test_rows_are_tested_in_event_order_not_file_order():
    ordered = [
        "E-9,hr,EMP-1,UPDATE,monthly_salary_myr,1000,1100,2026-10-05 09:00,U-1,M-1,L-1,APP",
        "E-10,hr,EMP-1,UPDATE,monthly_salary_myr,1100,1200,2026-10-06 09:00,U-1,M-1,L-2,APP",
    ]
    for rows in (ordered, ordered[::-1]):
        assert flags(trail(*rows), "Before and after value continuity") == ()
        assert flags(trail(*rows), "Audit trail completeness") == ()


def test_unusable_evidence_is_refused():
    hr = "E-1,hr,EMP-1,UPDATE,status,active,terminated,2026-10-05 09:00,U-1,M-1,L-1,APP"
    for text, reason in (
        ("a,b\n1,2\n", "not a database evidence layout"),
        (trail(), "no data rows"),
        (trail(hr, hr.replace(",hr,", ",sales,")), "one module"),
        (trail(hr).replace(",source", ",origin"), "missing required columns: source"),
        (trail(hr.replace(",hr,", ",stock,")), "missing required columns: movement"),
    ):
        with pytest.raises(UnsupportedEvidence, match=reason):
            build_report(text)
    with pytest.raises(UnsupportedEvidence, match="start before"):
        run_tests(trail(hr), time(18, 0), time(8, 0))


def test_long_flag_lists_fit_the_report_and_keep_the_full_count():
    rows = [f"E-{n},hr,EMP-{n},UPDATE,status,active,on leave,2026-10-04 09:00,{'U' * 200},,,DIRECT_SQL" for n in range(1, 31)]
    _kind, report = build_report(trail(*rows))
    weekend = next(item for item in report.procedures if "office hours" in item.area)
    assert weekend.documented_observation.startswith("30 flag(s) from 30 row(s)")


def test_every_data_area_has_its_own_tests_and_sample():
    assert {area.key for area in DATA_AREAS} == set(MODULE_TESTS) == {"hr", "sales", "purchasing", "stock"}
    for area in DATA_AREAS:
        assert len(area.activities) == 5 and (SAMPLES / area.sample_file).is_file()


def sign_in(app, credentials, username):
    browser = local_browser(app)
    browser.post("/login", data={"username": username, "password": credentials[username][0]})
    return browser


def test_run_is_scoped_cited_and_logged(demo_accounts, tmp_path):  # noqa: F811
    factory, db_url, credentials = demo_accounts
    with factory.begin() as session:
        client_a, client_b = (Client(name=f"Client {x} (Fictional)", synthetic_code=f"SYNTH-{x}") for x in "AB")
        session.add_all([client_a, client_b])
        session.flush()
        a, b = client_a.id, client_b.id
        for username in ("demo_audit", "demo_partner"):
            user = session.scalar(select(User).where(User.username == username))
            session.add(Engagement(user_id=user.id, client_id=a, service_line="audit", status="active"))
    app = create_app(db_url, data_dir=tmp_path / "data")
    auditor = sign_in(app, credentials, "demo_audit")
    assert "No database evidence file was found" in auditor.get("/audit/dbms").text

    for filename in ("dbms_trail_purchasing.csv", "sales_ev_invoice_register.csv"):
        uploaded = auditor.post("/documents/upload", data={"client_service": f"{a}:audit"},
                                files={"file": (filename, sample(filename).encode())})
        assert uploaded.status_code == 200
    page = auditor.get("/audit/dbms")
    options = re.findall(r'<option value="(\d+:\d+)"', page.text)
    assert len(options) == 1 and "Purchasing audit trail" in page.text  # the sales register is not a trail
    document_id = options[0].split(":")[1]

    form = {"office_start": "08:30", "office_end": "17:30"}
    saved = auditor.post("/audit/dbms/run", data={"evidence": options[0], **form}, follow_redirects=False)
    assert saved.status_code == 303 and saved.headers["location"].startswith("/drafts#draft-")
    with factory() as session:
        draft = session.scalars(select(Draft)).one()
        report = AuditReport.model_validate_json(draft.content)
        assert (draft.draft_type, draft.status, draft.client_id) == ("dbms_audit_procedures", "draft", a)
        assert report.rule_based and not any(item.auditor_conclusion for item in report.procedures)
        citations = session.scalars(select(DraftCitation)).all()
        assert len(citations) == len(report.procedures) == 8
        assert all(str(item.document_id) == document_id for item in citations)
    register = auditor.get("/drafts").text
    assert "Rule-based draft - not audit evidence" in register and "PO-DEMO-63" in register

    # Evaluation is the auditor's work, so an untouched draft cannot be submitted.
    assert auditor.post(f"/drafts/{draft.id}/submit", follow_redirects=False).status_code == 422

    denied = {
        "other client": auditor.post("/audit/dbms/run", data={"evidence": f"{b}:{document_id}", **form}).status_code,
        "unknown document": auditor.post("/audit/dbms/run", data={"evidence": f"{a}:999", **form}).status_code,
        "malformed choice": auditor.post("/audit/dbms/run", data={"evidence": "x", **form}).status_code,
        "hours reversed": auditor.post("/audit/dbms/run", data={
            "evidence": options[0], "office_start": "18:00", "office_end": "08:00"}).status_code,
        "bad time": auditor.post("/audit/dbms/run", data={
            "evidence": options[0], "office_start": "late", "office_end": "08:00"}).status_code,
    }
    assert denied == {"other client": 403, "unknown document": 404, "malformed choice": 404,
                      "hours reversed": 422, "bad time": 422}

    partner = sign_in(app, credentials, "demo_partner")
    assert partner.get("/audit/dbms").status_code == 200 and 'id="run-tests"' not in partner.get("/audit/dbms").text

    # Every requested topic links to a section that exists on the page.
    guide_page = auditor.get("/audit/dbms").text
    assert len(TOPIC_MAP) == 18
    missing = [number for number, _topic, anchor in TOPIC_MAP if f'id="{anchor}"' not in guide_page]
    assert missing == []
    assert all(item.name in guide_page for item in BACKUP_RECOVERY)
    assert all(technique in guide_page for technique, _risk, _where in TECHNIQUES)
    assert partner.post("/audit/dbms/run", data={"evidence": options[0], **form}).status_code == 403
    for username in ("demo_accounting", "demo_cosec", "demo_it_admin"):
        browser = sign_in(app, credentials, username)
        assert browser.get("/audit/dbms").status_code == 403
        assert browser.post("/audit/dbms/run", data={"evidence": options[0], **form}).status_code == 403

    with factory() as session:
        assert len(session.scalars(select(Draft)).all()) == 1
        logs = session.scalars(select(AuditLog)).all()
        events = {log.event_type for log in logs}
        assert {"dbms_tests_run", "access_denied"} <= events
        assert not any("Fictional Laptop Trader" in log.metadata_json for log in logs)  # no content in logs
        assert verify_audit_chain(session)[0]
    write_evidence("dbms_audit_access.txt", [
        "PASS purchasing audit trail tested and saved as one cited draft",
        *[f"PASS {name}: HTTP {status}" for name, status in denied.items()],
        "PASS partner may read the guide but not run tests; other roles denied",
        "PASS all 18 requested topics link to a section on the DBMS Audit page",
        "PASS log holds identifiers only and the audit chain verifies",
    ])
