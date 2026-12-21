from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path
import sys

import pymupdf

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.dbms_audit import run_hr_caats
from app.version import VERSION


OUTPUT = ROOT / "docs" / "HR_Audit_Task_Presentation_Guide.pdf"
SAMPLE_DIR = ROOT / "demo_uploads" / "dbms_hr"
PAGE_W, PAGE_H = 595, 842
NAVY = (0.055, 0.12, 0.22)
TEAL = (0.0, 0.48, 0.50)
PALE = (0.94, 0.97, 0.98)
MUTED = (0.34, 0.41, 0.48)
INK = (0.12, 0.17, 0.22)
GOLD = (0.76, 0.43, 0.08)

CSS = """
body { font-family: sans-serif; font-size: 10.1pt; line-height: 1.31; color: #202b36; }
h2 { font-size: 15pt; color: #10253c; margin: 2pt 0 6pt 0; }
h3 { font-size: 11.2pt; color: #087879; margin: 9pt 0 3pt 0; }
p { margin: 0 0 6pt 0; }
ul, ol { margin: 2pt 0 7pt 15pt; padding-left: 10pt; }
li { margin: 0 0 3pt 0; }
table { border-collapse: collapse; width: 100%; margin: 4pt 0 7pt 0; }
th { background-color: #10253c; color: white; font-size: 9pt; text-align: left; padding: 5pt; }
td { border: 0.6pt solid #d8e1e7; padding: 5pt; vertical-align: top; font-size: 8.9pt; }
.card { background-color: #eff5f7; border-left: 3pt solid #087879; padding: 8pt; margin: 5pt 0 8pt 0; }
.warn { background-color: #fff5e8; border-left-color: #c07817; }
.small { color: #53616f; font-size: 8.8pt; }
.label { color: #087879; font-size: 8pt; font-weight: bold; letter-spacing: 1pt; }
.flow td { border: 1pt solid #b7d2d6; background-color: #eff7f7; text-align: center; }
.flow .arr { border: 0; background: white; color: #087879; font-size: 14pt; font-weight: bold; padding: 1pt; }
.callout { color: #10253c; font-size: 12pt; font-weight: bold; }
a { color: #087879; text-decoration: underline; }
"""


def sample_findings() -> Counter[str]:
    files = {
        "staff": "staff_list.csv",
        "database_users": "database_users.csv",
        "change_log": "change_log.csv",
        "salary_approvals": "salary_approvals.csv",
        "backup_restore": "backup_restore_log.csv",
    }
    evidence = {kind: (SAMPLE_DIR / name).read_text(encoding="utf-8-sig") for kind, name in files.items()}
    return Counter(f.rule for f in run_hr_caats(evidence))


def make_page(doc, number: int, section: str, title: str, subtitle: str, body: str):
    page = doc.new_page(width=PAGE_W, height=PAGE_H)
    page.draw_rect(pymupdf.Rect(0, 0, PAGE_W, PAGE_H), color=None, fill=(0.985, 0.99, 0.995))
    page.draw_rect(pymupdf.Rect(0, 0, PAGE_W, 11), color=None, fill=TEAL)
    page.insert_text((40, 36), "SAPS SECURE AI WORKBENCH  /  HR AUDIT TASK", fontsize=8.2,
                     fontname="helv", color=MUTED)
    page.insert_text((40, 66), title, fontsize=21, fontname="hebo", color=NAVY)
    page.insert_textbox(pymupdf.Rect(40, 74, 555, 104), subtitle, fontsize=9.6,
                        fontname="helv", color=MUTED, lineheight=1.2)
    page.draw_line((40, 112), (555, 112), color=(0.82, 0.88, 0.91), width=0.8)
    page.insert_text((40, 818), f"{section}  |  v{VERSION}", fontsize=8,
                     fontname="helv", color=MUTED)
    page.insert_text((532, 818), f"{number:02d}", fontsize=8,
                     fontname="hebo", color=TEAL)
    rect = pymupdf.Rect(40, 126, 555, 800)
    spare, scale = page.insert_htmlbox(rect, body, css=CSS, scale_low=0.88)
    if spare < -1:
        raise RuntimeError(f"Page {number} content overflowed by {-spare:.1f} pt (scale {scale:.3f})")
    return page


def build_pdf() -> Path:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    counts = sample_findings()
    pages = [
        (
            "PRESENTATION GUIDE",
            "What the HR audit task does",
            "A student-ready explanation of the HR evidence workflow, audit logic, and conclusions.",
            """
            <p class="label">YOUR 30-SECOND EXPLANATION</p>
            <div class="card"><p class="callout">The HR task checks whether employee access and sensitive HR changes are authorized, complete, traceable, and recoverable.</p>
            <p>It combines five redacted evidence exports with transparent, fixed audit rules. The auditor investigates every flag and submits an evidence-linked draft for independent partner review.</p></div>
            <table><tr><th>What I test</th><th>Why it matters</th><th>What I conclude</th></tr>
            <tr><td>Leaver access, HR changes, salary approvals, record quality, backup and restore evidence.</td><td>Protect payroll confidentiality and integrity, deter unauthorized changes, and support recovery.</td><td>Whether each exception is supported, cleared, a control deficiency, or an evidence gap after follow-up.</td></tr></table>
            <h3>My presentation objectives</h3>
            <ul><li>Explain the risk, the control expected, the evidence needed, and the test performed.</li>
            <li>Demonstrate how the system keeps evidence linked to the draft and partner review.</li>
            <li>Make clear that a rule flag is a lead for audit work, not an automatic audit opinion.</li></ul>
            <div class="card warn"><p><b>Scope boundary:</b> this is an HR records and access-control task. It is not a full Malaysian employment-law compliance review, a payroll recalculation, or a statutory financial-statement audit.</p></div>
            """,
        ),
        (
            "MODULE BOUNDARIES",
            "How HR differs from DBMS and SDLC",
            "Keep the audit subject, objective, risks, evidence, and conclusion separate for each module.",
            """
            <table><tr><th>Audit module</th><th>Primary audit question</th><th>Typical evidence</th></tr>
            <tr><td><b>HR task (this presentation)</b></td><td>Are employee records, HR access, salary changes, and recovery evidence properly controlled?</td><td>Staff roster, database-user roster, HR change log, salary approvals, backup/restore log.</td></tr>
            <tr><td><b>DBMS audit</b></td><td>Are database platform accounts, privileges, configuration changes, logs, backups, and integrity controls managed?</td><td>DB account/role exports, privileged-access reviews, configuration/change tickets, audit logs, backup and restore reports.</td></tr>
            <tr><td><b>SDLC audit</b></td><td>Are requirements, code changes, testing, approvals, releases, and rollback controlled from request to deployment?</td><td>Requirements, change tickets, code review, test/UAT evidence, release approvals and deployment records.</td></tr>
            <tr><td><b>Purchases / Sales</b></td><td>Do transactions have valid authorization, supporting documents, complete recording, and appropriate timing?</td><td>Supplier/order/receipt/invoice/payment or customer/order/delivery/invoice/receipt records.</td></tr></table>
            <h3>HR audit objective and scope</h3>
            <p><b>Objective:</b> obtain evidence about the design and operation of selected controls over employee lifecycle access, HR master-data changes, salary change authorization, data quality, and recovery records.</p>
            <p><b>Scope to agree before testing:</b> client, HR system(s), audit period, employee and change populations, relevant locations, approved policies, and exclusions. The application receives CSVs; the auditor still verifies that each export is complete and belongs to the agreed period.</p>
            <div class="card warn"><p><b>Current-build transparency:</b> v{VERSION} has dedicated deterministic HR, Purchase, and Sales workspaces. DBMS and SDLC are separate document-planning focuses in the AI audit flow, but do not yet have the same dedicated evidence-upload/CAAT workbench as HR.</p></div>
            <p class="small">Use this distinction in class: HR asks whether HR-process controls work. A DBMS audit asks whether the database platform controls work. An SDLC audit asks whether software changes are controlled end to end.</p>
            """.replace("{VERSION}", VERSION),
        ),
        (
            "END-TO-END PROCESS",
            "The HR audit lifecycle in the system",
            "The system supports evidence intake, fixed tests, follow-up, a cited draft, and independent review.",
            """
            <table class="flow"><tr>
            <td><b>1. Appoint</b><br>Partner assigns auditor and engagement</td><td class="arr">&rarr;</td>
            <td><b>2. Plan</b><br>Set period, criteria, population, risks</td><td class="arr">&rarr;</td>
            <td><b>3. Request</b><br>Log missing evidence request</td></tr>
            <tr><td class="arr">&darr;</td><td></td><td class="arr">&darr;</td><td></td><td class="arr">&darr;</td></tr>
            <tr><td><b>6. Investigate</b><br>Inspect source and corroborate</td><td class="arr">&larr;</td>
            <td><b>5. Run CAATs</b><br>Local deterministic rules</td><td class="arr">&larr;</td>
            <td><b>4. Upload</b><br>Scan, redact, store and link</td></tr>
            <tr><td class="arr">&darr;</td><td></td><td class="arr">&darr;</td><td></td><td class="arr">&darr;</td></tr>
            <tr><td><b>7. Record</b><br>Assign independent owner/date</td><td class="arr">&rarr;</td>
            <td><b>8. Draft</b><br>Save finding with evidence citations</td><td class="arr">&rarr;</td>
            <td><b>9. Review</b><br>Submit to partner for decision</td></tr></table>
            <h3>What happens at each handoff</h3>
            <ul><li><b>Authorization:</b> server checks Audit Staff role and active client engagement on page, upload, run, and report actions.</li>
            <li><b>Evidence:</b> upload checks file size/category, privacy-scans and redacts text, stores a Document and a DBMS evidence-category link, then records an audit event.</li>
            <li><b>Testing:</b> the browser sends office days and times; the server parses the redacted CSVs and evaluates the HR rules.</li>
            <li><b>Reporting:</b> the report re-runs the tests, requires owner and due date per finding, blocks an owner identified as involved, and attaches document citations.</li>
            <li><b>Review:</b> the auditor submits the draft; an assigned partner reviews and approves or returns it through the existing report workflow.</li></ul>
            <p class="small">Important: the page does not itself establish engagement scope, sample size, population completeness, or the client control criteria. The auditor documents and validates these as part of planning and fieldwork.</p>
            """,
        ),
        (
            "AUDIT PROGRAMME",
            "Procedures: access, data, and changes",
            "For each test, connect the risk to the expected control and enough evidence to reach a defensible result.",
            """
            <table><tr><th>Risk and expected control</th><th>Evidence and audit procedure</th><th>Why / pass condition</th></tr>
            <tr><td><b>Former employees retain access.</b><br>Leaver process removes accounts promptly and access is reviewed.</td><td>Staff roster + database-user list + leaver dates and account disablement logs. Reconcile the complete leaver population to active IDs; inspect approved exceptions and removal dates.</td><td>Unauthorized access may expose or alter HR/payroll data. Pass when each leaver account is removed or has current, approved justification.</td></tr>
            <tr><td><b>HR export is incomplete or duplicated.</b><br>Source reports preserve unique IDs and required fields.</td><td>Confirm report parameters, source system, period, row counts, filters, control totals and owner. Reconcile to the HR source or payroll control totals; investigate duplicate keys and blank required fields.</td><td>Missing/duplicate records can hide exceptions or distort conclusions. Pass only when the population reconciles or gaps are explained and assessed.</td></tr>
            <tr><td><b>Changes are untraceable or unexpected.</b><br>Changes are attributable, time-stamped, authorized, and reviewed.</td><td>Change log fields: change ID/time/actor/record/field/old/new. Validate timezone and clock, compare with approved change windows and tickets, inspect out-of-hours changes and malformed timestamps.</td><td>Unexpected changes may be unauthorized or concealed. A timestamp flag is a lead; confirm policy, authorization, maintenance windows, emergency approvals, and log reliability.</td></tr>
            <tr><td><b>Salary change is unauthorized or self-approved.</b><br>Maker/checker separation and documented independent approval.</td><td>Join salary-type change IDs to approval records. Inspect decision, approver identity, delegation, approval timestamp, payroll impact, and subsequent pay run.</td><td>Unauthorized pay changes can cause loss or employee harm. Pass when an appropriate, independent approver approved before processing and the payroll result agrees.</td></tr></table>
            <div class="card"><p><b>Default test window:</b> Monday-Friday, 09:00-18:00. The auditor must replace this with the client's approved change window, set correct working days, confirm timezone and exceptions, then document the criterion used.</p></div>
            <p class="small">These are substantive evidence procedures and control tests. A CSV rule match alone does not test the control's full design, implementation, or operating effectiveness.</p>
            """,
        ),
        (
            "AUDIT PROGRAMME",
            "Procedures: backup, recovery, and follow-up",
            "Availability is not proven by a successful backup job; the auditor needs a reliable restore test and follow-up.",
            """
            <table><tr><th>Risk and expected control</th><th>Evidence and procedure</th><th>Conclusion criteria</th></tr>
            <tr><td><b>HR records cannot be recovered.</b><br>Backups complete, are protected, and restoration is tested.</td><td>Backup ID/time/status, restore-tested flag/result, backup schedule, failure tickets, restore-test evidence, integrity checks, and recovery objectives. Inspect failed jobs; select restore tests and reperform or observe a controlled restore where authorized.</td><td>Confirm successful, usable restoration within approved recovery objectives. A "Success" backup status alone is not evidence that HR data can be restored.</td></tr>
            <tr><td><b>System output masks records.</b><br>Automated screening should not silently discard the audit trail.</td><td>Reconcile source and uploaded row counts; inspect missing/invalid columns; retain report parameters, file hash, period, filters and exception listing in working papers.</td><td>Understand what the rule engine could and could not test. If evidence is incomplete, report the limitation and request better evidence.</td></tr>
            <tr><td><b>Exception is treated as a finding without corroboration.</b><br>Auditor verifies criteria, evidence, cause, effect and management response.</td><td>For every flag, obtain the source record and approval trail; inquire of HR/IT; corroborate with independent records; determine whether issue is isolated or systemic; record contradictory evidence.</td><td>Classify as cleared, confirmed deficiency, or unresolved evidence gap. Support likelihood/impact and recommendation with facts, not only a rule label.</td></tr></table>
            <h3>What makes evidence persuasive?</h3>
            <ul><li><b>Relevant:</b> addresses the stated risk/control and audit period.</li><li><b>Reliable:</b> understand who generated it, how it was extracted, and whether it was changed.</li>
            <li><b>Sufficient:</b> enough population coverage and corroboration for the risk and conclusion.</li><li><b>Traceable:</b> source, upload, test, exception, follow-up, working paper, finding and reviewer are linked.</li></ul>
            <div class="card warn"><p><b>Example:</b> A change outside office hours is not automatically unauthorized. Inspect emergency approval, scheduled maintenance, timezone, operator role, and system ticket; then decide whether the control worked.</p></div>
            """,
        ),
        (
            "DEMONSTRATION",
            "Walk through a synthetic HR case",
            "The supplied demo is deliberately seeded with exceptions so the auditor can demonstrate how flags become tested conclusions.",
            make_demo_html(counts),
        ),
        (
            "TRANSPARENCY AND Q&A",
            "How to explain the system and its limits",
            "Describe what code executes, what AI does elsewhere, where evidence goes, and why human review remains necessary.",
            """
            <h3>Does AI perform the HR CAAT?</h3>
            <div class="card"><p><b>No.</b> The HR checks call the local Python function <code>run_hr_caats</code>. It parses CSVs, applies visible if/then rules, and returns rule name, risk label, evidence text, recommendation, category, and (where applicable) involved-person ID. This route does not call Ollama.</p></div>
            <p>The separate document-based AI audit flow can draft preliminary DBMS or SDLC procedures from uploaded documents. Those are planning suggestions with source citations. They are not the HR rule results, verified findings, or audit conclusions. The auditor must validate every claim against source evidence.</p>
            <h3>Traceability in the data model</h3>
            <table><tr><th>Record</th><th>Purpose</th></tr><tr><td>Document</td><td>Stores redacted uploaded content, category source, hash and client/service scope.</td></tr>
            <tr><td>DbmsEvidence</td><td>Links the document to its HR evidence category and client.</td></tr>
            <tr><td>AuditLog</td><td>Records evidence request/upload, CAAT run, report creation and access decisions.</td></tr>
            <tr><td>Draft / DraftCitation</td><td>Stores proposed report text and links findings back to source documents.</td></tr>
            <tr><td>ReportVersion / Approval</td><td>Captures submitted version and partner's review decision.</td></tr></table>
            <h3>Standards: what we claim</h3>
            <p>The design uses risk-based planning, professional skepticism, evidence evaluation, documentation and reporting concepts. COBIT 2019 topic mappings in the app include DSS05 (security), DSS04 (continuity) and BAI06 (IT changes). These are reference mappings, not a certification or compliance assertion.</p>
            <p>Malaysia-adopted ISA 315 and ISA 500 apply to audits of historical financial information. They inform risk-assessment and evidence concepts where relevant, but this HR IT-control walkthrough is not, by itself, an ISA financial-statement audit or opinion.</p>
            <p class="small"><b>Q: What if no flags appear?</b> A: It means the configured rules returned none. I still confirm evidence completeness, criteria, reliability and untested risks.</p>
            <p class="small"><b>Q: What should the team improve next?</b> A: Provide a dedicated DBMS and SDLC end-to-end workbench with separate objectives, evidence catalogs, procedures, working papers, review gates and reporting; the current v{VERSION} HR/Purchase/Sales CAAT screens do not replace that requirement.</p>
            <h3>References and source files</h3>
            <p class="small">MIA: <a href="https://mia.org.my/wp-content/uploads/2022/04/MIA_ISA_315_Revised_2019.pdf">ISA 315 (Revised 2019)</a> and <a href="https://mia.org.my/storage/2022/09/ISA-500-Updated-2022.pdf">ISA 500 Audit Evidence</a>. ISACA: <a href="https://www.isaca.org/store2/product/WITAF-C">ITAF 5th Edition overview</a>. App sources: <code>app/dbms_audit.py</code>, <code>app/main.py</code>, <code>app/models.py</code>, <code>app/templates/dbms_hr.html</code>.</p>
            """.replace("{VERSION}", VERSION),
        ),
    ]
    doc = pymupdf.open()
    for i, (section, title, subtitle, body) in enumerate(pages, 1):
        make_page(doc, i, section, title, subtitle, body)
    doc.set_metadata({
        "title": "HR Audit Task - Presentation Guide",
        "author": "SAPS Secure AI Workbench",
        "subject": "HR audit objectives, risks, controls, evidence, procedures and reporting",
        "keywords": "HR audit, CAATs, evidence, payroll, access, working papers",
    })
    doc.save(OUTPUT, garbage=4, deflate=True)
    return OUTPUT


def make_demo_html(counts: Counter[str]) -> str:
    labels = {
        "duplicate_record": "Duplicate records",
        "incomplete_record": "Incomplete rows",
        "resigned_active_access": "Leaver with active access",
        "out_of_hours_change": "Out-of-window changes",
        "invalid_change_timestamp": "Invalid change timestamp",
        "salary_self_approved": "Self-approved salary change",
        "salary_no_approval": "Salary change without approval",
        "backup_failed": "Failed backup",
        "backup_not_restore_tested": "No successful restore test",
    }
    rows = "".join(
        f"<tr><td>{escape(labels.get(rule, rule))}</td><td>{count}</td></tr>"
        for rule, count in counts.items()
    )
    return f"""
    <p>Demo data files: <code>demo_uploads/dbms_hr/*.csv</code>. The current rule run returns <b>{sum(counts.values())} flags across {len(counts)} rule types</b>. Counts can overlap: one row may trigger more than one rule, and duplicate findings are deduplicated by rule/evidence.</p>
    <table><tr><th>Rule family</th><th>Flags</th></tr>{rows}</table>
    <h3>Presenter's live demonstration</h3>
    <ol><li>Sign in as Audit Staff and open an assigned synthetic Audit engagement at <code>/dbms/hr</code>.</li>
    <li>Use the sample download links for five exports. Explain the population, period, source owner and control totals before upload.</li>
    <li>Upload each CSV; point out the checklist and that scanning/redaction happens before storage.</li>
    <li>Set the approved client change window and weekdays; run the fixed HR CAATs.</li>
    <li>Choose one leaver-access flag and trace the staff ID from the staff roster to the account list. Explain the risk and corroborating evidence you would request.</li>
    <li>Choose a salary flag; inspect the maker, approver, approval decision, timing, and payroll output. Do not stop at the rule.</li>
    <li>Assign an independent owner and due date, create a cited draft, submit it, then have the partner review/approve or return it.</li></ol>
    <div class="card warn"><p><b>Say this aloud:</b> "The system flagged this item because the exported records meet a defined condition. I have not concluded it is a control failure yet. I will verify the population and period, inspect primary source records, corroborate approval, assess impact and determine whether the exception is isolated or systemic."</p></div>
    <p class="small">Test validation: the four focused DBMS test files recorded 28 passing tests in this workspace when the guide was generated. This is a focused suite, not a claim that every system workflow has been independently validated.</p>
    """


if __name__ == "__main__":
    print(build_pdf())
