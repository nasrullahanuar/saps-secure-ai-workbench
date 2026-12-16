# SAPS Secure AI Workbench — local lab demonstrator

[![tests](https://github.com/nasrullahanuar/saps-secure-ai-workbench/actions/workflows/tests.yml/badge.svg)](https://github.com/nasrullahanuar/saps-secure-ai-workbench/actions/workflows/tests.yml)

**The default setup runs locally at `http://127.0.0.1:8000`.** GitHub holds the code and runs the mocked tests. A hosted demo can expose the browser interface over HTTPS while FastAPI and Ollama communicate on the same server over loopback.

## Purpose

This is a university lab demonstrator for the fictional Seri Aman Professional Services (SAPS) firm. It illustrates controls around client/service-line authorization, sensitive-data ingestion, local retrieval, AI-generated drafts, human approval, operational logging, backup, and deletion. All built-in clients and documents are synthetic. Do not upload real client data or credentials.

The app is a teaching prototype, not a production audit, accounting, company-secretarial, or records-management system. See [LIMITATIONS.md](LIMITATIONS.md) before presenting what the controls establish.

## Architecture

Open **Profile → User Manual** for task instructions and embedded workflow diagrams. IT administrators can open **System Documentation** from the sidebar or profile menu. The footer shows the running version and links to its release history.

### Malaysian references

The lab supports source-based journal proposals, evidence review and versioned approval for synthetic exercises. The applicable reporting framework and period determine recognition, measurement, classification and disclosure. An in-app approval records an internal decision for the submitted version. Consult the authoritative editions for a real engagement. [MASB reporting frameworks](https://www.parlimen.gov.my/ipms/eps/2025-08-26/ST.137.2025%20-%20ST137.2025.pdf#page=57) · [MIA Malaysian Approved Standards on Auditing](https://mia.org.my/storage/2022/04/MIA_Malaysian_Approved_Standards_on_Auditing_Part_1.pdf) · [IAASB standards and pronouncements](https://www.iaasb.org/standards-pronouncements)

Use ISACA ITAF for IT audit planning, performance and reporting context. Specialized reports use selected COBIT 2019 objectives for database controls and release governance. The guide also identifies relevant NIST control and assessment guidance where adopted by the engagement. [ISACA ITAF 5th Edition](https://www.isaca.org/store2/product/WITAF-C?category=shop-all) · [ISACA COBIT continuity and security objectives](https://www.isaca.org/resources/news-and-trends/industry-news/2020/evaluating-business-service-continuity-and-availability-using-cobit-2019) · [ISACA COBIT DevOps objectives](https://www.isaca.org/resources/news-and-trends/industry-news/2022/maximizing-the-benefits-of-devops-using-cobit) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [NIST SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final)

### Release maintenance

Update `app/templates/user_manual.html` and the affected task guide alongside user-visible changes, and `app/templates/system_documentation.html` alongside technical changes. For runtime changes, increment `project.version` in `pyproject.toml` and prepend a dated entry with the same version to `app/releases.toml`. After staging, run `python -m scripts.check_release --base HEAD`. CI checks the same requirements against the comparison branch. Set `SAPS_BUILD_REVISION` to the full Git commit at deployment to display its short identifier on the version page.

### Components

- **Web app.** FastAPI, Jinja2, local CSS and JavaScript, and vendored HTMX. The lab server binds to loopback.
- **Identity and access.** SQLite stores accounts and client/service assignments. Argon2 password verification, session expiry, account state, roles, and the relevant assignment guard protected actions. TOTP MFA is required by default. Account status changes, role changes, recovery, and database restore revoke affected sessions.
- **Document handling.** Server-side extraction and scanning redact detected values before storage. Chroma separates indexes by client and service line and filters query results by scope.
- **Local AI.** The app uses Ollama at `http://127.0.0.1:11434` and applies a Python socket egress guard. Departmental workflows save cited reports for independent review.
- **App help and audit reminders.** The signed-in help assistant answers from the manuals available to that role using the local Ollama model; it has no client-document retrieval. Audit Staff can set task due dates and see overdue or next-seven-day reminder dots in the dashboard, navigation and task list.
- **Operations.** Hash-chained audit logs, role-restricted encrypted backup and offline recovery, and separate partner authorization and IT execution for client deletion.

Application code and templates are under `app/`, fixtures and maintenance commands under `scripts/`, and tests under `tests/`. The acceptance runner writes filtered reports to `evidence/`.

## Requirements

- Python 3.11 or newer. This workspace was tested with Python 3.12.
- Ollama installed and running locally.
- Install the Ollama models selected in `.env`. This workspace uses `qwen2.5:3b` for general AI, `nomic-embed-text` for embeddings, and `gemma3:latest` for System Audit AI. An empty audit model setting uses the general model.
- An authenticator app when MFA is required.

If Ollama is not already serving, start it with `ollama serve` in a separate terminal. The application rejects any model endpoint other than `http://127.0.0.1:11434`.

## Setup

Collaborators can clone the project with `git clone https://github.com/nasrullahanuar/saps-secure-ai-workbench.git` and then run `cd saps-secure-ai-workbench`. Each clone uses its own locally generated credentials, authenticator entries and synthetic workspace. The classroom URL serves the host's workspace for the duration of its tunnel.

Run the commands from the directory that contains `app/` and `scripts/`. The setup blocks are for a fresh installation. In the existing workspace, activate the current virtual environment and use the configured database and credentials.

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m scripts.setup_env
python -m scripts.generate_synthetic_data
python -m scripts.seed_demo_users
ollama pull qwen2.5:3b
ollama pull nomic-embed-text
ollama pull gemma3:latest
```

### macOS and Linux

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m scripts.setup_env
python -m scripts.generate_synthetic_data
python -m scripts.seed_demo_users
ollama pull qwen2.5:3b
ollama pull nomic-embed-text
ollama pull gemma3:latest
```

To use the same audit model as this workspace, set `SAPS_OLLAMA_AUDIT_MODEL=gemma3:latest` in `.env`. The file is gitignored. The setup command generates a session secret and Fernet backup key locally without printing either. Keep the backup key safe and separate from backup files. The seed command prints the new demo password and authenticator setup once. Authenticator setup is optional in password-only demo mode. Store the generated login setup locally; rerunning the seed skips existing accounts and does not reveal their credentials.

## Hosted classroom demo

Use a fresh Linux instance with Python 3.11 or newer, Ollama, and persistent storage. Follow the Linux setup steps with a fresh database and generated credentials. Point the public DNS name to the server and configure an HTTPS reverse proxy to forward requests to `127.0.0.1:8000` with the original Host header. Only the reverse proxy needs to accept public web traffic.

In the server's `.env`, set `SAPS_PUBLIC_HOST` to the exact DNS hostname, `SAPS_DEMO_MODE=false`, and `MFA_REQUIRED=true`. Keep the classroom tunnel settings empty. Run FastAPI as an unprivileged service from the project directory, using one worker and trusting forwarded headers from the loopback proxy:

```sh
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1
```

Configure the service to start on boot. Give visitors scoped demo accounts and share their passwords and authenticator enrollment details privately. Use synthetic documents only.

### Temporary free classroom URL

For a short-lived classroom link from a Windows host, install `cloudflared` and run `cloudflared tunnel --url http://127.0.0.1:18190`. Keep that process running and copy its `https://<random>.trycloudflare.com` hostname. In the host's gitignored `.env`, leave `SAPS_PUBLIC_HOST` empty, set `SAPS_CLOUDFLARE_TUNNEL_HOST` to that exact hostname, and set a unique `SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE` of at least 24 characters. Keep `SAPS_DEMO_MODE=false` and `MFA_REQUIRED=true`, then restart FastAPI on `127.0.0.1:18190`. Visitors first enter the tunnel passphrase (`lecturer` is the username), then sign in with an account and its authenticator code. Do not put real client data in the shared workspace.

Once the settings exist in `data/public-demo/deployment.env`, run `powershell -ExecutionPolicy Bypass -File scripts\start_public_demo.ps1` to start the tunnel, update the hostname and restart the app. It keeps the same accounts, passwords and authenticator keys.

Quick Tunnel hostnames are temporary, change when the tunnel restarts, and are intended for testing rather than reliable public hosting. The app and Ollama must remain running on the host PC. Use a persistent Python server and a controlled hostname for a stable deployment.

## Local demo sign-in

For a loopback classroom demonstration, enable password-only sign-in by setting both values in the gitignored `.env`.

```dotenv
SAPS_DEMO_MODE=true
MFA_REQUIRED=false
```

Restart the workbench after changing these settings. Password-only browser sign-in requires a loopback client and a loopback address such as `http://127.0.0.1:8000` or `http://localhost:8000`. Sign in with an existing username and password. The workbench shows **Local demo mode - MFA disabled** and opens the dashboard for that account's role. The audit log records successful and unsuccessful attempts with the authentication method.

To require MFA again, set `MFA_REQUIRED=true` or disable `SAPS_DEMO_MODE`, then restart. Password-only sessions must sign in again. Existing TOTP setups and passwords are preserved. New demo accounts can sign in immediately with a username and password, and their optional authenticator setup is available at creation for future use. IT password recovery in demo mode preserves an existing TOTP setup.

## Run and verify

Run the full test suite and the focused acceptance suite:

```powershell
python -m pytest -q
python -m scripts.run_acceptance
```

The acceptance runner executes T1–T8 and the complete pytest suite. It writes timestamped reports and filtered log excerpts to `evidence/`. The filter keeps test payloads out of those evidence files. T3 is a socket-guard and stubbed app-flow test, not an OS packet capture. T8 verifies the injection defense reaches the model adapter; it does not prove live-model resistance.

Check the three workflows with the real local model (takes a few minutes, uses a temporary database):

```powershell
python -m scripts.live_check
```

Start the app on Windows (creates `.env` if missing and checks Ollama):

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

On macOS or Linux, run `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`.

Each authenticator code works once for sign-in. Five failed sign-ins lock that username for five minutes.

Open **http://127.0.0.1:8000** and sign in with a seeded username and its generated password. If MFA is required, enter the current six-digit authenticator code. Use **System Health** under the IT account to check Ollama availability and the configured model tags.

To check the audit chain:

```powershell
python -m scripts.verify_audit_chain
```

## Registered demo accounts

| Username | Status | Role | Assigned work |
|---|---|---|---|
| `demo_partner` | Active | Partner | Client A / Audit, Client B / Accounting, Client C / Company Secretarial |
| `demo_audit` | Active | Audit Staff | Client A / Audit |
| `demo_accounting` | Active | Accounting Staff | Client B / Accounting |
| `demo_cosec` | Active | Company Secretarial Staff | Client C / Company Secretarial |
| `demo_it_admin` | Active | IT Administrator | System administration |
| `demo_system_audit_97a73e` | Inactive | Audit Staff | Historical Client A / Audit assignment |
| `demo_partner_a832b5` | Inactive | Partner | Historical Client A / Audit assignment |

The two inactive accounts retain their IDs, assignments, and historical attribution. The inactive partner remains the recorded creator of one audit document and preparer of two historical drafts. The account transition preserved existing passwords and MFA settings. A clean seed creates the five primary accounts.

## Permission matrix

All business access is scoped to the matching active client and service-line assignment. Partners can inspect redacted documents cited by reports in their review queue or approved reports. Departmental staff can view and export approved reports in their assigned workspaces.

| Action | Partner | Audit Staff | Accounting Staff | CoSec Staff | IT Administrator |
|---|---|---|---|---|---|
| Upload working papers or use Search / Chat | Denied | Assigned Audit | Assigned Accounting | Assigned CoSec | Denied |
| Open a redacted working paper | Cited evidence for assigned reports | Assigned Audit | Assigned Accounting | Assigned CoSec | Denied |
| System Audit AI | Denied | Assigned Audit | Denied | Denied | Denied |
| Accounting AI | Denied | Denied | Assigned Accounting | Denied | Denied |
| Compliance AI | Denied | Denied | Denied | Assigned CoSec | Denied |
| Prepare drafts, revise rejected reports, submit | Denied | Own Audit reports | Own Accounting reports | Own CoSec reports | Denied |
| Review, approve, or reject a submitted report | Assigned reports from another preparer | Denied | Denied | Denied | Denied |
| View or export approved reports | Assigned reports | Assigned Audit | Assigned Accounting | Assigned CoSec | Denied |
| Assign engagements and record independence decisions | Allowed | Denied | Denied | Denied | Denied |
| Manage accounts, system logs, Ollama health, backup and restore | Denied | Denied | Denied | Denied | Allowed |
| Authorize client workspace deletion | Assigned client | Denied | Denied | Denied | Denied |
| Execute client workspace deletion | Denied | Denied | Denied | Denied | Separate recorded partner authorization required |

## Report and document workflow

1. Staff select an assigned engagement and upload synthetic PDF, DOCX, XLSX, CSV, TXT, or Markdown files up to 1 MiB. The scanner redacts detected sensitive values before storage. Scanned PDF pages require a local Tesseract language-data directory configured through `TESSDATA_PREFIX`.
2. The staff member selects the department's AI or **Search / Chat** and saves a working draft with source citations. System Audit AI assesses activity, risks, controls and preliminary procedures from one document of up to 44,000 UTF-8 bytes. Accounting AI analyzes invoice and receipt data and labels balanced journal entries as unposted proposals. Compliance AI quotes documented dates and requirements and places suggestions in a professional verification checklist.
3. In **My Drafts**, the preparer checks the source citations and submits. The system records a snapshot of the submitted content and citations. The report moves from **Draft** to **Submitted**.
4. An independently assigned partner opens **Approvals**, checks the content against the supporting evidence, and selects **Start review**. The report is now **Under Review**. Approval releases that version through the approved-report export. Rejection requires review comments.
5. The original preparer revises a rejected report and resubmits it as a new version. Previous submissions, citation snapshots, decisions, and comments remain available in report history. System Audit revisions use the structured JSON editor. A historical legacy review must be resubmitted before it can enter the current approval process.

### Example uploads

| Engagement | File | What to show |
|---|---|---|
| Audit | [Audit walkthrough CSV](demo_uploads/demo_audit_walkthrough.csv) | Weekend and round-amount activity, duplicates, controls and preliminary procedures |
| Audit | [DBMS working paper](demo_uploads/demo_dbms_audit.txt) | Privileged access, database change approval, log review and recoverability |
| Audit | [SDLC working paper](demo_uploads/demo_sdlc_audit.txt) | Trace a release from approved requirements through review, testing, user acceptance and deployment |
| Audit | [HR leaver working paper](demo_uploads/demo_hr_leaver_audit.txt) | Inspect offboarding and retained system access |
| Audit | [Purchases working paper](demo_uploads/demo_purchases_audit.txt) | Investigate missing receipt evidence and payables cutoff |
| Audit | [Sales working paper](demo_uploads/demo_sales_audit.txt) | Investigate revenue cutoff, sales completeness and a subsequent credit note |
| Audit | [DBMS change working paper](demo_uploads/demo_dbms_change_audit.txt) | Compare authorization with implementation records |
| Audit | [SDLC traceability working paper](demo_uploads/demo_sdlc_traceability_audit.txt) | Trace an approved requirement to release-specific evidence |
| Accounting | `data/documents/client_B/accounting/synthetic_invoice.txt` | Cited extraction of subtotal, tax, and total |
| Accounting | Synthetic invoice and ledger CSVs using the columns below | Duplicate and reconciliation checks |
| CoSec | `data/documents/client_C/cosec/synthetic_minutes.txt` | Draft resolution, source-stated training reminder, and verification questions |
| Accounting | `data/documents/client_B/accounting/fake_secret.txt` | Redaction of a fictional credential before storage |

Run `python -m scripts.generate_synthetic_data` to create the generated samples. Use **Upload** to register each file with its matching engagement. Accounting reconciliation accepts up to 250 rows per engagement. Use `supplier,invoice_number,currency,invoice_total` for invoice CSVs and `supplier,invoice_number,currency,posted_amount` for ledger CSVs. The check matches supplier, invoice reference, and currency, then compares decimal amounts when each side has one eligible row.

To draft DBMS or SDLC audit procedures, open the matching working paper under **System Audit AI**, select its **Audit focus**, and choose **Generate Audit Procedures**. Verify the cited observation, perform the evidence checks, and submit the reviewed draft. These workflows use registered working papers as evidence and preserve the focus through partner approval and export.

Audit procedure generation is queued so the browser does not wait on a long Ollama request. Keep the page open for its progress update; open the completed draft from **My Drafts**. If the task reports a timeout, retry with a smaller paper and ask IT to check the local Ollama model if it repeats.

For purchases and sales, choose the corresponding audit focus. The draft identifies evidence to obtain by assertion. Review the extent of testing, the quality of the underlying records, and any unresolved discrepancies before concluding. [MIA ISA 330](https://mia.org.my/wp-content/uploads/2022/04/MIA_ISA_330.pdf) · [MIA ISA 500](https://mia.org.my/wp-content/uploads/2022/04/ISA_500.pdf)

For additional synthetic accounting scenarios, see [ACCOUNTING_DEMO.md](ACCOUNTING_DEMO.md).

### DBMS audit of HR, sales, purchasing and stock data

Open **DBMS Audit** (`/audit/dbms`, Audit Staff and partners). The page explains the five main areas (access, change, audit trail, data integrity, backup and recovery), what is examined for each type of data, the documents to request, the audit flow, a client presentation outline, and how a DBMS audit differs from a financial audit.

Audit Staff can also run fixed-rule tests on an uploaded CSV. Use the samples `dbms_trail_hr.csv`, `dbms_trail_sales.csv`, `dbms_trail_purchasing.csv`, `dbms_trail_stock.csv` and the `dbms_ev_*.csv` files in `demo_uploads/`. The tests check office hours, approval, missing log entries and before/after values, plus rules for each area. The result is a draft that the auditor must evaluate and a partner must approve. The code is in `app/dbms_tests.py`; run `python -m pytest tests/test_dbms_audit.py` to check it.

### Department audit programmes and evidence packs

`app/audit_programs.py` defines one audit programme each for HR, Sales, Purchasing, DBMS and SDLC: the client roles audited, assertions, core and supplementary evidence, accepted criteria and standard references. Each programme has a synthetic evidence pack in `demo_uploads/` (files named `hr_ev_*`, `sales_ev_*`, `pur_ev_*`, `dbms_ev_*` and `sdlc_ev_*`, plus the working papers above) with deliberate exceptions to find.

The server applies a decision standard to every procedure: **No exception** needs every core evidence item and at least two linked evidence documents; **Exception** needs at least one core evidence item; the criterion source must be accepted for the department. **Audit Coverage** (`/audit/coverage`, Audit Staff and partners only) shows what has been audited per department.

To preload the packs into a workspace's Client A audit engagement, run `python -m scripts.load_audit_evidence_packs --username demo_audit --client SYNTH-A`. It uses the ingestion scanner, logs each file in the audit chain and skips files already loaded. Run `python -m pytest tests/test_audit_programs.py` to check the decision standard; evidence is written to `evidence/`.

Each role has its own manual at **Profile → User Manual** (`app/templates/manuals/<role>.html`), including a system implementation table and a DBMS and SDLC section.

## Company Secretarial AI Workbench

Open **CoSec AI** using an active CoSec staff account. The dashboard shows the signed-in staff member's assigned engagements, documents, and report activity, plus the compliance tasks and approved reports visible in those engagements. Potential exceptions count reports with a flagged evidence gap or inconsistency.

1. Upload `data/documents/client_C/cosec/synthetic_minutes.txt` under Client C / CoSec. **Corporate Documents** shows the detected type. The upload still uses the existing extraction and redaction controls.
2. Open **CoSec AI** and select up to four documents from one engagement. The app generates a cited draft from the selected redacted text using the configured local general model. This route uses no embedding search. Expand the sections for extracted information, documented decisions, evidence gaps, proposed resolution and professional verification. A source reference identifies the exact document and excerpt used.
3. If a qualified staff member has independently verified a regulatory requirement and its applicability, select the source document, enter the exact excerpt and the evidence phrase to look for, and confirm verification. The report shows where that phrase appears in the other selected records. The workbench leaves the legal conclusion to the reviewer.
4. In **Corporate Documents**, choose **Extract dates** to create a task from an explicit source date. **Compliance Calendar** also supports internal deadlines and manually entered statutory deadlines with a source reference and staff confirmation. Assign a task to yourself or an active CoSec colleague on the same engagement. The backend calculates Upcoming, Due Today, Overdue or Completed using Malaysia time. The assigned staff member records completion and supporting evidence.
5. Submit from **My Drafts**. The report enters **Pending Approval** only when an active partner is assigned to that CoSec engagement. Partners review by department in **Approvals**. Staff use **Approval Status** for decisions and comments, revise rejected reports, and resubmit a new version. **Approved Reports** provides an HTML download with the preparer, reviewer, approval date, version and source references. Approval is internal.

| CoSec action | CoSec staff | Assigned partner | Other staff or IT administrator |
|---|---|---|---|
| View CoSec engagements, working papers, calendar and scoped Search / Chat | Assigned CoSec engagements | Cited evidence for reports under review or approved | Denied |
| Analyze corporate documents and submit or revise reports | Prepare and submit own reports | Review only | Denied |
| Create or assign calendar tasks and record completion | Same engagement. Completion by the assignee. | Denied | Denied |
| Start review, approve, reject | Denied | Assigned submissions from another preparer | Denied |
| View and download approved CoSec reports | Assigned CoSec engagements | Assigned CoSec engagements | Denied |

Document detection and date extraction rely on visible redacted text. Selected documents may omit supporting evidence. A staff-verified source comparison checks mentions of the supplied evidence phrase and does not determine statutory compliance. The CoSec report and calendar never calculate statutory deadlines from rules.

### CoSec database upgrade

Apply the additive migration to an existing database after backing it up.

```powershell
python -m scripts.migrate_cosec data/saps.db
```

The migration adds `corporate_document_profiles` for detected types and `compliance_tasks` for assignment, deadline source and completion evidence. Existing unprofiled documents appear as unclassified and can still be analyzed. Existing reports use the shared draft, citation, version and approval tables.

## Administration, backup, and recovery

- **User Management** registers accounts, assigns roles, suspends or reactivates users, and recovers credentials after IT re-authentication. Newly generated credentials appear once.
- **System Logs** displays metadata events and the audit-chain result. **System Health** checks the loopback Ollama service and the configured model tags.
- **Deletion Requests** lets an assigned partner record an authorization. A separate IT administrator opens **Secure Deletion** and types `DELETE` to execute it. If execution is interrupted, the workspace remains inaccessible until retry. Completed deletion leaves the client tombstone and audit entries. Previously saved backups remain separate.
- **Backup & Recovery** stores Fernet-encrypted backups locally. They contain the SQLite database and document/vector trees, with SHA-256 digests for archived files. Configure `SAPS_BACKUP_KEY` in `.env`.

An IT administrator may create a backup in the browser or run the following command and authenticate when prompted.

```powershell
python -m scripts.backup --output backups/demo.fernet
```

Stop the app before restore so SQLite and Chroma handles close. Authenticate with an active IT administrator account, then verify the chain before restarting the app. The terminal prompts for TOTP when MFA is required.

```powershell
python -m scripts.restore --confirm-offline backups/demo.fernet
python -m scripts.verify_audit_chain
```

### Existing database upgrades

The workspace database already has the report-version and administration migrations. To upgrade an older copy, stop the app, make and verify a backup, and apply the additive migration to the intended SQLite file.

```powershell
python -m scripts.migrate_administration data/saps.db
```

If that older demo database contains the same two superseded accounts, run the following only after reviewing their historical records and approving the deactivation.

```powershell
python -m scripts.deactivate_redundant_demo_users data/saps.db
```

See [DEMO_SCRIPT.md](DEMO_SCRIPT.md) for the lecturer walkthrough and [LIMITATIONS.md](LIMITATIONS.md) for the scope of the lab's claims.

## Implementation and verification status

The role-specific dashboard, departmental AI, versioned approval workflow, IT administration, and two-person deletion workflow are implemented. Both additive migrations have been applied to the workspace database.

| Verification checkpoint | Observed result on 3 December 2026 |
|---|---|
| Accounts and history | Five active demo accounts and two retained inactive accounts. The original credentials, documents, drafts, citations, and assignments were preserved. |
| SQLite and audit chain | SQLite integrity and foreign-key checks passed. All 16 audit entries verified, including the two deactivations. |
| Configured Ollama models | The loopback endpoint was reachable and all three configured models were installed. |
| Acceptance suite | T1 through T8 passed. The full suite passed all 40 tests with live System Audit AI enabled. |
| Departmental live checks | Accounting and Compliance drafts were generated, submitted, approved, and exported on synthetic data. A balanced and cited MYR 120.00 journal proposal was also verified. |
| Backup, deletion, and restore | Verified on disposable workspaces. No client workspace was deleted or restored in the demonstration database during implementation. |

The acceptance runner writes its report and filtered log under `evidence/`. For the run with the real audit model enabled, set `$env:SAPS_TEST_LIVE_AUDIT = '1'` in PowerShell before running `python -m scripts.run_acceptance`.

## Feature-to-control and test map

| Feature | Control demonstrated | Relevant test(s) |
|---|---|---|
| Login and MFA | Local password-only sign-in, required TOTP outside demo mode, denial logging, logout, expiry, and session re-authentication when MFA returns | `tests/test_login_mfa.py` |
| Synthetic fixture/schema setup | Required tables and generated fictional clients/documents | `tests/test_foundation.py`, `tests/test_seed_demo_users.py` |
| Sensitive-data scanner and upload | MyKad-pattern/credential detection; redaction before storage; no raw match in logs; unauthorized upload denied | `tests/test_ingestion_gate.py` |
| T1 cross-client retrieval | Client A cannot retrieve Client B by search, document ID, or foreign canary prompt | `tests/test_t1_cross_client_retrieval.py` |
| T2 cross-service retrieval | Audit assignment cannot access Accounting for the same client | `tests/test_t2_cross_service_retrieval.py` |
| T3 egress guard | Non-loopback TCP/DNS/UDP attempts are rejected; stubbed upload/search flow records no blocked egress attempts | `tests/test_local_ai_security.py::test_egress_guard_allows_loopback_and_fails_on_non_loopback_attempts`, `tests/test_acceptance_controls.py::test_t3_full_mocked_upload_and_search_flow_has_zero_non_loopback_attempts` |
| Chroma isolation and local AI privacy | Separate persistent directories, client/service metadata filter, prompt secret blocked before model/store | `tests/test_local_ai_security.py` |
| T4 privileged access and audit integrity | IT content boundary, session revocation, account recovery, append-only writes, and hash tamper detection | `tests/test_operational_controls.py::test_t4_it_admin_can_manage_users_and_logs_but_never_read_client_content`, `tests/test_operational_controls.py::test_audit_chain_detects_row_tampering_and_blocks_orm_mutation`, `tests/test_operational_controls.py::test_it_role_changes_and_recovery_revoke_sessions` |
| T5 citations and approval | Cited submissions, partner review, comments on rejection, preparer revision, version-specific approval, and approved-only export | `tests/test_workflows_approval.py::test_t5_cited_workflow_draft_requires_independent_review_and_approval`, `tests/test_workflows_approval.py::test_each_workflow_claim_line_requires_a_returned_source_citation` |
| Departmental reports | Balanced, source-linked proposals, exact decimal reconciliation, quoted corporate dates and filtered generated deadlines | `tests/test_workflows_approval.py` |
| Independence gate | Conflicting audit/non-audit assignment blocked until partner clearance is recorded | `tests/test_workflows_approval.py::test_independence_review_blocks_conflicting_assignment_until_partner_clears` |
| T6 encrypted backup, deletion, restore | Two-person authorization, retry after partial failure, manifest tamper rejection, verified restore, and post-restore isolation | `tests/test_operational_controls.py::test_t6_encrypted_backup_delete_restore_chain_and_isolation`, `tests/test_operational_controls.py::test_partner_authorizes_and_it_retries_partial_deletion` |
| T7 secret/ID containment | Fake secret and MyKad-pattern value absent from persisted text, embeddings/model messages, Chroma text, response, and logs | `tests/test_acceptance_controls.py::test_t7_synthetic_secret_and_nric_absent_from_storage_embeddings_vectors_prompts_and_logs` |
| T8 injection defense | Heuristic detection, escaped source delimiter, untrusted-source wrapper, system defense passed to model adapter | `tests/test_acceptance_controls.py::test_t8_poisoned_source_is_untrusted_and_system_defense_reaches_model_adapter`, `tests/test_local_ai_security.py::test_prompt_injection_text_is_detected_and_delimiter_cannot_be_forged` |
| Login abuse | One-time codes cannot be replayed; repeated failures lock the username | `tests/test_hardening.py` |
| Browser protections | Cross-site POSTs and unknown hosts refused; security headers sent | `tests/test_hardening.py` |
| Ledger rules | Round, weekend, and duplicate flags are calculated, cited, and kept separate from model notes | `tests/test_hardening.py` |
| Deletion certificate | Hashed certificate logged; deleted client cannot be reassigned | `tests/test_hardening.py` |
| Local UI assets | No external HTTP(S) references in templates/static files | `tests/test_no_external_assets.py` |

Acceptance suite entry point: `python -m scripts.run_acceptance`. It reports each T1–T8 result and then runs the complete test suite.
