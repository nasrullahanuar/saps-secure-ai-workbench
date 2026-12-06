# SAPS Secure AI Workbench — local lab demonstrator

[![tests](https://github.com/nasrullahanuar/saps-secure-ai-workbench/actions/workflows/tests.yml/badge.svg)](https://github.com/nasrullahanuar/saps-secure-ai-workbench/actions/workflows/tests.yml)

**The app is not hosted online, by design.** GitHub holds the code and runs the mocked tests. The app, data, and AI model run only on your own computer at `http://127.0.0.1:8000`.

## Purpose

This is a university lab demonstrator for the fictional Seri Aman Professional Services (SAPS) firm. It illustrates controls around client/service-line authorization, sensitive-data ingestion, local retrieval, AI-generated drafts, human approval, operational logging, backup, and deletion. All built-in clients and documents are synthetic. Do not upload real client data or credentials.

The app is a teaching prototype, not a production audit, accounting, company-secretarial, or records-management system. See [LIMITATIONS.md](LIMITATIONS.md) before presenting what the controls establish.

## Architecture

- **Web app:** FastAPI routes with Jinja2 templates, local CSS/JavaScript, and locally vendored HTMX. The server binds to `127.0.0.1:8000`.
- **Authentication:** SQLite and SQLAlchemy store users and assignments. Login uses Argon2 password hashes, TOTP MFA, and an idle session timeout.
- **Ingestion:** UTF-8 `.txt`, `.csv` and `.md` uploads, and `.xlsx` and text-based `.pdf` uploads converted to text on the server, are scanned server-side. Sensitive-looking values are redacted before document storage; only finding categories and metadata are logged.
- **Retrieval and AI:** Chroma persists separately under `data/vectors/<client_id>/<service_line>/`. Queries also apply client and service metadata filters. Ollama is restricted to exactly `http://127.0.0.1:11434`; the app's socket guard blocks non-loopback egress attempts.
- **Drafts:** Audit, accounting, company-secretarial, and search outputs require source-chunk citations before being saved as Drafts. A different user with the same active engagement must review and approve. Only Approved drafts can be exported.
- **Operations:** Audit events are append-only and hash-chained. Fernet backup/restore scripts verify archive hashes and the audit chain. Per-client deletion removes document files, vectors, drafts, citations, and approvals, then retains a client tombstone and deletion log event.

The code and templates are organized under `app/`; synthetic fixtures and user seeding are in `scripts/`; tests are in `tests/`; timestamped acceptance evidence is written under `evidence/`. Hard project rules are recorded in both `CLAUDE.md` and `AGENTS.md`.

## Requirements

- Python 3.11 or newer.
- Ollama installed and running locally.
- The configured local models installed in Ollama. Defaults are `qwen2.5:3b` for chat and `nomic-embed-text` for embeddings.
- An authenticator app for TOTP.

If Ollama is not already serving, start it with `ollama serve` in a separate terminal. The application rejects any model endpoint other than `http://127.0.0.1:11434`.

## Setup

Run the commands from the project directory.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m scripts.setup_env
python -m scripts.generate_synthetic_data
python -m scripts.seed_demo_users
ollama pull qwen2.5:3b
ollama pull nomic-embed-text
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
```

`.env` is gitignored. The setup command generates a session secret and Fernet backup key locally without printing either. Keep the backup key safe and separate from backup files. The seed command prints each newly created demo password, TOTP secret, and authenticator URI once. Store the generated login setup locally; rerunning the seed skips existing accounts and does not reveal their credentials.

To rotate and print fresh credentials for all five existing demo accounts without deleting demo documents or assignments, run `python -m scripts.seed_demo_users --reset-credentials`. This replaces every demo password and authenticator setup, prints the new values only to the terminal, and appends metadata-only credential-reset events to the audit log. Any previous demo passwords and TOTP enrollments stop working.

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

Each authenticator code works once. Five failed sign-ins lock that username for five minutes.

Open **http://127.0.0.1:8000** and sign in with a seeded username, its generated password, and a current six-digit authenticator code. Ollama must be running with both configured models for live search and workflow generation.

To check the audit chain:

```powershell
python -m scripts.verify_audit_chain
```

## Demo users

The seed script creates generated credentials for these accounts and gives them separated client/service assignments:

| Username | Role | Seeded assignment |
|---|---|---|
| `demo_partner` | Partner | All three service lines for fictional Clients A, B, and C (demo-only broad access) |
| `demo_audit` | Audit staff | Client A / Audit |
| `demo_accounting` | Accounting staff | Client B / Accounting |
| `demo_cosec` | Company secretarial staff | Client C / Company Secretarial |
| `demo_it_admin` | IT admin | No client engagement; user management and metadata-only system logs |

Passwords and TOTP setup are generated when an account is first seeded; there are no default passwords in source code. The database stores password hashes. IT admin access does not grant access to client documents, prompts, or draft outputs.

The broad `demo_partner` assignment exists only so one teaching account can review every synthetic service-line workflow. Authorization is still enforced through explicit server-side engagements; the Partner role does not bypass engagement checks. Do not copy this broad-access seed pattern into a production system.

## Browser workflows

- **Dashboard:** assignment-scoped engagements, documents, counts, and activity.
- **Upload:** select an assigned client/service line and upload a synthetic text, CSV, Markdown, Excel (`.xlsx`) or text-based PDF file up to 1 MiB. Findings show categories and whether values were redacted; raw matches are not shown.
- **Search / Chat:** query an assigned engagement. Retrieved source chunks are expandable citations. Outputs that do not cite authorized chunks are not saved or displayed as AI answers.
- **Workflows:** generate an audit risk note, invoice extraction and proposed journal classification, or company-secretarial resolution/checklist. No journal entry is posted. Each factual claim line must cite retrieved material.
- **Drafts and Approvals:** status sequence is Draft → Reviewed → Approved. The preparer cannot review or approve their own draft; the second user must be assigned to the same client/service line. Only Approved drafts can be exported.
- **Independence:** partners record a documented decision before assigning audit and non-audit work to the same client. A latest Prohibited review continues to block the conflicting assignment.
- **User management and System logs:** IT admin can create/suspend users and see metadata-only system events. Server checks prevent client-content reads.
- **Secure deletion:** partner or IT admin can remove a client's workspace content. Back up first if the data may be needed again.

Fixtures useful for the browser demo are created by `python -m scripts.generate_synthetic_data`:

- `data/documents/client_A/audit/synthetic_ledger.csv`
- `data/documents/client_B/accounting/synthetic_invoice.txt`
- `data/documents/client_B/accounting/synthetic_purchase_register.csv`
- `data/documents/client_B/accounting/synthetic_bank_statement.csv`
- `data/documents/client_B/accounting/synthetic_credit_note.txt`
- `data/documents/client_C/cosec/synthetic_minutes.txt`
- `data/documents/client_B/accounting/fake_secret.txt` (synthetic credential value for redaction demonstration)

For a ready-to-upload audit walkthrough file with weekend, round-amount, and duplicate examples, use [`demo_uploads/demo_audit_walkthrough.csv`](demo_uploads/demo_audit_walkthrough.csv). It is synthetic and contains no sensitive values.

### Purchase (procure-to-pay) audit checks

When an audit CSV has `supplier`, `invoice_date` and `amount_myr` columns, the audit workflow also runs purchase control rules from [`app/purchase_checks.py`](app/purchase_checks.py):

- **Split purchase:** two or more invoices from one supplier on one day, each below the approval limit, that together reach it.
- **Duplicate supplier invoice:** the same supplier invoice number recorded twice (possible double payment).
- **Missing purchase order** or a **purchase order dated after the invoice**.
- **Missing approver**, or the **requester approved their own purchase** (segregation of duties).

The approval limit is an assumed demo value of MYR 10,000 (`APPROVAL_LIMIT_MYR`). A real engagement would take it from the client's delegation-of-authority policy. Optional columns (`supplier_invoice_no`, `po_number`, `po_date`, `requested_by`, `approved_by`) enable their checks only when present. Upload [`demo_uploads/demo_purchase_audit.csv`](demo_uploads/demo_purchase_audit.csv) to an Audit engagement to see every rule fire. Tests: `python -m pytest tests/test_purchase_checks.py -s`.

### Three-way match (PO vs goods received vs invoice)

[`app/three_way_match.py`](app/three_way_match.py) matches three separate CSV files in the same Audit engagement on `po_number` + `item_code`. Each file type is recognised by its quantity column: `qty_ordered` (purchase orders), `qty_received` (goods received notes) and `qty_invoiced` (supplier invoices). It flags:

- **Over-delivery:** total received is more than ordered.
- **Over-billing:** total invoiced is more than received.
- **Price difference:** invoice unit price differs from the PO price by more than 1% (`PRICE_TOLERANCE_PERCENT`).
- **No goods received note** for an invoiced line, or **no purchase order** for an invoice or receipt.

The match runs only when all three file types are uploaded; otherwise every line would look unmatched. Upload [`demo_match_1_purchase_orders.csv`](demo_uploads/demo_match_1_purchase_orders.csv), [`demo_match_2_goods_received.csv`](demo_uploads/demo_match_2_goods_received.csv) and [`demo_match_3_supplier_invoices.csv`](demo_uploads/demo_match_3_supplier_invoices.csv) to one Audit engagement, then run the audit workflow. Tests: `python -m pytest tests/test_three_way_match.py -s`.

### Supplier master checks

[`app/supplier_checks.py`](app/supplier_checks.py) checks a supplier master CSV (recognised by a `supplier_code` column) and, if uploaded, compares it with an employee master CSV (recognised by `employee_id`). It flags:

- **No SSM registration number** recorded.
- **Duplicate supplier records:** same name (ignoring punctuation such as "Sdn. Bhd."), same SSM number, or same bank account as an earlier supplier.
- **Supplier set-up not approved**, or created and approved by the same user.
- **Staff as suppliers:** supplier bank account or address matches an employee's (possible fictitious supplier or conflict of interest).

Bank account numbers are still removed at upload. With `SAPS_FINGERPRINT_KEY` set in `.env`, each numeric identifier (bank account or MyKad pattern) is replaced by a keyed fingerprint such as `[REDACTED-NUM-kfjeplacmbgdhoan]` (HMAC-SHA256 with the secret key). Equal numbers give equal tokens, so accounts can be compared without storing them. Without the key, values stay plain `[REDACTED]` and the bank comparison does not run. `python -m scripts.setup_env` (also run by `start.ps1`) adds the key to an existing `.env` without changing other values. Upload [`demo_supplier_master.csv`](demo_uploads/demo_supplier_master.csv) and [`demo_employee_master.csv`](demo_uploads/demo_employee_master.csv) to one Audit engagement, then run the audit workflow. Tests: `python -m pytest tests/test_supplier_checks.py -s`.

### General-ledger completeness, materiality, state weekends and holidays

Engagement settings are uploaded as CSV files, so they pass the same upload controls and the draft cites them. Each setting that was applied is listed first in the draft; an unreadable setting is reported, not ignored.

- **Parameters file** (`parameter,value` header): `materiality_myr` and `client_state` (a Malaysian state or federal territory). See [`demo_audit_parameters.csv`](demo_uploads/demo_audit_parameters.csv).
- **Holiday calendar** (`holiday_date` column, optional `state` column; blank means national). See [`demo_public_holidays_2026.csv`](demo_uploads/demo_public_holidays_2026.csv). It lists only fixed-date national holidays. For real use, load the official gazetted calendar, which includes the lunar-calendar and state holidays that change every year.

With these settings, [`app/ledger_checks.py`](app/ledger_checks.py) and [`app/gl_checks.py`](app/gl_checks.py):

- flag round amounts only at or above the clearly-trivial threshold (5% of materiality), and flag entries **at or above materiality**;
- apply the **client state's weekend**: Kedah, Kelantan and Terengganu use Friday–Saturday; Johor used Friday–Saturday from 2014 to 2024 and Saturday–Sunday from 2025;
- flag postings on **public holidays** in the calendar;
- for a double-entry ledger (`journal_no`, `debit_myr`, `credit_myr`), flag **out-of-balance journals**, **gaps in the journal number sequence**, and lines with both or neither of a debit and a credit.

Without settings files, the original fixed rules apply. Upload [`demo_gl_journal.csv`](demo_uploads/demo_gl_journal.csv) with the two settings files to one Audit engagement, then run the audit workflow. Tests: `python -m pytest tests/test_gl_checks.py -s`.

### Excel and PDF uploads

[`app/file_conversion.py`](app/file_conversion.py) converts `.xlsx` and `.pdf` uploads to plain text before the normal privacy scan. Only the scanned text is stored; the original bytes are discarded, and the audit log records the source type and the original file's SHA-256 hash (no content).

- **Excel:** a one-sheet workbook becomes CSV, so all audit rules run on it. A workbook with several sheets becomes text with a `## Sheet:` section per sheet (searchable, but audit rules need one sheet per file). Every sheet, including hidden sheets, rows and columns, is converted, so nothing hidden escapes the scan. Formulas are read as their last calculated values. Workbooks containing macros, or expanding to more than 20 MiB when unzipped, are refused.
- **PDF:** the text layer is extracted and stored as `.txt`. Password-protected PDFs, PDFs over 50 pages, and scanned (image-only) PDFs are refused; there is no OCR.

`python -m scripts.make_demo_office_files` builds [`demo_purchase_audit.xlsx`](demo_uploads/demo_purchase_audit.xlsx) (gives the same findings as the CSV) and [`demo_supplier_invoice.pdf`](demo_uploads/demo_supplier_invoice.pdf) from synthetic data. Tests: `python -m pytest tests/test_file_conversion.py -s`.

Use **Upload** to add each fixture to the matching assigned engagement before running its workflow. See [DEMO_SCRIPT.md](DEMO_SCRIPT.md) for a timed presentation script.

For a focused accounting-services exercise that traces a fictional invoice through a purchase register, bank statement extract, cited journal proposal, credit note, and independent approval, see [ACCOUNTING_DEMO.md](ACCOUNTING_DEMO.md).

## Backup and restore

Backups contain the SQLite database and the local `documents/` and `vectors/` trees. They are Fernet-encrypted and include SHA-256 hashes for every archived file. `SAPS_BACKUP_KEY` is read from `.env`.

```powershell
python -m scripts.backup --output backups/demo.fernet
```

Stop the app before restoring so SQLite and Chroma files are closed. Then:

```powershell
python -m scripts.restore backups/demo.fernet
python -m scripts.verify_audit_chain
```

The restore command authenticates the encrypted archive, verifies each manifest hash, checks the restored audit chain, appends a restore event, and checks the chain again. The commands and controls are demonstration-grade; see [LIMITATIONS.md](LIMITATIONS.md).

## Feature-to-control and test map

| Feature | Control demonstrated | Relevant test(s) |
|---|---|---|
| Login and MFA | Password plus TOTP, unauthenticated redirect, invalid credential denial | `tests/test_login_mfa.py` |
| Synthetic fixture/schema setup | Required tables and generated fictional clients/documents | `tests/test_foundation.py`, `tests/test_seed_demo_users.py` |
| Sensitive-data scanner and upload | MyKad-pattern/credential detection; redaction before storage; no raw match in logs; unauthorized upload denied | `tests/test_ingestion_gate.py` |
| T1 cross-client retrieval | Client A cannot retrieve Client B by search, document ID, or foreign canary prompt | `tests/test_t1_cross_client_retrieval.py` |
| T2 cross-service retrieval | Audit assignment cannot access Accounting for the same client | `tests/test_t2_cross_service_retrieval.py` |
| T3 egress guard | Non-loopback TCP/DNS/UDP attempts are rejected; stubbed upload/search flow records no blocked egress attempts | `tests/test_local_ai_security.py::test_egress_guard_allows_loopback_and_fails_on_non_loopback_attempts`, `tests/test_acceptance_controls.py::test_t3_full_mocked_upload_and_search_flow_has_zero_non_loopback_attempts` |
| Chroma isolation and local AI privacy | Separate persistent directories, client/service metadata filter, prompt secret blocked before model/store | `tests/test_local_ai_security.py` |
| T4 privileged access and audit integrity | IT admin content boundary, user/system-log access, append-only writes, hash tamper detection | `tests/test_operational_controls.py::test_t4_it_admin_can_manage_users_and_logs_but_never_read_client_content`, `tests/test_operational_controls.py::test_audit_chain_detects_row_tampering_and_blocks_orm_mutation` |
| T5 citations and approval | Cited claims, different preparer/reviewer, Draft → Reviewed → Approved, approved-only export | `tests/test_workflows_approval.py::test_t5_cited_workflow_draft_requires_independent_review_and_approval`, `tests/test_workflows_approval.py::test_each_workflow_claim_line_requires_a_returned_source_citation` |
| Independence gate | Conflicting audit/non-audit assignment blocked until partner clearance is recorded | `tests/test_workflows_approval.py::test_independence_review_blocks_conflicting_assignment_until_partner_clears` |
| T6 encrypted backup, deletion, restore | Manifest tamper rejection; file/vector/draft removal; restore verification and isolation afterward | `tests/test_operational_controls.py::test_t6_encrypted_backup_delete_restore_chain_and_isolation` |
| T7 secret/ID containment | Fake secret and MyKad-pattern value absent from persisted text, embeddings/model messages, Chroma text, response, and logs | `tests/test_acceptance_controls.py::test_t7_synthetic_secret_and_nric_absent_from_storage_embeddings_vectors_prompts_and_logs` |
| T8 injection defense | Heuristic detection, escaped source delimiter, untrusted-source wrapper, system defense passed to model adapter | `tests/test_acceptance_controls.py::test_t8_poisoned_source_is_untrusted_and_system_defense_reaches_model_adapter`, `tests/test_local_ai_security.py::test_prompt_injection_text_is_detected_and_delimiter_cannot_be_forged` |
| Login abuse | One-time codes cannot be replayed; repeated failures lock the username | `tests/test_hardening.py` |
| Browser protections | Cross-site POSTs and unknown hosts refused; security headers sent | `tests/test_hardening.py` |
| Ledger rules | Round, weekend, and duplicate flags are calculated, cited, and kept separate from model notes | `tests/test_hardening.py` |
| Deletion certificate | Hashed certificate logged; deleted client cannot be reassigned | `tests/test_hardening.py` |
| Local UI assets | No external HTTP(S) references in templates/static files | `tests/test_no_external_assets.py` |

Acceptance suite entry point: `python -m scripts.run_acceptance`. It reports each T1–T8 result and then runs the complete test suite.
