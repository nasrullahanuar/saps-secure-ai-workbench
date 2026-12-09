# Lecturer demonstration guide

## Prepare the workbench

1. Open the project directory, activate the existing virtual environment, and start the local server.

   ```powershell
   .\.venv\Scripts\Activate.ps1
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

2. Open the loopback address printed by uvicorn. Use the existing local credentials for the five active demo accounts. An explicitly configured password-only classroom session displays **MFA disabled**. Otherwise, use the existing authenticator entries. Keep credentials and recovery screens out of the presentation.
3. Sign in as `demo_it_admin` and open **System Health**. The configured models are `qwen2.5:3b`, `nomic-embed-text`, and `gemma3:latest`. Check that Ollama is reachable and all three are installed.
4. Prepare the reports below before class. Live generation time varies by host. Leave one editable, unsubmitted Accounting report for the review demonstration.

| Sign in as | Upload to the assigned engagement | Prepare |
|---|---|---|
| `demo_audit` | [Audit walkthrough CSV](demo_uploads/demo_audit_walkthrough.csv) | In **System Audit AI**, open the working paper and generate audit procedures. |
| `demo_accounting` | [Invoice workpaper](demo_uploads/accounting_invoice.txt), [invoice CSV](demo_uploads/accounting_invoices.csv), and [ledger CSV](demo_uploads/accounting_ledger.csv) | Generate the cited invoice analysis. Keep the draft for the review walkthrough. The structured checks can run during class. |
| `demo_cosec` | `data/documents/client_C/cosec/synthetic_minutes.txt` | In **CoSec AI**, select the uploaded corporate document and generate a report. |

Run `python -m scripts.generate_synthetic_data` if the sample minutes are missing. Before the presentation, note the URL of an uploaded audit working paper and the ID of the Accounting draft you will submit. Use separate browser profiles if you want to keep multiple accounts signed in during the walkthrough. Each account's actions are described in the [permission matrix](README.md#permission-matrix).

## Five-minute walkthrough

| Time | Role | What to show |
|---|---|---|
| 0:00 to 0:45 | Audit Staff | Sign in with the Audit Staff username and password. Point out the local demo notice. Show **Audit Documents** and **System Audit AI**, then open the prepared procedures. Point to a source excerpt, one control weakness, and a proposed test. The account is scoped to Client A / Audit. |
| 0:45 to 1:40 | Accounting Staff | Open **Accounting AI**. Show the unposted journal proposal and the source citation. Run **Duplicate and reconciliation checks**. The CSVs contain a possible duplicate, a MYR 10.00 difference, and a matching amount. Open `/ai/audit` directly to show the 403 denial. |
| 1:40 to 2:15 | Company Secretarial Staff | Show **Corporate Documents** and the CoSec AI report. Point out the documented training reminder of 2026-11-30 and the separate checklist for professional verification. Open `/ai/accounting` directly to show the 403 denial. |
| 2:15 to 4:20 | Accounting Staff and Partner | Follow the submission, rejection, and resubmission steps below. |
| 4:20 to 5:00 | IT Administrator | Show **System Dashboard**, the five active accounts in **User Management**, and role-denial entries in **System Logs**. Open the audit working paper's direct URL. The server returns 403. Open **Secure Deletion** to show the IT side of the process. |

### Submit, reject, revise, and approve

1. As Accounting Staff, open **My Drafts**, inspect the citation, and select **Submit to partner**. Show **Submitted** and confirm the export action is unavailable.
2. As Partner, open **Management Dashboard**, then **Approvals**. Open the cited invoice, select **Start review**, and show **Under Review**. Select **Reject report** with a concrete comment such as "Clarify the reason for the debit and retain the citation."
3. As the original Accounting preparer, open the rejected report and read the review comment. Edit the explanation, keep the existing source reference, select **Save revision**, then **Resubmit to partner**. Show both submitted versions in report history.
4. As Partner, start review on version 2. Add approval comments if needed and select **Approve report**. Open **Approved Reports** and download it. Show that the export reflects version 2 and still labels the journal as unposted.

### Purchase audit highlight (about 1 minute, optional)

Prepare before class: as `demo_audit`, upload these synthetic files to Client A / Audit, then open **System Audit AI** and click **Generate cited draft** on the **Audit exception risk note** card.

- `demo_uploads/demo_purchase_audit.xlsx` (Excel is converted to CSV, so the rules read it like a CSV)
- `demo_uploads/demo_match_1_purchase_orders.csv`, `demo_match_2_goods_received.csv`, `demo_match_3_supplier_invoices.csv`

In class, open the draft from **My Drafts** and point to two findings under **Rule-based checks (calculated)**:

- **Split purchase:** three invoices from one supplier on one day total MYR 13,450, above the MYR 10,000 approval limit.
- **Three-way match:** a laptop invoiced at MYR 3,450 against a PO price of MYR 3,200 (+7.81%).

Each line cites its source chunk, such as `[D3:C0]`. These are rule-based leads; the auditor still investigates each one, and the draft follows the same submit, review and approve steps as above. See [PURCHASE_AUDIT_WALKTHROUGH.md](PURCHASE_AUDIT_WALKTHROUGH.md) for every check.

### Optional controls and evidence

- **Redaction.** As Accounting Staff, upload the fictional credential sample at `data/documents/client_B/accounting/fake_secret.txt`. Show the finding category and the redacted document.
- **Independent deletion and recovery.** Use a disposable copy or the acceptance test below. The assigned Partner authorizes a client workspace deletion. A separate IT Administrator executes that authorization with the `DELETE` confirmation. The test demonstrates that a failure locks the workspace until retry. A full recovery demonstration uses an encrypted backup and stops the workbench before restore. See [Backup and recovery](README.md#administration-backup-and-recovery).
- **Audit integrity.** The IT account's **System Logs** shows the verification result. Run `python -m scripts.verify_audit_chain` for the command-line result.

```powershell
python -m pytest -q tests/test_workflows_approval.py tests/test_system_audit.py
python -m pytest -q tests/test_operational_controls.py::test_partner_authorizes_and_it_retries_partial_deletion
python -m scripts.run_acceptance
```

The tests use synthetic fixtures and disposable databases. In PowerShell, set `$env:SAPS_TEST_LIVE_AUDIT = '1'` before running `python -m pytest -q tests/test_system_audit.py -k live`. Use [LIMITATIONS.md](LIMITATIONS.md) to explain what the lab demonstrates and where human verification remains necessary.


## Dedicated CoSec walkthrough

1. Sign in as `demo_cosec` and upload [CoSec board minutes](demo_uploads/cosec_board_minutes.txt) to Client C / CoSec. Show the detected **Board meeting minutes** type and open the extracted document.
2. Open **CoSec AI**, select the minutes, and generate a report. Show the fictional company name, meeting date, proposed director appointment, signature placeholders, and the documented consent gap. Point out that the gap concerns the supplied evidence.
3. In **Corporate Documents**, select **Extract dates** for the minutes. Create a task from the documented follow-up date, 3 December 2026. The displayed task status depends on the date you present. Use **Record completion** to attach evidence and enter a completion date.
4. In **My Drafts**, submit the report. Sign in as `demo_partner` and open **Approvals**, then **Company Secretarial Reports**. Start review and reject with a comment asking the preparer to clarify the consent evidence. Switch back to CoSec, open **Approval Status**, revise the rejected report and resubmit it. Show the stored original version and comment.
5. Approve the resubmitted version as the partner. Open **Approved Reports** as CoSec staff and download the HTML report. Show the preparer, reviewer, approval time, citations and internal-only approval wording.
6. While signed in as CoSec staff, visit `/ai/audit`, `/ai/accounting` and `/approvals` directly to demonstrate the server-side denials. To demonstrate the full test scenario, run the command below.

```powershell
python -m pytest -q tests/test_cosec_workbench.py
```
