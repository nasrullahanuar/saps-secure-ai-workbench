# Purchase audit walkthrough (learning guide)

This guide explains how the system audits a purchase department, step by step. All files are synthetic (fictional) and sit in `demo_uploads/`. Every finding quoted below was produced by running the checks on those files. Run them yourself to confirm.

## 1. The purchase cycle and its risks

```
Requisition -> Purchase order -> Goods received -> Supplier invoice -> Payment
```

The audit question is: **can every purchase be traced from an approved need to a correct bill?**
The system checks the purchase order, goods received, supplier invoice, supplier master and journal stages. It does **not** check bank payments.

## 2. How a file moves through the system

1. **Sign in.** Password plus a six-digit authenticator code (MFA).
2. **Upload.** Choose the client and service line, for example Client A / Audit. You can only choose pairs assigned to you in `engagements`, and the server checks this again.
3. **Convert.** Excel (`.xlsx`) and text PDFs are turned into text. Macros, scanned PDFs, corrupt files and other file types are refused and logged.
4. **Privacy scan.** Secrets, MyKad-pattern numbers and bank numbers are redacted *before* anything is stored. Bank numbers become a keyed fingerprint such as `[REDACTED-NUM-...]`, so two records with the same bank account can still be matched without storing the number.
5. **Store.** Only the scanned text is kept. The audit log records metadata (file type, SHA-256 hash, decision), never content.
6. **Run the audit workflow.** On **System Audit AI**, click **Generate cited draft** on the **Audit exception risk note** card. Rule-based checks run on every CSV and one-sheet Excel file for that client.
7. **Draft.** The result is saved as a draft with the banner *AI-generated draft - not audit evidence*. Every line cites its source chunk, for example `[D3:C0]`.
8. **Approve.** The preparer submits the draft to a partner, who starts review, then approves or rejects it with comments. The approver must be a **different** user. Only approved reports can be downloaded.

## 3. The four check groups

### Group 1: Purchase ledger (`app/purchase_checks.py`)
File: `demo_purchase_audit.csv` (or the `.xlsx` version, which gives the same results)

| Check | Why it matters | Demo finding |
|---|---|---|
| Split purchase | Breaking one buy into smaller invoices to stay under the MYR 10,000 approval limit | Lines 3, 4, 5: same supplier, same day, total MYR 13,450.00 |
| Self-approval | The same person requested and approved, a segregation of duties breach | Line 6 |
| Missing PO | No purchase order, so the purchase may not be authorised | Line 7 |
| Missing approver | Nobody approved it | Line 7 |
| PO after invoice | The PO was raised after the bill, so it was approved retrospectively | Line 8: PO dated 2026-10-14 |
| Duplicate invoice number | Possible double payment | Line 9 repeats line 2's invoice number |

### Group 2: Three-way match (`app/three_way_match.py`)
Files: `demo_match_1_purchase_orders.csv`, `demo_match_2_goods_received.csv`, `demo_match_3_supplier_invoices.csv`
Matched on **PO number + item code**. It runs only when all three file types are uploaded, so a missing file never causes false mismatches.

| Check | Demo finding |
|---|---|
| Over-delivery (received more than ordered) | GRN line 5: received 60, ordered 50 |
| Billed for goods not received | Invoice line 3: invoiced 10, received 8 |
| Price differs from PO by more than 1% | Invoice line 4: MYR 3,450.00 vs PO MYR 3,200.00 (+7.81%) |
| No goods received note | Invoice line 5 |
| No purchase order | Invoice line 6 |

### Group 3: Supplier master (`app/supplier_checks.py`)
Files: `demo_supplier_master.csv` plus `demo_employee_master.csv`

| Check | Demo finding |
|---|---|
| No SSM registration number | Supplier line 4 |
| Created and approved by the same user | Supplier line 4 |
| Bank account matches an employee (possible fictitious supplier) | Supplier line 4 matches employee line 4 |
| Duplicate supplier (same name, SSM or bank account) | Supplier line 6 duplicates line 5 |
| Supplier set-up not approved | Supplier line 6 |
| Address matches an employee (possible conflict of interest) | Supplier line 7 matches employee line 3 |

### Group 4: General ledger journal (`app/gl_checks.py`, `app/ledger_checks.py`)
Files: `demo_gl_journal.csv`, plus the settings `demo_audit_parameters.csv` (materiality MYR 50,000, state Kedah) and `demo_public_holidays_2026.csv`

| Check | Demo finding |
|---|---|
| Journal out of balance | Lines 8–9: debits MYR 3,000.00, credits MYR 2,900.00 |
| Journal number gap | Line 10: one journal number missing |
| Line with both a debit and a credit | Line 16 |
| At or above materiality | Lines 14–15: MYR 65,000.00 |
| Round amount (only from 5% of materiality, MYR 2,500) | Lines 8, 14, 15 |
| State weekend (Kedah: Friday and Saturday) | Lines 6–7: Friday 2026-09-04 |
| Public holiday from the uploaded calendar | Lines 4–5: 31 August (Merdeka) |

The draft lists the settings it used first, for example *"materiality MYR 50,000.00 applied; round amounts below MYR 2,500.00 are treated as clearly trivial"*, so a reviewer can see why something was or was not flagged.

## 4. What the system does and what you do

| The system | You, the auditor |
|---|---|
| Runs fixed rule checks on uploaded files | Choose and upload the engagement settings |
| Matches PO, goods received and invoice | Check each flag against the source document |
| Writes a cited draft | Investigate and follow up the exceptions |
| Blocks export until a different user approves | Review, approve and own the conclusion |

A flag is a **lead to investigate**, not a conclusion. For example, a weekend posting may be legitimate overtime work.

## 5. Try it yourself

Run the checks on the demo files and print the findings:

```powershell
python -m pytest -q -s tests/test_purchase_checks.py tests/test_three_way_match.py tests/test_supplier_checks.py tests/test_gl_checks.py tests/test_file_conversion.py
```

In the app:

1. Sign in as `demo_audit`.
2. Upload the `demo_uploads/` files to Client A / Audit.
3. Open **System Audit AI** and click **Generate cited draft** on the **Audit exception risk note** card.
4. In **My Drafts**, click **Submit to partner**. Sign in as `demo_partner`, open **Approvals**, click **Start review**, then **Approve report**. Download it from **Approved Reports**.

## 6. Limits to mention honestly

- Thresholds are fixed for the demo (MYR 10,000 approval limit, 1% price tolerance), and files need recognisable column names.
- Rules run on CSV and one-sheet Excel files only. PDFs are stored as text but their tables are not audited, and scanned PDFs are refused (no OCR).
- Payments and bank statements are not checked.
- See `LIMITATIONS.md` for the full list.
