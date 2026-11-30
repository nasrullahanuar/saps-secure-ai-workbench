# Accounting services student walkthrough

## Purpose and boundary

This walkthrough demonstrates how an accounting staff member can use the local lab to ingest, search, and prepare a cited draft from fictional transaction documents. Use synthetic training data only.

The current app can:

- accept UTF-8 `.txt`, `.csv`, and `.md` files up to 1 MiB;
- enforce the selected client and Accounting engagement on the server;
- detect and redact sensitive-looking identifiers or credentials before storage;
- search the assigned Accounting workspace with local Ollama;
- extract invoice fields and propose a journal classification with source citations; and
- retain the result as a Draft that needs a different assigned user to review and approve before export.

The current app does **not** read PDF scans, images, spreadsheets, or bank-native formats. It does not perform a deterministic bank reconciliation, update a ledger, post a journal, submit tax data, or produce financial statements. Search and AI output are proposals that a student must check against the cited sources.

## Synthetic scenario

Client B receives fictional office stationery from Example Stationery Supplies:

| Evidence | Synthetic reference | Teaching purpose |
|---|---|---|
| Supplier invoice | `SYNTH-INV-1001` | Extract supplier, date, subtotal, tax, and total |
| Purchase register | `SYNTH-INV-1001` / `SYNTH-PAY-1001` | Trace the proposed invoice, payment, and credit-note entries |
| Bank statement extract | `SYNTH-PAY-1001` | Compare the fictional payment amount and date |
| Supplier credit note | `SYNTH-CN-1001` | Identify a post-payment adjustment requiring human review |

The ready-to-upload files are in `data/documents/client_B/accounting/`:

1. `synthetic_invoice.txt`
2. `synthetic_purchase_register.csv`
3. `synthetic_bank_statement.csv`
4. `synthetic_credit_note.txt`

Regenerate them at any time with:

```bash
python -m scripts.generate_synthetic_data
```

## Student workflow

### 1. Sign in and confirm scope

Sign in as `demo_accounting`. On the dashboard, confirm that the account is assigned only to **Client B / Accounting**. This scope controls upload, search, drafts, and approvals on the server.

### 2. Upload the invoice

Open **Upload**, choose **Client B / Accounting**, and upload `synthetic_invoice.txt`. Confirm that the server-side scan accepts the file and records only the decision metadata in the audit log.

### 3. Generate the guided accounting draft

Open **Workflows** and run **Accounting invoice extraction and journal proposal** for Client B. Check that the draft:

- identifies the fictional supplier and invoice date;
- separates subtotal, tax, and total;
- labels any unsupported field as not stated;
- proposes, but does not post, a journal classification; and
- ends every factual claim with a citation such as `[D1:C0]`.

If the local model does not return valid citations, the app refuses to save its output as a valid accounting draft. Model wording can vary and must be reviewed.

### 4. Upload the supporting records

Upload the purchase register, bank statement extract, and credit note to the same Client B / Accounting engagement. Each small file becomes an authorized source for later search.

### 5. Trace the transaction in Search / Chat

Use narrow questions and verify the retrieved source chunks. Suggested prompts:

```text
For synthetic invoice SYNTH-INV-1001, list the subtotal, tax, total, and any purchase-register lines. Cite every claim.
```

```text
Compare synthetic payment reference SYNTH-PAY-1001 in the purchase register and bank statement. State only the dates and amounts shown in the sources, with citations.
```

```text
What does synthetic credit note SYNTH-CN-1001 relate to, and which purchase-register lines refer to it? Cite every claim and do not calculate a new balance.
```

Retrieval is similarity-based, so a missing or irrelevant source is not proof that a transaction is absent. The student must inspect the displayed source chunks.

### 6. Perform the human accounting review

In **Drafts**, compare each claim with its citation. The student should explicitly check:

- `1,200.00 + 96.00 = 1,296.00` on the invoice;
- the debit and credit lines for `SYNTH-INV-1001` balance;
- `SYNTH-PAY-1001` appears in both the register and bank statement for MYR 1,296.00; and
- the MYR 108.00 credit note is an adjustment and is not silently netted against the earlier payment.

These are teaching checks performed by the user, not conclusions enforced by the AI workflow.

### 7. Independent review and export

The preparer cannot approve their own draft. Sign in as `demo_partner`, who is also assigned to Client B / Accounting, open **Approvals**, mark the draft Reviewed, then approve it. Only then can an assigned user export it.

## Expected learning outcome

The student sees an end-to-end controlled process:

`assigned engagement -> server-side upload scan -> local retrieval -> cited draft -> human verification -> independent review -> approved export`

This demonstrates traceability and separation of duties. It does not demonstrate autonomous bookkeeping or production accounting accuracy.
