"""Rule-based purchase (procure-to-pay) control checks on a purchase ledger CSV.

Plain arithmetic and comparisons only, so results do not depend on the language model.
Notes use line numbers, dates and amounts; they never repeat names or free text from the file.
"""

from collections import defaultdict
import csv
from datetime import date
from decimal import Decimal, InvalidOperation
import io

# Assumed demo approval limit. A real engagement would set this from the client's
# documented delegation-of-authority policy.
APPROVAL_LIMIT_MYR = Decimal("10000")

# Accepted column names (lower case). Exact names keep detection simple and predictable.
SUPPLIER = {"supplier", "supplier_name", "vendor", "vendor_name"}
INVOICE_NO = {"invoice_no", "invoice_number", "supplier_invoice_no", "vendor_invoice_no"}
INVOICE_DATE = {"invoice_date", "posting_date", "date"}
AMOUNT = {"amount_myr", "amount"}
PO_NUMBER = {"po_number", "po_no", "purchase_order"}
PO_DATE = {"po_date", "order_date"}
REQUESTED_BY = {"requested_by", "requester", "raised_by"}
APPROVED_BY = {"approved_by", "approver"}


def _find(fields: list[str], names: set[str]) -> str | None:
    return next((field for field in fields if field and field.strip().lower() in names), None)


def _value(row: dict, field: str | None) -> str:
    return (row.get(field) or "").strip() if field else ""


def purchase_exceptions(csv_text: str) -> list[tuple[int, str]]:
    """Return (physical line number, note) pairs for purchase control exceptions.

    Runs only when the CSV has a supplier, date and amount column. Other checks run
    only when their columns exist, so a file without approver data is not penalised.
    """
    reader = csv.DictReader(io.StringIO(csv_text))
    fields = list(reader.fieldnames or [])
    supplier_f, date_f, amount_f = _find(fields, SUPPLIER), _find(fields, INVOICE_DATE), _find(fields, AMOUNT)
    if not supplier_f or not date_f or not amount_f:
        return []
    invoice_f, po_f, po_date_f = _find(fields, INVOICE_NO), _find(fields, PO_NUMBER), _find(fields, PO_DATE)
    requested_f, approved_f = _find(fields, REQUESTED_BY), _find(fields, APPROVED_BY)

    findings: list[tuple[int, str]] = []
    seen_invoice: dict[tuple[str, str], int] = {}
    same_day: dict[tuple[str, date], list[tuple[int, Decimal, str]]] = defaultdict(list)

    for row in reader:
        line = reader.line_num
        try:
            posted = date.fromisoformat(_value(row, date_f))
            amount = Decimal(_value(row, amount_f).replace(",", ""))
        except (ValueError, InvalidOperation):
            continue
        if not amount.is_finite():
            continue
        label = f"Line {line} ({posted.isoformat()}, MYR {amount:.2f})"
        supplier = _value(row, supplier_f).lower()

        # 1. Same supplier invoice number recorded twice: risk of paying one invoice twice.
        invoice_no = _value(row, invoice_f).lower()
        if supplier and invoice_no:
            key = (supplier, invoice_no)
            if key in seen_invoice:
                findings.append((line, f"{label}: same supplier invoice number as line {seen_invoice[key]}, possible double payment"))
            else:
                seen_invoice[key] = line

        # 2. Purchase order controls: missing PO, or PO raised after the invoice.
        if po_f and not _value(row, po_f):
            findings.append((line, f"{label}: no purchase order number recorded"))
        if po_date_f and _value(row, po_date_f):
            try:
                ordered = date.fromisoformat(_value(row, po_date_f))
            except ValueError:
                ordered = None
            if ordered and ordered > posted:
                findings.append((line, f"{label}: purchase order dated {ordered.isoformat()}, after the invoice (raised retrospectively)"))

        # 3. Approval controls: missing approver, or requester approved their own purchase.
        requester, approver = _value(row, requested_f).lower(), _value(row, approved_f).lower()
        if approved_f and not approver:
            findings.append((line, f"{label}: no approver recorded"))
        elif requester and approver and requester == approver:
            findings.append((line, f"{label}: requester also approved, segregation of duties breach"))

        if supplier and amount < APPROVAL_LIMIT_MYR:
            same_day[(supplier, posted)].append((line, amount, label))

    # 4. Split purchases: several invoices from one supplier on one day, each below the
    # approval limit, that together reach it. This can be used to avoid higher approval.
    limit = f"{APPROVAL_LIMIT_MYR:,.2f}"
    for group in same_day.values():
        total = sum((amount for _, amount, _ in group), Decimal(0))
        if len(group) >= 2 and total >= APPROVAL_LIMIT_MYR:
            lines = ", ".join(str(line) for line, _, _ in group)
            for line, _, label in group:
                findings.append((line, f"{label}: possible split purchase, lines {lines} from the same supplier "
                                       f"on the same day total MYR {total:,.2f}, at or above the MYR {limit} approval limit"))

    return sorted(findings, key=lambda item: item[0])
