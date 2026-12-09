"""Three-way match: purchase order (PO) vs goods received note (GRN) vs supplier invoice.

Each document type is a separate CSV file, recognised by its quantity column:
  purchase orders  -> qty_ordered   (with po_number, item_code, unit_price_myr)
  goods received   -> qty_received  (with po_number, item_code)
  supplier invoices-> qty_invoiced  (with po_number, item_code, unit_price_myr)
Lines are matched on po_number + item_code. Plain arithmetic only; notes use line
numbers, quantities and prices and never repeat names or free text from the files.
"""

from collections import defaultdict
import csv
from decimal import Decimal, InvalidOperation
import io

# Invoice prices within this percentage of the PO price are accepted (rounding, small charges).
PRICE_TOLERANCE_PERCENT = Decimal("1")


def _rows(text: str) -> tuple[set[str], list[tuple[int, dict[str, str]]]]:
    reader = csv.DictReader(io.StringIO(text))
    fields = {(field or "").strip().lower() for field in reader.fieldnames or []}
    rows = []
    for row in reader:
        clean = {key.strip().lower(): (value or "").strip()
                 for key, value in row.items() if isinstance(key, str) and isinstance(value, str)}
        rows.append((reader.line_num, clean))
    return fields, rows


def _number(value: str) -> Decimal | None:
    try:
        number = Decimal(value.replace(",", ""))
    except InvalidOperation:
        return None
    return number if number.is_finite() else None


def _key(row: dict[str, str]) -> tuple[str, str]:
    return row.get("po_number", "").lower(), row.get("item_code", "").lower()


def three_way_exceptions(csv_files: dict[int, str]) -> list[tuple[int, int, str]]:
    """Return (document id, line number, note) for every mismatch.

    Runs only when the engagement has all three file types; with one missing, every
    line would look unmatched, which would be misleading.
    """
    orders, receipts, invoices = [], [], []
    for document_id, text in csv_files.items():
        fields, rows = _rows(text)
        if "po_number" not in fields:
            continue
        if "qty_ordered" in fields:
            target = orders
        elif "qty_received" in fields:
            target = receipts
        elif "qty_invoiced" in fields:
            target = invoices
        else:
            continue
        target.extend((document_id, line, row) for line, row in rows)
    if not (orders and receipts and invoices):
        return []

    findings: list[tuple[int, int, str]] = []

    # Step 1: what was ordered. key -> (document id, line, quantity, unit price)
    po_lines: dict[tuple[str, str], tuple[int, int, Decimal, Decimal]] = {}
    for document_id, line, row in orders:
        quantity, price = _number(row.get("qty_ordered", "")), _number(row.get("unit_price_myr", ""))
        if _key(row)[0] and quantity is not None and price is not None:
            po_lines.setdefault(_key(row), (document_id, line, quantity, price))

    # Step 2: what was received, compared with what was ordered.
    received: dict[tuple[str, str], Decimal] = defaultdict(Decimal)
    first_grn: dict[tuple[str, str], tuple[int, int]] = {}
    for document_id, line, row in receipts:
        key, quantity = _key(row), _number(row.get("qty_received", ""))
        if not key[0] or quantity is None:
            continue
        label = f"Goods received line {line}"
        po = po_lines.get(key)
        if po is None:
            findings.append((document_id, line, f"{label}: no matching purchase order line, goods received without an order"))
            continue
        received[key] += quantity
        first_grn.setdefault(key, (document_id, line))
        if received[key] > po[2]:
            findings.append((document_id, line, f"{label}: total received {received[key]} exceeds ordered "
                                                f"quantity {po[2]} (D{po[0]} line {po[1]}), over-delivery"))

    # Step 3: what was billed, compared with what was received and the agreed price.
    invoiced: dict[tuple[str, str], Decimal] = defaultdict(Decimal)
    for document_id, line, row in invoices:
        key = _key(row)
        quantity, price = _number(row.get("qty_invoiced", "")), _number(row.get("unit_price_myr", ""))
        if not key[0] or quantity is None or price is None:
            continue
        label = f"Supplier invoice line {line}"
        po = po_lines.get(key)
        if po is None:
            findings.append((document_id, line, f"{label}: no matching purchase order line, cannot confirm the purchase was authorised"))
            continue
        if key not in received:
            findings.append((document_id, line, f"{label}: no goods received note, possible payment for goods not received"))
        else:
            invoiced[key] += quantity
            if invoiced[key] > received[key]:
                grn = first_grn[key]
                findings.append((document_id, line, f"{label}: total invoiced {invoiced[key]} exceeds quantity "
                                                    f"received {received[key]} (D{grn[0]} line {grn[1]}), billed for goods not received"))
        po_price = po[3]
        if po_price > 0 and abs(price - po_price) * 100 > po_price * PRICE_TOLERANCE_PERCENT:
            change = (price - po_price) / po_price * 100
            findings.append((document_id, line, f"{label}: unit price MYR {price:,.2f} differs from purchase order "
                                                f"price MYR {po_price:,.2f} (D{po[0]} line {po[1]}), {change:+.2f}%"))

    return sorted(findings, key=lambda item: (item[0], item[1]))
