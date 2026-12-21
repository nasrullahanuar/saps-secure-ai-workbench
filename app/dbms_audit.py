"""Rule-based, synthetic-data-friendly HR DBMS audit checks."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, time
from io import StringIO
from typing import Mapping

from app.scanner import scan_text


CATEGORIES = {
    "staff": "Staff list",
    "database_users": "Database user list",
    "change_log": "Change log",
    "salary_approvals": "Salary approval list",
    "backup_restore": "Backup and restore log",
    "purchase_suppliers": "Supplier master",
    "purchase_orders": "Purchase orders",
    "purchase_grns": "Goods received notes",
    "purchase_invoices": "Supplier invoices",
    "purchase_payments": "Payments",
    "purchase_database_users": "Database user list",
    "purchase_change_log": "Change log",
    "purchase_approvals": "Approval list",
    "sales_customers": "Customer master",
    "sales_orders": "Sales orders",
    "sales_deliveries": "Delivery notes",
    "sales_invoices": "Sales invoices",
    "sales_receipts": "Receipts",
    "sales_database_users": "Database user list",
    "sales_change_log": "Change log",
    "sales_approvals": "Approval list",
}
REQUIRED_FIELDS = {
    "staff": ("staff_id", "status", "end_date"),
    "database_users": ("db_user_id", "staff_id", "status"),
    "change_log": ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value"),
    "salary_approvals": ("change_id", "approver_id", "decision"),
    "backup_restore": ("backup_id", "backup_at", "status", "restore_tested", "restore_status"),
    "purchase_suppliers": ("supplier_id", "status", "bank_ref"),
    "purchase_orders": ("po_id", "supplier_id", "quantity", "amount", "created_by", "approved_by", "approval_status"),
    "purchase_grns": ("grn_id", "po_id", "quantity"),
    "purchase_invoices": ("invoice_id", "po_id", "grn_id", "supplier_id", "quantity", "amount", "created_by"),
    "purchase_payments": ("payment_id", "invoice_id", "po_id", "grn_id", "amount", "created_by", "approved_by", "approval_status"),
    "purchase_database_users": ("db_user_id", "staff_id", "status", "staff_status"),
    "purchase_change_log": ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value"),
    "purchase_approvals": ("transaction_id", "approver_id", "decision"),
    "sales_customers": ("customer_id", "status", "credit_limit"),
    "sales_orders": ("order_id", "customer_id", "quantity", "unit_price", "amount", "discount", "created_by"),
    "sales_deliveries": ("delivery_id", "order_id", "quantity"),
    "sales_invoices": ("invoice_number", "order_id", "delivery_id", "customer_id", "quantity", "unit_price", "amount", "discount", "created_by"),
    "sales_receipts": ("receipt_id", "invoice_number", "amount", "received_at", "received_by"),
    "sales_database_users": ("db_user_id", "staff_id", "status", "staff_status"),
    "sales_change_log": ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value"),
    "sales_approvals": ("transaction_id", "approver_id", "decision"),
}
KEY_FIELDS = {
    "staff": ("staff_id",), "database_users": ("db_user_id",),
    "change_log": ("change_id",), "salary_approvals": ("change_id", "approver_id"),
    "backup_restore": ("backup_id",),
    "purchase_suppliers": ("supplier_id",), "purchase_orders": ("po_id",),
    "purchase_grns": ("grn_id",), "purchase_invoices": ("invoice_id",),
    "purchase_payments": ("payment_id",), "purchase_database_users": ("db_user_id",),
    "purchase_change_log": ("change_id",), "purchase_approvals": ("transaction_id", "approver_id"),
    "sales_customers": ("customer_id",), "sales_orders": ("order_id",),
    "sales_deliveries": ("delivery_id",), "sales_invoices": ("invoice_number",),
    "sales_receipts": ("receipt_id",), "sales_database_users": ("db_user_id",),
    "sales_change_log": ("change_id",), "sales_approvals": ("transaction_id", "approver_id"),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    title: str
    risk_level: str
    evidence: str
    recommendation: str
    owner: str = "Unassigned"
    due_date: str = ""
    evidence_category: str = ""
    involved_person_id: str = ""


def parse_csv(text: str, category: str) -> tuple[list[dict[str, str]], list[str]]:
    """Parse uploaded CSV text after privacy scanning and check required columns."""
    if category not in CATEGORIES:
        raise ValueError("Unknown DBMS evidence category")
    safe = scan_text(text.lstrip("\ufeff")).redacted_text
    reader = csv.DictReader(StringIO(safe))
    if reader.fieldnames is None:
        return [], ["header"]
    headers = {name.strip().lower() for name in reader.fieldnames if name}
    missing = [field for field in REQUIRED_FIELDS[category] if field not in headers]
    rows = []
    for row in reader:
        normalized = {}
        for key, value in row.items():
            if key is None:
                normalized["__extra_cells__"] = ",".join(str(cell) for cell in (value or []))
            else:
                normalized[key.strip().lower()] = (value or "").strip() if isinstance(value, str) else ""
        rows.append(normalized)
    return rows, missing


def _value(row: Mapping[str, str], name: str) -> str:
    return row.get(name, "").strip()


def run_hr_caats(evidence: Mapping[str, str], *, office_start: str = "09:00",
                 office_end: str = "18:00", weekdays: tuple[int, ...] = (0, 1, 2, 3, 4)) -> list[Finding]:
    """Run deterministic HR checks. Weekdays use datetime.weekday() (Mon=0)."""
    try:
        start, end = time.fromisoformat(office_start), time.fromisoformat(office_end)
    except ValueError as exc:
        raise ValueError("Office hours must use HH:MM format") from exc
    if start >= end or not weekdays or any(day not in range(7) for day in weekdays):
        raise ValueError("Office hours or weekdays are invalid")

    parsed: dict[str, list[dict[str, str]]] = {}
    findings: list[Finding] = []
    for category, text in evidence.items():
        if category not in CATEGORIES:
            continue
        rows, missing_columns = parse_csv(text, category)
        parsed[category] = rows
        if missing_columns:
            findings.append(Finding("incomplete_columns", f"{CATEGORIES[category]} is missing required columns",
                "Medium", f"Missing column(s): {', '.join(missing_columns)}.",
                "Obtain a complete export with the required fields and confirm its population and period.", evidence_category=category))
        seen: set[tuple[str, ...]] = set()
        for index, row in enumerate(rows, 2):
            key = tuple(_value(row, field) for field in KEY_FIELDS[category])
            value_fields = ("staff_id", "status") if category == "staff" else REQUIRED_FIELDS[category]
            missing_values = [field for field in value_fields if not _value(row, field)]
            if category == "staff" and _value(row, "status").lower() in {"resigned", "terminated", "inactive"} and not _value(row, "end_date"):
                missing_values.append("end_date")
            if missing_values:
                findings.append(Finding("incomplete_record", f"Incomplete {CATEGORIES[category].lower()} row",
                    "Medium", f"Row {index} is missing: {', '.join(missing_values)}.",
                    "Reconcile the row to the source system and obtain the omitted values.", evidence_category=category))
            if key and all(key) and key in seen:
                findings.append(Finding("duplicate_record", f"Duplicate {CATEGORIES[category].lower()} record",
                    "Medium", f"Repeated key {' / '.join(key)} occurs in this evidence population.",
                    "Reconcile the duplicate against the authoritative export and retain one supported record.", evidence_category=category))
            if key and all(key):
                seen.add(key)

    staff = {_value(row, "staff_id"): row for row in parsed.get("staff", []) if _value(row, "staff_id")}
    for row in parsed.get("database_users", []):
        person = staff.get(_value(row, "staff_id"))
        if person and _value(person, "status").lower() in {"resigned", "terminated", "inactive"} \
                and _value(row, "status").lower() in {"active", "enabled"}:
            findings.append(Finding("resigned_active_access", "Former staff member has active database access",
                "High", f"Staff {_value(row, 'staff_id')} is {_value(person, 'status')} while database user "
                f"{_value(row, 'db_user_id')} is {_value(row, 'status')}.",
                "Disable or formally justify the account, then reconcile the full leaver population to access removal logs.", evidence_category="database_users", involved_person_id=_value(row, "staff_id")))

    for row in parsed.get("change_log", []):
        raw = _value(row, "changed_at")
        try:
            timestamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            findings.append(Finding("invalid_change_timestamp", "Change has an invalid timestamp", "Medium",
                f"Change {_value(row, 'change_id')} has an unparseable timestamp.",
                "Obtain the source timestamp and confirm timezone and clock settings.", evidence_category="change_log"))
            continue
        if timestamp.weekday() not in weekdays or not start <= timestamp.time().replace(tzinfo=None) <= end:
            findings.append(Finding("out_of_hours_change", "Change occurred outside configured office hours", "Medium",
                f"Change {_value(row, 'change_id')} was recorded at {raw}.",
                "Inspect the change authorization and investigate whether the activity was expected and logged.", evidence_category="change_log", involved_person_id=_value(row, "changed_by")))

    approvals_by_change: dict[str, list[dict[str, str]]] = {}
    for approval in parsed.get("salary_approvals", []):
        approvals_by_change.setdefault(_value(approval, "change_id"), []).append(approval)
    for row in parsed.get("change_log", []):
        if _value(row, "record_type").lower() not in {"salary", "pay", "compensation"}:
            continue
        change_id = _value(row, "change_id")
        approvals = [a for a in approvals_by_change.get(change_id, []) if _value(a, "decision").lower() == "approved"]
        if not approvals:
            findings.append(Finding("salary_no_approval", "Salary change has no recorded approval", "High",
                f"Salary change {change_id} for {_value(row, 'record_id')} has no approved approval row.",
                "Obtain independent authorization evidence and review the affected payroll output.", evidence_category="change_log", involved_person_id=_value(row, "changed_by")))
        elif any(_value(a, "approver_id") == _value(row, "changed_by") for a in approvals):
            findings.append(Finding("salary_self_approved", "Salary change was approved by its maker", "High",
                f"Salary change {change_id} was made and approved by {_value(row, 'changed_by')}.",
                "Require an independent approver and review the population for other self-approved changes.", evidence_category="salary_approvals", involved_person_id=_value(row, "changed_by")))

    for row in parsed.get("backup_restore", []):
        backup_id = _value(row, "backup_id")
        status = _value(row, "status").lower()
        tested = _value(row, "restore_tested").lower()
        restore_status = _value(row, "restore_status").lower()
        if status in {"failed", "failure", "error"}:
            findings.append(Finding("backup_failed", "Backup failed", "High",
                f"Backup {backup_id} has status {_value(row, 'status')}.",
                "Investigate the failure, confirm a successful replacement backup and monitor completion.", evidence_category="backup_restore"))
        if tested not in {"yes", "true", "1", "tested"} or restore_status not in {"passed", "pass", "success", "successful"}:
            findings.append(Finding("backup_not_restore_tested", "Backup has no successful restore test", "High",
                f"Backup {backup_id} has restore_tested={tested or 'blank'} and restore_status={restore_status or 'blank'}.",
                "Perform and document a controlled restore test, including integrity and recovery-time results.", evidence_category="backup_restore"))

    return deduplicate_findings(findings)





def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Keep one reportable exception for each rule and evidence item."""
    unique = {}
    for finding in findings:
        key = (finding.rule, finding.evidence_category, finding.evidence)
        unique.setdefault(key, finding)
    return list(unique.values())


def run_purchase_caats(evidence: Mapping[str, str], *, office_start: str = "09:00",
                       office_end: str = "18:00", weekdays: tuple[int, ...] = (0, 1, 2, 3, 4)) -> list[Finding]:
    """Run local deterministic Purchase tests over scanned synthetic CSV evidence."""
    try:
        start, end = time.fromisoformat(office_start), time.fromisoformat(office_end)
    except ValueError as exc:
        raise ValueError("Office hours must use HH:MM format") from exc
    if start >= end or not weekdays or any(day not in range(7) for day in weekdays):
        raise ValueError("Office hours or weekdays are invalid")
    parsed, findings = {}, []
    for category, text in evidence.items():
        if category not in CATEGORIES or not category.startswith("purchase_"):
            continue
        rows, missing_columns = parse_csv(text, category)
        parsed[category] = rows
        if missing_columns:
            findings.append(Finding("incomplete_columns", f"{CATEGORIES[category]} is missing required columns", "Medium",
                f"Missing column(s): {', '.join(missing_columns)}.",
                "Obtain a complete export and confirm its population and period.", evidence_category=category))
        seen = set()
        for line, row in enumerate(rows, 2):
            key = tuple(_value(row, field) for field in KEY_FIELDS[category])
            missing = [field for field in REQUIRED_FIELDS[category] if not _value(row, field)]
            if missing:
                findings.append(Finding("incomplete_record", f"Incomplete {CATEGORIES[category].lower()} row", "Medium",
                    f"Row {line} is missing: {', '.join(missing)}.", "Reconcile the row to the source system and obtain omitted fields.",
                    evidence_category=category))
            if key and all(key) and key in seen:
                findings.append(Finding("duplicate_record", f"Duplicate {CATEGORIES[category].lower()} record", "Medium",
                    f"Repeated key {' / '.join(key)} occurs in this evidence population.", "Reconcile the duplicate to the authoritative export.",
                    evidence_category=category))
            if key and all(key):
                seen.add(key)

    def rows(name): return parsed.get("purchase_" + name, [])
    def number(row, field):
        try: return float(_value(row, field))
        except (ValueError, TypeError): return None
    def flag(rule, title, risk, description, recommendation, category, actor=""):
        findings.append(Finding(rule, title, risk, description, recommendation,
            evidence_category="purchase_" + category, involved_person_id=actor))

    invoices = rows("invoices")
    payments = rows("payments")
    invoice_by_id = {_value(r, "invoice_id"): r for r in invoices if _value(r, "invoice_id")}
    po_by_id = {_value(r, "po_id"): r for r in rows("orders") if _value(r, "po_id")}
    grn_by_id = {_value(r, "grn_id"): r for r in rows("grns") if _value(r, "grn_id")}
    approvals = rows("approvals")
    approvals_by_id = {}
    for a in approvals: approvals_by_id.setdefault(_value(a, "transaction_id"), []).append(a)
    for table, idfield, category in ((invoices, "invoice_id", "invoices"), (payments, "payment_id", "payments")):
        counts = {}
        for row in table:
            key = _value(row, idfield)
            if key: counts[key] = counts.get(key, 0) + 1
        for key, count in counts.items():
            if count > 1:
                flag("duplicate_invoice" if category == "invoices" else "duplicate_payment",
                    "Duplicate supplier invoice" if category == "invoices" else "Duplicate payment", "High",
                    f"{count} rows use {idfield} {key}.", "Confirm the valid transaction and investigate or reverse duplicate postings.", category)

    for pay in payments:
        pid = _value(pay, "payment_id")
        missing = []
        if not _value(pay, "po_id") or _value(pay, "po_id") not in po_by_id: missing.append("purchase order")
        if not _value(pay, "grn_id") or _value(pay, "grn_id") not in grn_by_id: missing.append("goods received note")
        approved = _value(pay, "approval_status").lower() in {"approved", "yes", "true"} or any(_value(a, "decision").lower() == "approved" for a in approvals_by_id.get(pid, []))
        if not approved: missing.append("approval")
        if missing:
            flag("payment_missing_support", "Payment is missing required support", "High",
                 f"Payment {pid} is missing: {', '.join(missing)}.", "Obtain the PO, receiving record and independent approval or resolve the unsupported payment.", "payments", _value(pay, "created_by"))
        maker, approver = _value(pay, "created_by"), _value(pay, "approved_by")
        approver_rows = [_value(a, "approver_id") for a in approvals_by_id.get(pid, []) if _value(a, "decision").lower() == "approved"]
        if maker and (maker == approver or maker in approver_rows):
            flag("same_person_approves", "Payment creator also approved payment", "High",
                 f"Payment {pid} was created and approved by {maker}.", "Require approval by a different authorized person and review related payments.", "payments", maker)

    for po in rows("orders"):
        maker = _value(po, "created_by")
        if maker and maker == _value(po, "approved_by"):
            flag("same_person_approves", "Purchase order creator also approved it", "High",
                 f"Purchase order {_value(po, 'po_id')} was created and approved by {maker}.", "Require independent approval and review related orders.", "orders", maker)
    for invoice in invoices:
        iid = _value(invoice, "invoice_id")
        po = po_by_id.get(_value(invoice, "po_id")); grn = grn_by_id.get(_value(invoice, "grn_id"))
        comparisons = []
        if po:
            for f in ("quantity", "amount"):
                a,b=number(invoice,f),number(po,f)
                if a is not None and b is not None and a != b: comparisons.append(f"invoice {f} {a:g} vs PO {b:g}")
        if grn:
            a,b=number(invoice,"quantity"),number(grn,"quantity")
            if a is not None and b is not None and a != b: comparisons.append(f"invoice quantity {a:g} vs received {b:g}")
        if comparisons:
            flag("purchase_mismatch", "Purchase invoice does not match order or receipt", "High",
                 f"Invoice {iid}: {'; '.join(comparisons)}.", "Reconcile the invoice to approved order and receipt quantities and values before payment.", "invoices", _value(invoice,"created_by"))
    invoice_po_ids = {_value(row, "po_id") for row in invoices}
    for grn in rows("grns"):
        po_id = _value(grn, "po_id")
        po = po_by_id.get(po_id)
        ordered, received = number(po or {}, "quantity"), number(grn, "quantity")
        if po and po_id not in invoice_po_ids and ordered is not None and received is not None and ordered != received:
            flag("purchase_mismatch", "Goods received quantity does not match purchase order", "High",
                 f"Purchase order {po_id} quantity {ordered:g} vs receipt {_value(grn,'grn_id')} quantity {received:g}.",
                 "Reconcile the receiving record to the approved order and document authorized partial deliveries.", "grns")
    for pay in payments:
        inv=invoice_by_id.get(_value(pay,"invoice_id")); amt=number(pay,"amount"); invoice_amt=number(inv,"amount") if inv else None
        if amt is not None and invoice_amt is not None and amt != invoice_amt:
            flag("payment_amount_mismatch", "Payment amount does not match invoice", "High",
                 f"Payment {_value(pay,'payment_id')} amount {amt:g} vs invoice {_value(pay,'invoice_id')} amount {invoice_amt:g}.",
                 "Reconcile payment to the approved invoice and document any authorized adjustments.", "payments", _value(pay,"created_by"))

    for change in rows("change_log"):
        raw=_value(change,"changed_at"); actor=_value(change,"changed_by")
        try: stamp=datetime.fromisoformat(raw.replace("Z","+00:00"))
        except ValueError:
            flag("invalid_change_timestamp", "Change has an invalid timestamp", "Medium",
                 f"Change {_value(change,'change_id')} has an unparseable timestamp.", "Obtain the source timestamp and confirm timezone and clock settings.", "change_log", actor); continue
        if stamp.weekday() not in weekdays or not start <= stamp.time().replace(tzinfo=None) <= end:
            flag("out_of_hours_change", "Change occurred outside configured office hours", "Medium",
                 f"Change {_value(change,'change_id')} was recorded at {raw}.", "Inspect the change authorization and investigate unexpected activity.", "change_log", actor)
        field=_value(change,"field").lower().replace(" ", "_")
        if field in {"bank", "bank_ref", "bank_detail", "bank_details"}:
            cid=_value(change,"change_id")
            approved=any(_value(a,"decision").lower()=="approved" for a in approvals_by_id.get(cid, []))
            if not approved:
                old=_value(change,"old_value"); new=_value(change,"new_value")
                flag("supplier_bank_change_unapproved", "Supplier bank detail change lacks approval", "High",
                     f"Change {cid} for {_value(change,'record_id')} has masked values {old or 'blank'} -> {new or 'blank'} and no approved record.",
                     "Verify the change independently with an authorized supplier contact and retain approval evidence.", "change_log", actor)

    staff={_value(r,"staff_id"):r for r in rows("staff") if _value(r,"staff_id")}
    for account in rows("database_users"):
        person=staff.get(_value(account,"staff_id"))
        person_status = _value(person,"status") if person else _value(account,"staff_status")
        if person_status.lower() in {"resigned","terminated","inactive","former"} and _value(account,"status").lower() in {"active","enabled"}:
            flag("resigned_active_access", "Former staff member has active database access", "High",
                 f"Staff {_value(account,'staff_id')} is {person_status} while database user {_value(account,'db_user_id')} is {_value(account,'status')}.",
                 "Disable or formally justify the account and reconcile leaver access removal.", "database_users", _value(account,"staff_id"))
    return deduplicate_findings(findings)



def run_sales_caats(evidence: Mapping[str, str], *, office_start: str = "09:00",
                    office_end: str = "18:00", weekdays: tuple[int, ...] = (0, 1, 2, 3, 4)) -> list[Finding]:
    """Run local deterministic Sales tests over scanned synthetic CSV evidence."""
    try:
        start, end = time.fromisoformat(office_start), time.fromisoformat(office_end)
    except ValueError as exc:
        raise ValueError("Office hours must use HH:MM format") from exc
    if start >= end or not weekdays or any(day not in range(7) for day in weekdays):
        raise ValueError("Office hours or weekdays are invalid")
    parsed, findings = {}, []
    for category, text in evidence.items():
        if category not in CATEGORIES or not category.startswith("sales_"):
            continue
        rows, missing_columns = parse_csv(text, category)
        parsed[category] = rows
        if missing_columns:
            findings.append(Finding("incomplete_columns", f"{CATEGORIES[category]} is missing required columns", "Medium",
                f"Missing column(s): {', '.join(missing_columns)}.",
                "Obtain a complete export and confirm its population and period.", evidence_category=category))
        seen = set()
        for line, row in enumerate(rows, 2):
            key = tuple(_value(row, field) for field in KEY_FIELDS[category])
            required = REQUIRED_FIELDS[category]
            missing = [field for field in required if not _value(row, field)]
            if category == "sales_invoices" and "invoice_number" in missing:
                missing.remove("invoice_number")
                findings.append(Finding("missing_invoice_number", "Sales invoice has no invoice number", "High",
                    f"Sales invoice row {line} has no invoice number.",
                    "Assign and reconcile a unique invoice number before posting or reporting the sale.",
                    evidence_category=category, involved_person_id=_value(row, "created_by")))
            if missing:
                findings.append(Finding("incomplete_record", f"Incomplete {CATEGORIES[category].lower()} row", "Medium",
                    f"Row {line} is missing: {', '.join(missing)}.", "Reconcile the row to the source system and obtain omitted fields.",
                    evidence_category=category))
            if key and all(key) and key in seen and category != "sales_invoices":
                findings.append(Finding("duplicate_record", f"Duplicate {CATEGORIES[category].lower()} record", "Medium",
                    f"Repeated key {' / '.join(key)} occurs in this evidence population.", "Reconcile the duplicate to the authoritative export.",
                    evidence_category=category))
            if key and all(key): seen.add(key)

    def rows(name): return parsed.get("sales_" + name, [])
    def value(row, key): return _value(row or {}, key)
    def number(row, key):
        try: return float(value(row, key))
        except (ValueError, TypeError): return None
    def flag(rule, title, risk, detail, recommendation, category, actor=""):
        findings.append(Finding(rule, title, risk, detail, recommendation,
            evidence_category="sales_" + category, involved_person_id=actor))

    invoices = rows("invoices")
    invoice_groups = {}
    for invoice in invoices:
        number_id = value(invoice, "invoice_number")
        if number_id: invoice_groups.setdefault(number_id, []).append(invoice)
    for invoice_no, group in invoice_groups.items():
        if len(group) > 1:
            flag("duplicate_invoice_number", "Duplicate sales invoice number", "High",
                 f"Invoice number {invoice_no} appears in {len(group)} rows.",
                 "Reconcile the invoice population and correct duplicate numbering before posting or reporting.",
                 "invoices", value(group[0], "created_by"))

    orders = {value(row, "order_id"): row for row in rows("orders") if value(row, "order_id")}
    deliveries = {value(row, "delivery_id"): row for row in rows("deliveries") if value(row, "delivery_id")}
    invoice_by_number = {key: group[0] for key, group in invoice_groups.items()}
    for invoice in invoices:
        invoice_no = value(invoice, "invoice_number") or f"row without number"
        missing = []
        order = orders.get(value(invoice, "order_id"))
        delivery = deliveries.get(value(invoice, "delivery_id"))
        if not value(invoice, "order_id") or order is None: missing.append("sales order")
        if not value(invoice, "delivery_id") or delivery is None: missing.append("delivery note")
        if missing:
            flag("invoice_missing_order_delivery", "Sales invoice lacks an order or delivery note", "High",
                 f"Invoice {invoice_no} is missing: {', '.join(missing)}.",
                 "Obtain the approved order and evidence of delivery before recognizing the sale.", "invoices", value(invoice,"created_by"))
        comparisons=[]
        if order:
            for field in ("unit_price", "amount"):
                actual, expected = number(invoice, field), number(order, field)
                if actual is not None and expected is not None and actual != expected:
                    comparisons.append(f"invoice {field} {actual:g} vs order {expected:g}")
            for field, label in (("quantity", "quantity"), ("discount", "discount")):
                actual, expected = number(invoice, field), number(order, field)
                if actual is not None and expected is not None and actual != expected:
                    comparisons.append(f"invoice {label} {actual:g} vs order {expected:g}")
        if delivery:
            actual, expected = number(invoice,"quantity"), number(delivery,"quantity")
            if actual is not None and expected is not None and actual != expected:
                comparisons.append(f"invoice quantity {actual:g} vs delivered {expected:g}")
        if comparisons:
            flag("sales_price_amount_mismatch", "Sales invoice does not match order or delivery", "High",
                 f"Invoice {invoice_no}: {'; '.join(comparisons)}.",
                 "Reconcile the invoice prices, quantities, discounts and totals to the approved order and delivery evidence.",
                 "invoices", value(invoice,"created_by"))

    approvals_by_change={}
    for approval in rows("approvals"):
        approvals_by_change.setdefault(value(approval,"transaction_id"),[]).append(approval)
    for change in rows("change_log"):
        actor=value(change,"changed_by"); raw=value(change,"changed_at")
        try: stamp=datetime.fromisoformat(raw.replace("Z","+00:00"))
        except ValueError:
            flag("invalid_change_timestamp", "Change has an invalid timestamp", "Medium",
                 f"Change {value(change,'change_id')} has an unparseable timestamp.",
                 "Obtain the source timestamp and confirm timezone and clock settings.", "change_log", actor); continue
        if stamp.weekday() not in weekdays or not start <= stamp.time().replace(tzinfo=None) <= end:
            flag("out_of_hours_change", "Change occurred outside configured office hours", "Medium",
                 f"Change {value(change,'change_id')} was recorded at {raw}.",
                 "Inspect the change authorization and investigate unexpected activity.", "change_log", actor)
        field=value(change,"field").lower().replace(" ","_")
        if field in {"discount","discount_rate","credit_limit","customer_credit_limit"}:
            approved=any(value(row,"decision").lower()=="approved" for row in approvals_by_change.get(value(change,"change_id"),[]))
            if not approved:
                flag("sales_change_without_approval", "Discount or credit limit change lacks approval", "High",
                     f"Change {value(change,'change_id')} to {field} on {value(change,'record_id')} has no approved record.",
                     "Obtain independent authorization and review related sales or customer-master changes.",
                     "change_log", actor)

    receipt_totals={}; receipts_by_invoice={}
    for receipt in rows("receipts"):
        invoice_no=value(receipt,"invoice_number")
        receipts_by_invoice.setdefault(invoice_no,[]).append(receipt)
        amount=number(receipt,"amount")
        if amount is not None: receipt_totals[invoice_no]=receipt_totals.get(invoice_no,0)+amount
    for invoice_no, receipts in receipts_by_invoice.items():
        invoice=invoice_by_number.get(invoice_no)
        total=receipt_totals.get(invoice_no)
        invoice_amount=number(invoice,"amount") if invoice else None
        if invoice is None or total is None or invoice_amount is None or total != invoice_amount:
            received_by=value(receipts[0],"received_by")
            flag("receipt_invoice_mismatch", "Receipts do not match a sales invoice", "High",
                 f"Receipts for invoice {invoice_no or 'blank'} total {total if total is not None else 'unreadable'}; invoice amount is {invoice_amount if invoice_amount is not None else 'missing'}.",
                 "Reconcile receipt allocations to the sales invoice and investigate unallocated or under/overpaid balances.",
                 "receipts", received_by)

    for account in rows("database_users"):
        status=value(account,"staff_status").lower()
        if status in {"resigned","terminated","inactive","former"} and value(account,"status").lower() in {"active","enabled"}:
            flag("resigned_active_access", "Former staff member has active database access", "High",
                 f"Staff {value(account,'staff_id')} is {status} while database user {value(account,'db_user_id')} is {value(account,'status')}.",
                 "Disable or formally justify the account and reconcile leaver access removal.",
                 "database_users", value(account,"staff_id"))
    return deduplicate_findings(findings)
