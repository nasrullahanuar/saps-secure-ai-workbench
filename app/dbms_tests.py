"""Computer-assisted audit tests (CAATs) for database evidence exported as CSV.

Every test is plain arithmetic, date or text comparison, so a student can re-perform it by hand and the
result does not depend on the language model. A flagged row is something to follow up, not a finding.
"""

from collections import defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from decimal import Decimal, InvalidOperation
import io
import re

from app.system_audit import AuditProcedure, AuditReport, MAX_AUDIT_BYTES, redact_report_values

# Training thresholds. Replace them with the client's approved policy values in a real engagement.
OFFICE_START, OFFICE_END = time(8, 30), time(17, 30)
PAY_RISE_LIMIT = Decimal("20")          # percent
DISCOUNT_LIMIT = Decimal("10")          # percent
PRICE_DIFFERENCE_LIMIT = Decimal("2")   # percent, from the purchasing policy
ORDER_APPROVAL_LIMIT = Decimal("5000")  # MYR, from the purchasing policy
STOCK_ADJUSTMENT_LIMIT = Decimal("10")  # percent of the balance before the adjustment
SPLIT_ORDER_DAYS = 3
PAYMENT_AFTER_BANK_CHANGE_DAYS = 7
DORMANT_DAYS = 30
LOG_REVIEW_DAYS = 7
RESTORE_TEST_DAYS = 92                  # one quarter
MAX_LISTED_ROWS = 8                     # rows named in a report; the count always covers every row

# The five main areas of a DBMS audit.
AREAS = {
    "access": "Access control and privileges",
    "change": "Change management",
    "trail": "Audit trail and log monitoring",
    "integrity": "Data integrity",
    "recovery": "Backup and recovery",
}
COBIT_BY_AREA = {"access": "DSS05", "change": "BAI06", "trail": "DSS05", "recovery": "DSS04"}


class UnsupportedEvidence(ValueError):
    """The CSV is not one of the database evidence layouts these tests understand."""


@dataclass(frozen=True)
class Row:
    line: int
    values: dict[str, str]

    def __getitem__(self, column: str) -> str:
        return self.values.get(column, "")


@dataclass(frozen=True)
class CaatResult:
    title: str
    area: str
    risk_level: str
    risk: str
    expected: str
    technique: str
    flags: tuple[tuple[int, str], ...]


def number(text: str) -> Decimal | None:
    try:
        value = Decimal(text.replace(",", ""))
    except InvalidOperation:
        return None
    return value if value.is_finite() else None


def moment(text: str) -> datetime | None:
    """Parse a local date or date-time. Evidence is read in the client's local time."""
    try:
        return datetime.fromisoformat(text).replace(tzinfo=None)
    except ValueError:
        return None


def percent_change(old: Decimal, new: Decimal) -> Decimal:
    return (new - old) / abs(old) * 100


def trailing_number(text: str) -> int | None:
    match = re.search(r"(\d+)$", text)
    return int(match[1]) if match else None


# --- Tests that apply to the audit trail of every module ---

def incomplete_trail(rows, **_):
    """Each event needs who, when, what and before/after values, and event numbers must not skip."""
    flags, previous = [], None
    for row in rows:
        missing = [name for name in ("record_id", "field_changed", "changed_by") if not row[name]]
        if moment(row["changed_at"]) is None:
            missing.append("changed_at")
        if row["action"] in {"UPDATE", "DELETE"} and not row["old_value"]:
            missing.append("old_value")
        if row["action"] in {"INSERT", "UPDATE"} and not row["new_value"]:
            missing.append("new_value")
        if missing:
            flags.append((row.line, f"{row['event_id']} has no {', '.join(missing)}"))
        current = trailing_number(row["event_id"])
        if current is not None and previous is not None and current != previous + 1:
            flags.append((row.line, f"event number goes from {previous} to {current}; log entries may be missing or repeated"))
        previous = current if current is not None else previous
    return flags


def outside_office_hours(rows, start, end, **_):
    flags = []
    for row in rows:
        changed = moment(row["changed_at"])
        if changed is None:
            continue  # reported by incomplete_trail
        if changed.weekday() >= 5 or not start <= changed.time() <= end:
            flags.append((row.line, f"{row['event_id']} changed on {changed:%a %Y-%m-%d %H:%M} by "
                                    f"{row['changed_by'] or 'an unrecorded user'}"))
    return flags


def unauthorized_change(rows, **_):
    flags = []
    for row in rows:
        problems = []
        if not row["approved_by"]:
            problems.append("no approver")
        elif row["approved_by"] == row["changed_by"]:
            problems.append("the same person as preparer and approver")
        if not row["document_ref"]:
            problems.append("no supporting document reference")
        if problems:
            flags.append((row.line, f"{row['event_id']} on {row['record_id']} has {' and '.join(problems)}"))
    return flags


def direct_database_change(rows, **_):
    return [(row.line, f"{row['event_id']} on {row['record_id']} came from {row['source'] or 'an unrecorded source'}")
            for row in rows if row["source"] != "APP"]


def broken_value_chain(rows, **_):
    """The old value of a change must equal the new value left by the previous change to that field."""
    flags, last = [], {}
    for row in rows:
        key = (row["record_id"], row["field_changed"])
        if row["action"] != "INSERT" and key in last and row["old_value"] != last[key]:
            flags.append((row.line, f"{row['event_id']} starts from {row['old_value'] or 'a blank value'} but the last "
                                    f"recorded {row['field_changed']} of {row['record_id']} was {last[key]}"))
        last[key] = row["new_value"]
    return flags


# Each entry: check, title, main area, screening level, risk, expected condition, technique.
TRAIL_TESTS = (
    (incomplete_trail, "Audit trail completeness", "trail", "High",
     "Changes cannot be traced to a person, time and before/after value.",
     "Every event has who, when, what and before/after values, and event numbers are continuous.",
     "Completeness and sequence (gap) test"),
    (outside_office_hours, "Changes outside office hours", "trail", "Medium",
     "Records may be altered when supervision is absent.",
     "Changes happen in approved working hours, or approved overtime or a scheduled job explains them.",
     "Date and time filter on the full audit trail"),
    (unauthorized_change, "Approval and supporting document", "access", "High",
     "Unapproved or self-approved changes may be posted.",
     "An independent person approved each change and a source document supports it.",
     "Field comparison of preparer, approver and document reference"),
    (direct_database_change, "Changes made outside the application", "access", "High",
     "A direct database change bypasses application validation and approval.",
     "Changes are made through the application; a direct change has an approved emergency ticket.",
     "Filter on the source of each change"),
    (broken_value_chain, "Before and after value continuity", "integrity", "High",
     "A record may have been altered without being logged, so the audit trail is not reliable.",
     "Each old value equals the previous new value for the same record and field.",
     "Re-performance of the value history per record"),
)


# --- HR ---

def hr_own_record(rows, **_):
    return [(row.line, f"{row['changed_by']} changed {row['field_changed']} on their own record")
            for row in rows if row["record_id"] and row["record_id"] == row["changed_by"]]


def hr_after_leaving(rows, **_):
    flags, left = [], set()
    for row in rows:
        if row["record_id"] in left:
            flags.append((row.line, f"{row['event_id']} changed {row['field_changed']} of {row['record_id']} after termination"))
        if row["field_changed"] == "status":
            (left.add if row["new_value"] == "terminated" else left.discard)(row["record_id"])
    return flags


def hr_large_pay_rise(rows, **_):
    flags = []
    for row in rows:
        old, new = number(row["old_value"]), number(row["new_value"])
        if row["field_changed"] == "monthly_salary_myr" and old and new is not None:
            rise = percent_change(old, new)
            if rise > PAY_RISE_LIMIT:
                flags.append((row.line, f"{row['record_id']} salary rose {rise:.1f} percent from {old} to {new}"))
    return flags


# --- Sales ---

def sales_after_posting(rows, **_):
    flags, posted = [], set()
    for row in rows:
        if row["record_id"] in posted:
            flags.append((row.line, f"{row['event_id']} changed {row['field_changed']} of {row['record_id']} after posting"))
        if row["field_changed"] == "status" and row["new_value"] == "posted":
            posted.add(row["record_id"])
    return flags


def sales_discount(rows, **_):
    flags = []
    for row in rows:
        value = number(row["new_value"])
        if row["field_changed"] == "discount_pct" and value is not None and value > DISCOUNT_LIMIT:
            flags.append((row.line, f"{row['record_id']} discount is {value} percent; the limit is {DISCOUNT_LIMIT} percent"))
    return flags


def sales_invoice_sequence(rows, **_):
    flags, seen = [], {}
    for row in rows:
        record = row["record_id"]
        if row["action"] == "DELETE":
            flags.append((row.line, f"{record} was deleted instead of reversed by a credit note"))
        if row["action"] == "INSERT" and row["field_changed"] == "invoice_total":
            if record in seen:
                flags.append((row.line, f"{record} was created twice; first on line {seen[record]}"))
            seen.setdefault(record, row.line)
    numbered = sorted((trailing_number(record), line) for record, line in seen.items()
                      if trailing_number(record) is not None)
    for (before, _line), (after, line) in zip(numbered, numbered[1:]):
        if after > before + 1:
            flags.append((line, f"{after - before - 1} invoice number(s) missing before number {after}"))
    return flags


# --- Purchasing in an audit firm ---

def purchase_three_way_match(rows, **_):
    orders, received, flags = {}, set(), []
    for row in rows:
        record = row["record_id"]
        if row["field_changed"] == "order_total":
            orders[record] = number(row["new_value"])
        if row["field_changed"] == "goods_received":
            received.add(record)
        if row["field_changed"] != "invoice_total":
            continue
        order, invoice = orders.get(record), number(row["new_value"])
        if record not in orders:
            flags.append((row.line, f"{record} was invoiced without an earlier purchase order"))
        elif order and invoice is not None and abs(percent_change(order, invoice)) > PRICE_DIFFERENCE_LIMIT:
            flags.append((row.line, f"{record} invoice {invoice} differs from order {order} by more than "
                                    f"{PRICE_DIFFERENCE_LIMIT} percent"))
        if record not in received:
            flags.append((row.line, f"{record} was invoiced before any receipt or service acceptance"))
    return flags


def purchase_split_orders(rows, **_):
    """Orders within the approval limit, to one supplier, a few days apart, that together exceed it."""
    flags, by_supplier = [], defaultdict(list)
    for row in rows:
        amount, changed, supplier = number(row["new_value"]), moment(row["changed_at"]), row["supplier"]
        if (row["action"], row["field_changed"]) != ("INSERT", "order_total") or not supplier:
            continue
        if amount is None or changed is None or amount > ORDER_APPROVAL_LIMIT:
            continue
        earlier = [value for when, value in by_supplier[supplier]
                   if abs(changed - when) <= timedelta(days=SPLIT_ORDER_DAYS)]
        total = amount + sum(earlier)
        if earlier and total > ORDER_APPROVAL_LIMIT:
            flags.append((row.line, f"{row['record_id']} and {len(earlier)} earlier order(s) to {supplier} within "
                                    f"{SPLIT_ORDER_DAYS} days total {total}, above the {ORDER_APPROVAL_LIMIT} limit"))
        by_supplier[supplier].append((changed, amount))
    return flags


def purchase_supplier_risk(rows, **_):
    """Payments soon after a payment-detail change, and suppliers that are also audit clients."""
    flags, details_changed, reported = [], {}, set()
    for row in rows:
        when, supplier = moment(row["changed_at"]), row["supplier"]
        if row["related_audit_client"].lower() == "yes" and supplier not in reported:
            reported.add(supplier)
            flags.append((row.line, f"{supplier} is also an audit client of the firm; check the independence review"))
        if row["field_changed"] == "payment_details" and when:
            details_changed[supplier] = when
        if row["field_changed"] == "payment_total" and when and supplier in details_changed:
            days = (when - details_changed[supplier]).days
            if 0 <= days <= PAYMENT_AFTER_BANK_CHANGE_DAYS:
                flags.append((row.line, f"{supplier} was paid {days} day(s) after its payment details changed"))
    return flags


# --- Stock ---

def stock_negative(rows, **_):
    return [(row.line, f"{row['record_id']} balance is {row['new_value']}") for row in rows
            if row["field_changed"] == "qty_on_hand" and (number(row["new_value"]) or 0) < 0]


def stock_large_adjustment(rows, **_):
    flags = []
    for row in rows:
        old, new = number(row["old_value"]), number(row["new_value"])
        if row["movement"] == "adjustment" and old and new is not None:
            size = percent_change(old, new)
            if abs(size) > STOCK_ADJUSTMENT_LIMIT:
                flags.append((row.line, f"{row['record_id']} was adjusted by {size:.1f} percent from {old} to {new}"))
    return flags


def stock_movement(rows, **_):
    """Recalculate each balance: receipts add and issues subtract."""
    flags = []
    for row in rows:
        old, new, quantity = (number(row[name]) for name in ("old_value", "new_value", "movement_qty"))
        sign = {"receipt": 1, "issue": -1}.get(row["movement"])
        if sign and None not in (old, new, quantity) and old + sign * quantity != new:
            flags.append((row.line, f"{row['record_id']} {row['movement']} of {quantity} should give "
                                    f"{old + sign * quantity}, not {new}"))
    return flags


MODULE_TESTS = {
    "hr": (
        (hr_own_record, "Employee changing their own record", "access", "High",
         "An employee may raise their own pay or benefits.",
         "No user can change their own employee or payroll record.", "Match of user ID to employee ID"),
        (hr_after_leaving, "Changes after termination", "integrity", "High",
         "A leaver may be paid or kept active (ghost employee).",
         "After termination only an approved final settlement changes the record.", "Event-order test per employee"),
        (hr_large_pay_rise, "Large salary increase", "integrity", "Medium",
         "Salary may be changed in error or without authority.",
         f"Increases above {PAY_RISE_LIMIT} percent agree to an approved HR letter.", "Recalculation and limit test"),
    ),
    "sales": (
        (sales_after_posting, "Invoice changed after posting", "integrity", "High",
         "Recorded revenue may be altered without a credit note.",
         "Posted invoices are locked; corrections use an approved credit note.", "Event-order test per invoice"),
        (sales_discount, "Discount above the limit", "access", "Medium",
         "Revenue may be lost through unauthorized pricing.",
         f"Discounts above {DISCOUNT_LIMIT} percent have sales manager approval.", "Limit test"),
        (sales_invoice_sequence, "Invoice numbering and deletion", "integrity", "High",
         "Invoices may be missing, duplicated or deleted, so sales are incomplete.",
         "Invoice numbers are unique and continuous and no invoice is deleted.", "Gap and duplicate test"),
    ),
    "purchasing": (
        (purchase_three_way_match, "Order, receipt and invoice match", "integrity", "High",
         "The firm may pay for goods or services it did not order or receive.",
         f"Each invoice follows a receipt and agrees to the order within {PRICE_DIFFERENCE_LIMIT} percent.",
         "Three-way match"),
        (purchase_split_orders, "Split purchase orders", "access", "High",
         "Orders may be split to avoid the approval limit.",
         f"Related orders above MYR {ORDER_APPROVAL_LIMIT} in total have director approval.",
         "Aggregation by supplier and date"),
        (purchase_supplier_risk, "Supplier independence and payment details", "access", "High",
         "A supplier that is also an audit client threatens independence, and changed details may divert a payment.",
         "Related suppliers have a documented independence review; payment-detail changes are confirmed before payment.",
         "Match of suppliers to audit clients and date comparison"),
    ),
    "stock": (
        (stock_negative, "Negative stock balance", "integrity", "High",
         "Issues may be recorded before receipts, or stock may be fictitious.",
         "No item has a balance below zero.", "Limit test"),
        (stock_large_adjustment, "Large stock adjustment", "integrity", "High",
         "Theft or counting errors may be hidden by an adjustment.",
         f"Adjustments above {STOCK_ADJUSTMENT_LIMIT} percent have a count sheet and independent approval.",
         "Recalculation and limit test"),
        (stock_movement, "Stock movement recalculation", "integrity", "High",
         "The recorded balance does not follow from the movement.",
         "Opening balance plus receipts less issues equals the new balance.", "Recalculation"),
    ),
}


# --- Database administration evidence ---

def access_unapproved(rows, **_):
    flags = []
    for row in rows:
        missing = [label for column, label in (("approved_ref", "approval reference"), ("owner", "named owner"))
                   if not row[column]]
        if missing:
            flags.append((row.line, f"{row['account']} ({row['privilege']}) has no {' or '.join(missing)}"))
    return flags


def access_excess(rows, **_):
    return [(row.line, f"{row['account']} is a {'service' if row['account_type'] == 'service' else 'developer'} "
                       f"account with {row['privilege']}")
            for row in rows if row["privilege"] == "db_owner"
            and (row["account_type"] == "service" or row["account"].startswith("DEV"))]


def access_dormant(rows, **_):
    used = [(row, moment(row["last_used"])) for row in rows]
    latest = max((when for _row, when in used if when), default=None)
    return [(row.line, f"{row['account']} was last used {(latest - when).days} days before the newest activity")
            for row, when in used if when and (latest - when).days > DORMANT_DAYS]


def change_before_approval(rows, **_):
    flags = []
    for row in rows:
        approved, deployed = moment(row["approved_at"]), moment(row["deployed_at"])
        if row["emergency_ref"]:
            continue  # the emergency approval is inspected separately
        if not approved:
            flags.append((row.line, f"{row['change_id']} has no approval time"))
        elif deployed and deployed < approved:
            flags.append((row.line, f"{row['change_id']} was deployed before approval with no emergency reference"))
    return flags


def change_self_approved(rows, **_):
    return [(row.line, f"{row['change_id']} was approved and deployed by {row['deployed_by']}")
            for row in rows if row["deployed_by"] and row["deployed_by"] == row["approved_by"]]


def log_not_reviewed(rows, **_):
    flags = []
    for row in rows:
        ending, reviewed = moment(row["week_ending"]), moment(row["reviewed_on"])
        if not row["reviewed_by"] or not reviewed:
            flags.append((row.line, f"no review is recorded for the week ending {row['week_ending']}"))
        elif ending and (reviewed - ending).days > LOG_REVIEW_DAYS:
            flags.append((row.line, f"week ending {row['week_ending']} was reviewed {(reviewed - ending).days} days later"))
    return flags


def backup_missed(rows, **_):
    flags, previous = [], None
    for row in rows:
        if "backup" not in row["job_type"]:
            continue
        if row["result"] != "success":
            flags.append((row.line, f"{row['job_id']} result is {row['result'] or 'blank'}"))
            continue
        ran = moment(row["run_date"])
        if ran and previous and (ran.date() - previous).days > 1:
            flags.append((row.line, f"no successful backup is recorded between {previous} and {ran.date()}"))
        previous = ran.date() if ran else previous
    return flags


def restore_not_tested(rows, **_):
    """Compare the newest successful restore test with the newest backup in the same log."""
    dated = [(moment(row["run_date"]), row) for row in rows if moment(row["run_date"])]
    backups = [(when, row.line) for when, row in dated if "backup" in row["job_type"]]
    restores = [(when, row.line) for when, row in dated
                if row["job_type"] == "restore_test" and row["result"] == "success"]
    if not backups:
        return [(rows[0].line, "the log contains no dated backup to compare with restore tests")]
    newest, backup_line = max(backups)
    if not restores:
        return [(backup_line, "no successful restore test is recorded")]
    tested, restore_line = max(restores)
    days = (newest - tested).days
    if days > RESTORE_TEST_DAYS:
        return [(restore_line, f"the last successful restore test was {days} days before the newest backup")]
    return []


ADMIN_TESTS = {
    "access": (
        (access_unapproved, "Privileged account approval and ownership", "access", "High",
         "Unapproved or unowned accounts can change any record.",
         "Each privileged account has an approval reference and a named owner.", "Completeness test"),
        (access_excess, "Excess database privilege", "access", "High",
         "Service and developer accounts can bypass application controls.",
         "Service and developer accounts do not hold database owner rights in production.", "Rule test on account type"),
        (access_dormant, "Dormant privileged account", "access", "Medium",
         "Unused accounts may be misused without notice.",
         f"Accounts unused for more than {DORMANT_DAYS} days are disabled or justified.", "Ageing analysis"),
    ),
    "change": (
        (change_before_approval, "Change deployed before approval", "change", "High",
         "Unauthorized changes may reach production data.",
         "Approval comes before deployment, or an emergency reference exists.", "Date comparison"),
        (change_self_approved, "Change approved by its deployer", "change", "High",
         "One person can change the database without challenge.",
         "The approver and deployer are different people.", "Field comparison"),
    ),
    "log_review": (
        (log_not_reviewed, "Audit log review on schedule", "trail", "High",
         "Misuse may go unnoticed.",
         f"An independent reviewer signs each weekly log review within {LOG_REVIEW_DAYS} days.", "Completeness and ageing"),
    ),
    "backup": (
        (backup_missed, "Daily backup completeness", "recovery", "High",
         "Data created since the last good backup could be lost.",
         "A successful backup exists for every day.", "Gap test on dates and results"),
        (restore_not_tested, "Restore test frequency", "recovery", "High",
         "Backups may not be usable when needed.",
         "A successful restore test is recorded at least once each quarter.", "Ageing analysis"),
    ),
}

TRAIL_COLUMNS = {"event_id", "module", "record_id", "action", "field_changed", "old_value", "new_value",
                 "changed_at", "changed_by", "approved_by", "document_ref", "source"}
MODULE_COLUMNS = {
    "hr": set(), "sales": set(), "purchasing": {"supplier", "related_audit_client"},
    "stock": {"movement", "movement_qty"},
}
ADMIN_COLUMNS = {
    "access": {"account", "account_type", "privilege", "owner", "approved_ref", "last_used"},
    "change": {"change_id", "approved_at", "deployed_at", "approved_by", "deployed_by", "emergency_ref"},
    "log_review": {"week_ending", "reviewed_by", "reviewed_on"},
    "backup": {"job_id", "job_type", "run_date", "result"},
}
KIND_LABELS = {
    "hr": "HR and payroll audit trail", "sales": "Sales audit trail",
    "purchasing": "Purchasing audit trail (audit firm)", "stock": "Stock audit trail",
    "access": "Privileged account listing", "change": "Database change register",
    "log_review": "Audit log review register", "backup": "Backup and restore log",
}


def read_evidence(csv_text: str) -> tuple[str, list[Row]]:
    """Return (kind, data rows). Reject a layout the tests cannot evaluate completely."""
    reader = csv.DictReader(io.StringIO(csv_text), restval="")
    try:
        columns = {(name or "").strip() for name in reader.fieldnames or []}
        rows = [Row(reader.line_num, {(key or "").strip(): value.strip() for key, value in raw.items()
                                      if isinstance(value, str)}) for raw in reader]
    except csv.Error as exc:
        raise UnsupportedEvidence("The CSV is malformed. Export it again and retry.") from exc
    is_trail = {"event_id", "module"} <= columns
    if is_trail:
        required = TRAIL_COLUMNS
    else:
        kind = next((name for name, needed in ADMIN_COLUMNS.items() if needed <= columns), None)
        if kind is None:
            raise UnsupportedEvidence("This CSV is not a database evidence layout. Use an audit trail, privileged "
                                      "account listing, change register, log review register or backup log.")
        required = ADMIN_COLUMNS[kind]
    # Skip blank lines and the "SYNTHETIC TRAINING DATA" note row.
    rows = [row for row in rows if any(row[name] for name in required)]
    if not rows:
        raise UnsupportedEvidence("The file has no data rows to test.")
    if not is_trail:
        if kind == "backup":
            rows.sort(key=lambda row: row["run_date"])
        return kind, rows
    modules = {row["module"] for row in rows}
    if len(modules) != 1 or not modules <= set(MODULE_TESTS):
        raise UnsupportedEvidence("An audit trail file must hold one module: hr, sales, purchasing or stock.")
    kind = modules.pop()
    missing = (TRAIL_COLUMNS | MODULE_COLUMNS[kind]) - columns
    if missing:
        raise UnsupportedEvidence("The audit trail is missing required columns: " + ", ".join(sorted(missing)) + ".")
    # Event-order tests need the order in which the database logged the events.
    rows.sort(key=lambda row: (trailing_number(row["event_id"]) or 0, row.line))
    return kind, rows


def run_tests(csv_text: str, start: time = OFFICE_START, end: time = OFFICE_END) -> tuple[str, int, list[CaatResult]]:
    """Return (kind, number of rows tested, one result per test)."""
    if start >= end:
        raise UnsupportedEvidence("Office hours must start before they end.")
    kind, rows = read_evidence(csv_text)
    tests = TRAIL_TESTS + MODULE_TESTS[kind] if kind in MODULE_TESTS else ADMIN_TESTS[kind]
    return kind, len(rows), [
        CaatResult(title, area, level, risk, expected, technique, tuple(check(rows, start=start, end=end)))
        for check, title, area, level, risk, expected, technique in tests
    ]


def describe_flags(result: CaatResult, count: int) -> str:
    if not result.flags:
        return f"0 flags from {count} row(s) tested."
    listed = "; ".join(f"line {line}: {note}" for line, note in result.flags[:MAX_LISTED_ROWS])
    hidden = len(result.flags) - MAX_LISTED_ROWS
    more = f"; and {hidden} more" if hidden > 0 else ""
    text = f"{len(result.flags)} flag(s) from {count} row(s). {listed}{more}"
    return text if len(text) <= 1000 else text[:960] + " ... (shortened; see the source file)"


def result_to_procedure(result: CaatResult, count: int, source_line: str) -> AuditProcedure:
    flagged = bool(result.flags)
    return AuditProcedure(
        area=f"{AREAS[result.area]}: {result.title}",
        identified_risk=result.risk,
        documented_observation=describe_flags(result, count),
        source_excerpt=source_line[:1000],
        existing_control="Not confirmed by this file. Inquire and inspect the policy.",
        control_weakness="Possible weakness; confirm with other evidence." if flagged else "None indicated by this test.",
        risk_level=result.risk_level if flagged else "Low",
        impact=result.risk,
        likelihood=f"{len(result.flags)} flagged item(s) in the tested file.",
        risk_justification="Screening level set by a fixed rule. The auditor must reassess it.",
        objective=f"Confirm this condition: {result.expected}",
        steps=[
            "Agree the file's row count and period to the source database before relying on it.",
            "Trace each flagged line to the approved form and source document, and record the explanation."
            if flagged else "Re-perform the test on a sample of rows to confirm the result.",
            "Record the criterion, evidence, conclusion and rationale in the evaluation.",
        ],
        technique=f"CAAT: {result.technique}",
        required_evidence="This file, the approved policy and the source document for each flagged item.",
        expected_condition=result.expected,
        recommendation="If confirmed, correct the record, find the cause and strengthen the control."
        if flagged else "No action from this test alone.",
        framework_alignment=COBIT_BY_AREA.get(result.area, ""),
    )


def build_report(csv_text: str, start: time = OFFICE_START, end: time = OFFICE_END) -> tuple[str, AuditReport]:
    """Turn the test results into a draft DBMS report. The auditor still evaluates every procedure."""
    if len(csv_text.encode("utf-8")) > MAX_AUDIT_BYTES:
        raise UnsupportedEvidence("This file is too large. Split it by period and upload the parts separately.")
    kind, count, results = run_tests(csv_text, start, end)
    lines = csv_text.splitlines()
    flagged = [result for result in results if result.flags]
    clean = [result.title for result in results if not result.flags]
    levels = {result.risk_level for result in flagged}
    scope = "Screen every row of one exported file with fixed rules."
    if kind in MODULE_TESTS:
        scope += f" Office hours used: {start:%H:%M} to {end:%H:%M}, Monday to Friday."
    report = AuditReport(
        rule_based=True,
        summary=f"{KIND_LABELS[kind]}: {len(results)} fixed-rule test(s) on {count} row(s); "
                f"{len(flagged)} raised flags. No language model was used.",
        purpose_and_scope=scope,
        processes_and_systems=KIND_LABELS[kind],
        administrative_controls="Not tested by this file. Inspect the policy, approvals and role assignments.",
        physical_controls="Not tested by this file. Observe server room and backup media security separately.",
        technical_controls="Tests with no flags: " + ("; ".join(clean) or "none") + ".",
        overall_risk="High" if "High" in levels else "Medium" if levels else "Low",
        overall_justification="Highest screening level among the flagged tests. Flags are not confirmed findings.",
        missing_information=[
            "Proof that the export is complete and unaltered: row count, query used and who extracted it.",
            "The approved policy for office hours, public holidays, overtime, limits and approval levels.",
            "Source documents and explanations for each flagged item.",
        ],
        # A test with no flags cites the header line, because the whole file was tested.
        procedures=[result_to_procedure(result, count, lines[(result.flags[0][0] if result.flags else 1) - 1].strip())
                    for result in results],
    )
    return kind, AuditReport.model_validate(redact_report_values(report.model_dump()))
