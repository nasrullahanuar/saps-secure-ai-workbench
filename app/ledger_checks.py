"""Rule-based ledger checks: plain arithmetic, so results do not depend on the language model."""

import csv
from datetime import date
from decimal import Decimal, InvalidOperation
import io

ROUND_UNIT = Decimal("1000")


def _column(fields: list[str], word: str) -> str | None:
    return next((field for field in fields if field and word in field.lower()), None)


def ledger_exceptions(csv_text: str) -> list[tuple[int, str]]:
    """Return (physical line number, note) pairs. Notes never repeat free text from the file."""
    reader = csv.DictReader(io.StringIO(csv_text))
    fields = list(reader.fieldnames or [])
    date_field, amount_field = _column(fields, "date"), _column(fields, "amount")
    if not date_field or not amount_field:
        return []
    # A duplicate is a row that matches an earlier one on everything except its transaction id.
    compared = [field for field in fields if field and "transaction" not in field.lower()]
    first_seen: dict[tuple, int] = {}
    findings: list[tuple[int, str]] = []
    for row in reader:
        line = reader.line_num
        try:
            posted = date.fromisoformat((row[date_field] or "").strip())
            amount = Decimal((row[amount_field] or "").replace(",", "").strip())
        except (ValueError, InvalidOperation):
            continue
        if not amount.is_finite():
            continue
        label = f"Line {line} ({posted.isoformat()}, MYR {amount:.2f})"
        if amount and amount % ROUND_UNIT == 0:
            findings.append((line, f"{label}: round amount, a multiple of MYR 1,000"))
        if posted.weekday() >= 5:
            day = "Saturday" if posted.weekday() == 5 else "Sunday"
            findings.append((line, f"{label}: weekend posting, {day}"))
        key = tuple((row[field] or "").strip() for field in compared)
        if key in first_seen:
            findings.append((line, f"{label}: possible duplicate of line {first_seen[key]}"))
        else:
            first_seen[key] = line
    return findings
