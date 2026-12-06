"""Rule-based ledger checks: plain arithmetic, so results do not depend on the language model."""

import csv
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation
import io

ROUND_UNIT = Decimal("1000")
# Amounts below this share of materiality are "clearly trivial" and are not flagged as round.
CLEARLY_TRIVIAL_PERCENT = Decimal("5")

# States whose weekend is Friday and Saturday (as at 2026). Johor used a Friday-Saturday weekend
# from 2014 to 2024 and returned to Saturday-Sunday on 1 January 2025.
FRIDAY_SATURDAY_STATES = {"kedah", "kelantan", "terengganu"}
MALAYSIAN_STATES = {
    "johor", "kedah", "kelantan", "melaka", "negeri sembilan", "pahang", "perak", "perlis",
    "pulau pinang", "sabah", "sarawak", "selangor", "terengganu",
    "kuala lumpur", "labuan", "putrajaya",
}
DAY_NAMES = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


@dataclass(frozen=True)
class AuditSettings:
    """Engagement settings. The defaults reproduce the original fixed rules."""
    materiality: Decimal | None = None
    state: str | None = None
    holidays: dict[date, set[str]] = field(default_factory=dict)  # date -> states ("" means national)

    @property
    def round_threshold(self) -> Decimal:
        return self.materiality * CLEARLY_TRIVIAL_PERCENT / 100 if self.materiality else Decimal(0)


def weekend_days(state: str | None, posted: date) -> set[int]:
    """Weekday numbers (Monday=0) that are the weekend for this state on this date."""
    if state in FRIDAY_SATURDAY_STATES or (state == "johor" and 2014 <= posted.year <= 2024):
        return {4, 5}
    return {5, 6}


def _column(fields: list[str], word: str) -> str | None:
    return next((field for field in fields if field and word in field.lower()), None)


def exact_column(fields: list[str], names: set[str]) -> str | None:
    return next((field for field in fields if field and field.strip().lower() in names), None)


def parse_amount(text: str | None, blank_is_zero: bool = False) -> Decimal:
    """Parse an amount; raise for blanks (unless allowed), text, NaN or infinity."""
    clean = (text or "").replace(",", "").strip()
    value = Decimal(clean or ("0" if blank_is_zero else "invalid"))
    if not value.is_finite():
        raise InvalidOperation
    return value


def ledger_exceptions(csv_text: str, settings: AuditSettings | None = None) -> list[tuple[int, str]]:
    """Return (physical line number, note) pairs. Notes never repeat free text from the file."""
    settings = settings or AuditSettings()
    reader = csv.DictReader(io.StringIO(csv_text))
    fields = list(reader.fieldnames or [])
    date_field, amount_field = _column(fields, "date"), _column(fields, "amount")
    # A double-entry ledger has debit and credit columns instead of one amount column.
    debit_field, credit_field = exact_column(fields, {"debit", "debit_myr"}), exact_column(fields, {"credit", "credit_myr"})
    if not date_field or not (amount_field or (debit_field and credit_field)):
        return []
    # A duplicate is a row that matches an earlier one on everything except its transaction id.
    compared = [field for field in fields if field and "transaction" not in field.lower()]
    first_seen: dict[tuple, int] = {}
    findings: list[tuple[int, str]] = []
    for row in reader:
        line = reader.line_num
        try:
            posted = date.fromisoformat((row[date_field] or "").strip())
            if amount_field:
                amount = parse_amount(row[amount_field])
            else:
                # One side of a journal line is normally blank.
                debit = parse_amount(row[debit_field], blank_is_zero=True)
                credit = parse_amount(row[credit_field], blank_is_zero=True)
                amount = debit or credit
        except (ValueError, InvalidOperation):
            continue
        label = f"Line {line} ({posted.isoformat()}, MYR {amount:.2f})"

        if amount and amount % ROUND_UNIT == 0 and abs(amount) >= settings.round_threshold:
            findings.append((line, f"{label}: round amount, a multiple of MYR 1,000"))
        if settings.materiality and abs(amount) >= settings.materiality:
            findings.append((line, f"{label}: at or above materiality of MYR {settings.materiality:,.2f}"))

        if posted.weekday() in weekend_days(settings.state, posted):
            where = f" in {settings.state.title()}" if settings.state else ""
            findings.append((line, f"{label}: weekend posting{where}, {DAY_NAMES[posted.weekday()]}"))
        holiday_states = settings.holidays.get(posted, set())
        if "" in holiday_states or (settings.state and settings.state in holiday_states):
            findings.append((line, f"{label}: posted on a public holiday"))

        key = tuple((row[field] or "").strip() for field in compared)
        if key in first_seen:
            findings.append((line, f"{label}: possible duplicate of line {first_seen[key]}"))
        else:
            first_seen[key] = line
    return findings
