"""General-ledger completeness checks and engagement settings.

Engagement settings come from uploaded CSV files, so they pass the same upload controls
and every draft cites the settings it used:
  parameters file  -> columns parameter,value   (materiality_myr, client_state)
  holiday calendar -> column holiday_date        (optional state column; blank = national)
Journal checks run on a double-entry ledger with journal_no, debit_myr and credit_myr columns.
Notes never repeat names or free text from the files.
"""

from collections import defaultdict
import csv
from datetime import date
from decimal import Decimal, InvalidOperation
import io
import re

from app.ledger_checks import (
    CLEARLY_TRIVIAL_PERCENT, DAY_NAMES, MALAYSIAN_STATES, AuditSettings, exact_column, parse_amount, weekend_days,
)

JOURNAL = {"journal_no", "journal_number", "entry_no", "voucher_no"}
DEBIT = {"debit", "debit_myr"}
CREDIT = {"credit", "credit_myr"}


def _rows(text: str) -> tuple[list[str], list[tuple[int, dict[str, str]]]]:
    reader = csv.DictReader(io.StringIO(text))
    fields = [(field or "").strip().lower() for field in reader.fieldnames or []]
    rows = []
    for row in reader:
        clean = {key.strip().lower(): (value or "").strip()
                 for key, value in row.items() if isinstance(key, str) and isinstance(value, str)}
        rows.append((reader.line_num, clean))
    return fields, rows


def engagement_settings(csv_files: dict[int, str]) -> tuple[AuditSettings, list[tuple[int, int, str]]]:
    """Read settings from parameter and holiday files; return them with cited "applied" notes."""
    materiality: Decimal | None = None
    state: str | None = None
    holidays: dict[date, set[str]] = defaultdict(set)
    notes: list[tuple[int, int, str]] = []

    for document_id, text in csv_files.items():
        fields, rows = _rows(text)
        if fields[:2] == ["parameter", "value"]:
            for line, row in rows:
                name, value = row.get("parameter", "").lower(), row.get("value", "")
                if name == "materiality_myr":
                    try:
                        amount = parse_amount(value)
                    except InvalidOperation:
                        amount = Decimal(0)
                    if amount > 0:
                        materiality = amount
                        trivial = amount * CLEARLY_TRIVIAL_PERCENT / 100
                        notes.append((document_id, line, f"Engagement setting line {line}: materiality MYR {amount:,.2f} applied; "
                                                         f"round amounts below MYR {trivial:,.2f} are treated as clearly trivial"))
                        continue
                elif name == "client_state" and value.lower() in MALAYSIAN_STATES:
                    state = value.lower()
                    days = sorted(weekend_days(state, date.today()))
                    names = " and ".join(DAY_NAMES[day] for day in days)
                    notes.append((document_id, line, f"Engagement setting line {line}: client state {state.title()} applied; "
                                                     f"weekend is {names}"))
                    continue
                # Never fail silently: an unreadable setting is reported, not ignored.
                notes.append((document_id, line, f"Engagement setting line {line}: not recognised or invalid, ignored"))
        elif "holiday_date" in fields:
            loaded = 0
            for line, row in rows:
                try:
                    holiday = date.fromisoformat(row.get("holiday_date", ""))
                except ValueError:
                    notes.append((document_id, line, f"Holiday calendar line {line}: date not readable, ignored"))
                    continue
                holiday_state = row.get("state", "").lower()
                holidays[holiday].add(holiday_state if holiday_state in MALAYSIAN_STATES else "")
                loaded += 1
            if rows:
                first_line = rows[0][0]
                notes.append((document_id, first_line, f"Holiday calendar: {loaded} public holiday date(s) loaded"))

    return AuditSettings(materiality=materiality, state=state, holidays=dict(holidays)), notes


def journal_exceptions(csv_text: str) -> list[tuple[int, str]]:
    """Completeness and accuracy checks for a double-entry journal listing."""
    fields, rows = _rows(csv_text)
    journal_f, debit_f, credit_f = exact_column(fields, JOURNAL), exact_column(fields, DEBIT), exact_column(fields, CREDIT)
    if not journal_f or not debit_f or not credit_f:
        return []

    findings: list[tuple[int, str]] = []
    journals: dict[str, list[tuple[int, Decimal, Decimal]]] = defaultdict(list)
    for line, row in rows:
        try:
            debit = parse_amount(row.get(debit_f), blank_is_zero=True)
            credit = parse_amount(row.get(credit_f), blank_is_zero=True)
        except InvalidOperation:
            findings.append((line, f"Line {line}: debit or credit is not a readable amount"))
            continue
        # 1. Each journal line should be either a debit or a credit.
        if debit and credit:
            findings.append((line, f"Line {line}: has both a debit and a credit amount"))
        elif not debit and not credit:
            findings.append((line, f"Line {line}: has no debit or credit amount"))
        journals[row.get(journal_f, "").lower()].append((line, debit, credit))

    # 2. Each journal must balance: total debits equal total credits.
    for entries in journals.values():
        debits = sum((debit for _, debit, _ in entries), Decimal(0))
        credits = sum((credit for _, _, credit in entries), Decimal(0))
        if debits != credits:
            lines = ", ".join(str(line) for line, _, _ in entries)
            findings.append((entries[0][0], f"Line {entries[0][0]}: journal out of balance (lines {lines}): debits "
                                            f"MYR {debits:,.2f}, credits MYR {credits:,.2f}, difference MYR {debits - credits:,.2f}"))

    # 3. Completeness: journal numbers should run without gaps (e.g. JV-0004 then JV-0006).
    numbered: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for journal, entries in journals.items():
        match = re.fullmatch(r"(.*?)(\d+)", journal)
        if match:
            numbered[match.group(1)].append((int(match.group(2)), entries[0][0]))
    for series in numbered.values():
        series.sort()
        for (previous, _), (number, line) in zip(series, series[1:]):
            if number - previous > 1:
                missing = number - previous - 1
                findings.append((line, f"Line {line}: journal sequence gap, {missing} number(s) missing "
                                       f"between journal numbers ending {previous} and {number}"))

    return sorted(findings, key=lambda item: item[0])
