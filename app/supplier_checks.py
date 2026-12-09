"""Supplier master file checks, optionally compared with an employee master file.

File types are recognised by their key column:
  supplier master -> supplier_code (with supplier_name, ssm_registration_no, address,
                     bank_account_no, created_by, approved_by)
  employee master -> employee_id   (with address, bank_account_no)
Bank account numbers are redacted at upload. With a fingerprint key configured they become
[REDACTED-NUM-...] tokens, so equal accounts can be matched without storing the number.
A plain [REDACTED] value is never compared. Notes never repeat names or free text from the files.
"""

import csv
import io
import re

from app.scanner import NUMBER_TOKEN


def _rows(text: str) -> tuple[set[str], list[tuple[int, dict[str, str]]]]:
    reader = csv.DictReader(io.StringIO(text))
    fields = {(field or "").strip().lower() for field in reader.fieldnames or []}
    rows = []
    for row in reader:
        clean = {key.strip().lower(): (value or "").strip()
                 for key, value in row.items() if isinstance(key, str) and isinstance(value, str)}
        rows.append((reader.line_num, clean))
    return fields, rows


def _plain(value: str) -> str:
    """Lower-case letters and digits only, so 'Sdn. Bhd.' and 'Sdn Bhd' compare equal."""
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _bank(value: str) -> str | None:
    token = NUMBER_TOKEN.fullmatch(value)
    if token:
        return token.group(1)
    digits = re.sub(r"[\s-]", "", value)
    # Short unredacted numbers can still be compared; [REDACTED] or blank cannot.
    return digits if digits.isdigit() and len(digits) >= 6 else None


def supplier_master_exceptions(csv_files: dict[int, str]) -> list[tuple[int, int, str]]:
    """Return (document id, line number, note) for supplier master exceptions."""
    suppliers, employees = [], []
    for document_id, text in csv_files.items():
        fields, rows = _rows(text)
        if "supplier_code" in fields:
            suppliers.append((document_id, fields, rows))
        elif "employee_id" in fields:
            employees.extend((document_id, line, row) for line, row in rows)
    if not suppliers:
        return []

    # Employee bank accounts and addresses, for spotting staff who are also paid as suppliers.
    employee_bank: dict[str, tuple[int, int]] = {}
    employee_address: dict[str, tuple[int, int]] = {}
    for document_id, line, row in employees:
        if bank := _bank(row.get("bank_account_no", "")):
            employee_bank.setdefault(bank, (document_id, line))
        if address := _plain(row.get("address", "")):
            employee_address.setdefault(address, (document_id, line))

    findings: list[tuple[int, int, str]] = []
    for document_id, fields, rows in suppliers:
        seen_name: dict[str, int] = {}
        seen_ssm: dict[str, int] = {}
        seen_bank: dict[str, int] = {}
        for line, row in rows:
            label = f"Supplier line {line}"

            def flag(message: str) -> None:
                findings.append((document_id, line, f"{label}: {message}"))

            # 1. Identity: a registered company should have an SSM registration number.
            ssm = _plain(row.get("ssm_registration_no", ""))
            if "ssm_registration_no" in fields and not ssm:
                flag("no SSM registration number recorded, supplier identity not verified")

            # 2. Duplicate supplier records: same name, SSM number or bank account as an earlier supplier.
            name = _plain(row.get("supplier_name", ""))
            if name and name in seen_name:
                flag(f"same supplier name as line {seen_name[name]} under a different code, duplicate supplier record")
            if ssm and ssm in seen_ssm:
                flag(f"same SSM registration number as line {seen_ssm[ssm]}, duplicate supplier record")
            bank = _bank(row.get("bank_account_no", ""))
            if bank and bank in seen_bank:
                flag(f"same bank account as supplier line {seen_bank[bank]}")
            if name:
                seen_name.setdefault(name, line)
            if ssm:
                seen_ssm.setdefault(ssm, line)
            if bank:
                seen_bank.setdefault(bank, line)

            # 3. Set-up approval: a new supplier should be approved by someone other than its creator.
            creator, approver = row.get("created_by", "").lower(), row.get("approved_by", "").lower()
            if "approved_by" in fields and not approver:
                flag("supplier set-up not approved")
            elif creator and creator == approver:
                flag("supplier created and approved by the same user, segregation of duties breach")

            # 4. Staff as suppliers: bank account or address shared with an employee.
            if bank and bank in employee_bank:
                doc, emp_line = employee_bank[bank]
                flag(f"bank account matches employee record (D{doc} line {emp_line}), possible fictitious supplier")
            address = _plain(row.get("address", ""))
            if address and address in employee_address:
                doc, emp_line = employee_address[address]
                flag(f"address matches employee record (D{doc} line {emp_line}), possible conflict of interest")

    return sorted(findings, key=lambda item: (item[0], item[1]))
