"""Turn an upload into plain text before the privacy scan.

Excel workbooks are converted here to CSV, so the audit rules can read a ledger saved in Excel.
Every other type (PDF, Word, text) goes through `document_extraction.extract_text`.
Only the converted text is ever stored; the original bytes are discarded. Every sheet,
including hidden ones, is converted, so nothing hidden escapes the privacy scan.
"""

import csv
from datetime import date, datetime
import io
import zipfile

from app.document_extraction import SUPPORTED_SUFFIXES, ExtractionError, extract_text

MAX_UNZIPPED_BYTES = 20 * 1024 * 1024  # an .xlsx is a zip; refuse "zip bombs" that expand hugely
TEXT_SUFFIXES = {".txt", ".csv", ".md"}
ALLOWED_SUFFIXES = SUPPORTED_SUFFIXES


class ConversionRejected(Exception):
    """The file is refused; `reason` is a short code for the audit log, `message` is for the user."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason, self.message = reason, message


def _cell_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.date().isoformat() if value.time() == datetime.min.time() else value.isoformat(sep=" ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def xlsx_to_text(raw: bytes) -> tuple[str, str]:
    """Return (text, stored suffix). One sheet becomes CSV; several sheets become sectioned text."""
    from openpyxl import load_workbook  # imported here so text-only uploads never load it

    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
        names = archive.namelist()
        unzipped = sum(item.file_size for item in archive.infolist())
    except zipfile.BadZipFile:
        raise ConversionRejected("invalid_xlsx", "The file is not a valid .xlsx workbook.")
    if unzipped > MAX_UNZIPPED_BYTES:
        raise ConversionRejected("xlsx_too_large_unzipped", "The workbook expands to more than 20 MiB and was refused.")
    if any(name.lower().endswith("vbaproject.bin") for name in names):
        raise ConversionRejected("xlsx_contains_macros", "Workbooks containing macros are refused.")
    try:
        # data_only=True reads the last calculated value of each formula, never the formula itself.
        workbook = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
    except Exception:
        raise ConversionRejected("invalid_xlsx", "The workbook could not be read.")

    # Every sheet is converted, including hidden ones, so nothing escapes the privacy scan.
    sheets = []
    for sheet in workbook.worksheets:
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        for row in sheet.iter_rows(values_only=True):
            cells = [_cell_text(value) for value in row]
            if any(cells):
                writer.writerow(cells)
        sheets.append((sheet.title, output.getvalue()))
    workbook.close()
    if len(sheets) == 1:
        return sheets[0][1], ".csv"
    return "\n".join(f"## Sheet: {title}\n{text}" for title, text in sheets), ".txt"


def convert_upload(suffix: str, raw: bytes) -> tuple[str, str]:
    """Return (text, stored suffix) for an allowed upload, or raise ConversionRejected."""
    if suffix not in ALLOWED_SUFFIXES:
        raise ConversionRejected("unsupported_file_type", "Upload a synthetic PDF, DOCX, XLSX, CSV, TXT or Markdown file.")
    if suffix == ".xlsx":
        text, stored_suffix = xlsx_to_text(raw)
    else:
        try:
            text = extract_text(raw, suffix)
        except ExtractionError as exc:
            raise ConversionRejected("document_extraction_failed", str(exc))
        stored_suffix = suffix if suffix in TEXT_SUFFIXES else ".txt"
    # Windows files end lines with \r\n. Store plain \n, or saving on Windows doubles each line break
    # and the line numbers quoted in audit findings no longer match the original file.
    return text.replace("\r\n", "\n").replace("\r", "\n"), stored_suffix
