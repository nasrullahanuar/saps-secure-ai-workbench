"""Convert uploaded Excel and PDF files to plain text before the privacy scan.

Only the converted text is ever stored, after the same scan as any text upload; the original
bytes are discarded. So anything hidden in the original (hidden sheets, rows or columns) is
either converted, and therefore scanned, or not stored at all.
"""

import csv
from datetime import date, datetime
import io
import zipfile

MAX_UNZIPPED_BYTES = 20 * 1024 * 1024  # an .xlsx is a zip; refuse "zip bombs" that expand hugely
MAX_PDF_PAGES = 50
TEXT_SUFFIXES = {".txt", ".csv", ".md"}
ALLOWED_SUFFIXES = TEXT_SUFFIXES | {".xlsx", ".pdf"}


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


def pdf_to_text(raw: bytes) -> str:
    from pypdf import PdfReader  # imported here so text-only uploads never load it

    try:
        reader = PdfReader(io.BytesIO(raw))
        if reader.is_encrypted:
            raise ConversionRejected("pdf_encrypted", "Password-protected PDFs are refused.")
        if len(reader.pages) > MAX_PDF_PAGES:
            raise ConversionRejected("pdf_too_many_pages", f"PDFs over {MAX_PDF_PAGES} pages are refused.")
        pages = [(page.extract_text() or "").strip() for page in reader.pages]
    except ConversionRejected:
        raise
    except Exception:
        raise ConversionRejected("invalid_pdf", "The PDF could not be read.")
    text = "\n\n".join(page for page in pages if page)
    if not text:
        # A scanned PDF is only a picture; without OCR there is no text to scan or search.
        raise ConversionRejected("pdf_no_text", "The PDF has no text layer (it may be a scan). OCR is not supported.")
    return text


def convert_upload(suffix: str, raw: bytes) -> tuple[str, str]:
    """Return (text, stored suffix) for an allowed upload, or raise ConversionRejected."""
    if suffix in TEXT_SUFFIXES:
        try:
            return raw.decode("utf-8"), suffix
        except UnicodeDecodeError:
            raise ConversionRejected("invalid_text_encoding", "Upload must be UTF-8 text.")
    if suffix == ".xlsx":
        return xlsx_to_text(raw)
    if suffix == ".pdf":
        return pdf_to_text(raw), ".txt"
    raise ConversionRejected("unsupported_file_type", "Upload a synthetic .txt, .csv, .md, .xlsx or .pdf file.")
