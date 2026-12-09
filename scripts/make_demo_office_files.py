"""Build the synthetic Excel and PDF demo uploads from the synthetic CSV data.

    python -m scripts.make_demo_office_files

Writes demo_uploads/demo_purchase_audit.xlsx (the purchase ledger as a real workbook, with
numbers and dates as Excel values) and demo_uploads/demo_supplier_invoice.pdf (a text-based
synthetic invoice). All content is fictional.
"""

import csv
from datetime import date
from pathlib import Path

from openpyxl import Workbook

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo_uploads"

INVOICE_LINES = [
    "SYNTHETIC TRAINING INVOICE - FICTIONAL SUPPLIER - NOT A REAL DOCUMENT",
    "Supplier: Example Stationery Sdn Bhd (SYNTHETIC)",
    "Invoice number: ES-INV-101",
    "Invoice date: 2026-10-05",
    "Purchase order: PO-2026-001",
    "Item: A4 paper, 100 reams (synthetic)",
    "Subtotal: MYR 1,179.62",
    "Tax (synthetic): MYR 70.78",
    "Invoice total: MYR 1,250.40",
]


def _typed(value: str):
    """Store dates and numbers as real Excel values, as an accounting system export would."""
    try:
        return date.fromisoformat(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def make_xlsx(csv_path: Path, out_path: Path, hidden_sheet_rows: list[list[str]] | None = None) -> Path:
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Purchases"
    with csv_path.open(encoding="utf-8", newline="") as handle:
        for number, row in enumerate(csv.reader(handle)):
            sheet.append(row if number == 0 else [_typed(value) for value in row])
    if hidden_sheet_rows:
        hidden = workbook.create_sheet("Hidden")
        hidden.sheet_state = "hidden"
        for row in hidden_sheet_rows:
            hidden.append(row)
    workbook.save(out_path)
    return out_path


def make_text_pdf(lines: list[str], out_path: Path) -> Path:
    """A minimal one-page PDF with a real text layer (standard Helvetica font)."""
    def escape(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    body = " T* ".join(f"({escape(line)}) Tj" for line in lines)
    stream = f"BT /F1 11 Tf 50 800 Td 16 TL {body} ET".encode("latin-1") if lines else b""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    output = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, content in enumerate(objects, start=1):
        offsets.append(len(output))
        output += f"{number} 0 obj\n".encode() + content + b"\nendobj\n"
    xref = len(output)
    output += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    output += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    output += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    out_path.write_bytes(bytes(output))
    return out_path


if __name__ == "__main__":
    print(make_xlsx(DEMO / "demo_purchase_audit.csv", DEMO / "demo_purchase_audit.xlsx"))
    print(make_text_pdf(INVOICE_LINES, DEMO / "demo_supplier_invoice.pdf"))
