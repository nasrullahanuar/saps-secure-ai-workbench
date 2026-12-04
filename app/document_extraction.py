"""Extract local document text before it reaches storage or the model."""

from io import BytesIO, StringIO
import csv
from zipfile import ZipFile


SUPPORTED_SUFFIXES = {".pdf", ".docx", ".xlsx", ".csv", ".txt", ".md"}
MAX_EXTRACTED_CHARS = 1_048_576


class ExtractionError(ValueError):
    pass


def collect_sections(sections):
    parts = []
    total = 0
    for label, content in sections:
        if content.strip():
            part = f"{label}\n{content}"
            total += len(part) + 2
            if total > MAX_EXTRACTED_CHARS:
                raise ExtractionError("Extracted text is too large. Split the document and upload smaller files.")
            parts.append(part)
    return "\n\n".join(parts)


def pdf_sections(raw):
    import pymupdf

    with pymupdf.open(stream=raw, filetype="pdf") as pdf:
        if pdf.needs_pass:
            raise ExtractionError("Unlock the password-protected PDF before uploading it.")
        if len(pdf) > 200:
            raise ExtractionError("The PDF exceeds 200 pages. Split it into smaller files.")
        for page in pdf:
            content = page.get_text(sort=True)
            needs_ocr = False
            if len(content.strip()) < 100:
                images = page.get_image_info()
                page_area = page.rect.get_area()
                image_area = sum((pymupdf.Rect(image["bbox"]) & page.rect).get_area() for image in images)
                needs_ocr = image_area > page_area / 2 or (
                    not content.strip() and bool(images or page.get_drawings())
                )
            if needs_ocr:
                if max(page.rect.width, page.rect.height) > 4000:
                    raise ExtractionError(f"PDF page {page.number + 1} is too large for OCR. Resize the page and retry.")
                try:
                    text_page = page.get_textpage_ocr(dpi=150, full=True)
                    content = page.get_text(textpage=text_page, sort=True)
                except Exception as exc:
                    raise ExtractionError(
                        f"PDF page {page.number + 1} requires OCR. Configure local Tesseract "
                        "language data or upload a searchable PDF."
                    ) from exc
                if not content.strip():
                    raise ExtractionError(f"No readable text was recovered from PDF page {page.number + 1}.")
            yield f"PDF page {page.number + 1}", content


def word_sections(raw):
    from docx import Document
    from docx.table import Table

    document = Document(BytesIO(raw))
    for number, block in enumerate(document.iter_inner_content(), 1):
        if isinstance(block, Table):
            for row_number, row in enumerate(block.rows, 1):
                cells = [cell.text for cell in row.cells]
                if any(cell.strip() for cell in cells):
                    yield f"Word table {number}, row {row_number}", "\t".join(cells)
        else:
            yield f"Word paragraph {number}", block.text


def spreadsheet_sections(raw):
    from openpyxl import load_workbook

    workbook = load_workbook(BytesIO(raw), read_only=True, keep_links=False)
    try:
        for sheet in workbook.worksheets:
            sheet.reset_dimensions()
            for number, row in enumerate(sheet.iter_rows(), 1):
                if number > 20000:
                    raise ExtractionError("A spreadsheet sheet exceeds 20,000 rows. Split it into smaller files.")
                cells = [f"{cell.column_letter}: {cell.value}" for cell in row if cell.value is not None]
                yield f"Sheet {sheet.title}, row {number}", "\t".join(cells)
    finally:
        workbook.close()


def extract_text(raw: bytes, suffix: str) -> str:
    if not raw:
        raise ExtractionError("The document is empty.")
    try:
        if suffix in {".docx", ".xlsx"}:
            with ZipFile(BytesIO(raw)) as archive:
                if sum(item.file_size for item in archive.infolist()) > 16 * 1024 * 1024:
                    raise ExtractionError("The Office document is too large after decompression.")
            sections = word_sections(raw) if suffix == ".docx" else spreadsheet_sections(raw)
            content = collect_sections(sections)
        elif suffix == ".pdf":
            content = collect_sections(pdf_sections(raw))
        else:
            encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
            content = raw.decode(encoding)
            if "\x00" in content:
                raise ExtractionError("The file contains binary data. Save it as a supported document format.")
            if suffix == ".csv":
                rows = csv.reader(StringIO(content, newline=""), strict=True)
                has_values = False
                for row in rows:
                    has_values |= any(cell.strip() for cell in row)
                if not has_values:
                    content = ""
    except ExtractionError:
        raise
    except UnicodeDecodeError as exc:
        raise ExtractionError("Save the text file as UTF-8 or UTF-16 with a byte-order mark.") from exc
    except Exception as exc:
        raise ExtractionError(f"Could not read the {suffix[1:].upper()} document. Check that the file is valid.") from exc
    if not content.strip():
        raise ExtractionError("The document contains no readable text.")
    return content
