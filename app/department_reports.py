"""Evidence-based checks used by Accounting AI and Compliance AI."""

from collections import defaultdict
import csv
from decimal import Decimal
from io import StringIO
import re
from typing import Literal

from pydantic import BaseModel, ValidationError

from app.retrieval import ChatResult, SourceChunk
from app.workflow_policy import cited_references, valid_cited_claim_lines


_CSV_KEYS = {"supplier", "invoice_number", "currency"}
_AMOUNT = re.compile(r"[+-]?\d{1,14}(?:\.\d{1,4})?")
_MAX_ACCOUNTING_ROWS = 250


def accounting_checks(documents: list[tuple[int, str, str, str]]) -> ChatResult:
    """Reconcile one invoice and one ledger row per supplier, reference, and currency."""
    invoices = defaultdict(list)
    ledger = defaultdict(list)
    sources = []
    for document_id, filename, classification, content in documents:
        reader = csv.DictReader(StringIO(content), strict=True)
        columns = set(reader.fieldnames or ())
        amount_columns = columns & {"invoice_total", "posted_amount"}
        if not _CSV_KEYS <= columns or len(amount_columns) != 1:
            continue
        if len(columns) != len(reader.fieldnames):
            raise ValueError("A reconciliation CSV has duplicate column names.")
        amount_field = amount_columns.pop()
        entries = invoices if amount_field == "invoice_total" else ledger
        for line, row in enumerate(reader, start=2):
            if len(sources) >= _MAX_ACCOUNTING_ROWS:
                raise ValueError("Reconciliation accepts up to 250 rows per engagement. Use a smaller synthetic batch.")
            supplier, invoice, currency = (str(row.get(key) or "").strip() for key in ("supplier", "invoice_number", "currency"))
            amount = str(row.get(amount_field) or "").strip()
            if (None in row or not supplier or not invoice or len(supplier) > 100 or len(invoice) > 80
                    or not re.fullmatch(r"[A-Za-z]{3}", currency) or not _AMOUNT.fullmatch(amount)
                    or any(char in supplier + invoice for char in "\r\n[]")):
                raise ValueError("Every reconciliation row needs a supplier, invoice number, currency code, and decimal amount.")
            key = (supplier.casefold(), invoice.casefold(), currency.upper())
            excerpt = f"{supplier} | {invoice} | {currency.upper()} | {amount_field}={amount}"
            source = SourceChunk(f"D{document_id}:C{line}", document_id, filename, excerpt, classification, False)
            sources.append(source)
            entries[key].append((Decimal(amount), source.reference))

    if not sources:
        raise ValueError("Upload a structured invoice or ledger CSV using the required columns.")
    result = ["## Duplicate invoice and reconciliation checks"]
    for key in sorted(invoices.keys() | ledger.keys()):
        supplier, invoice, currency = key
        invoice_rows, ledger_rows = invoices[key], ledger[key]
        references = " ".join(f"[{ref}]" for _, ref in invoice_rows + ledger_rows)
        heading = f"{supplier} / {invoice} ({currency})"
        if len(invoice_rows) > 1 or len(ledger_rows) > 1:
            finding = ("Possible duplicate invoice; review repeated invoice records" if len(invoice_rows) > 1
                       else "Multiple ledger rows; verify whether the entry was split or duplicated")
        elif not invoices or not ledger:
            finding = "Reconciliation requires both invoice and ledger data"
        elif not invoice_rows or not ledger_rows:
            finding = "Unmatched invoice" if invoice_rows else "Unmatched ledger entry"
        else:
            difference = invoice_rows[0][0] - ledger_rows[0][0]
            finding = f"Difference (invoice minus ledger): {difference:f}" if difference else "Matched amounts"
        result.append(f"- {heading}: {finding} {references}")
    return ChatResult("\n".join(result), tuple(sources))


class AccountingFinding(BaseModel):
    text: str
    references: list[str]


class JournalLine(BaseModel):
    account: str
    side: Literal["debit", "credit"]
    amount: str


class JournalProposal(BaseModel):
    currency: str
    lines: list[JournalLine]
    references: list[str]


class AccountingAnalysis(BaseModel):
    transactions: list[AccountingFinding]
    possible_duplicates: list[AccountingFinding]
    journal_proposals: list[JournalProposal]
    verification: list[AccountingFinding]


_DOCUMENTED_JOURNAL = re.compile(
    r"^Journal proposal (debit|credit):\s*([^\n\[\]]{1,100}?)\s+([A-Z]{3})\s+([0-9]+(?:\.[0-9]{1,4})?)\s*$",
    re.MULTILINE | re.IGNORECASE,
)


def documented_journals(sources: tuple[SourceChunk, ...]) -> list[JournalProposal]:
    proposals = []
    for source in sources:
        if source.injection_detected:
            continue
        rows = _DOCUMENTED_JOURNAL.findall(source.text)
        if len(rows) != 2 or rows[0][2].upper() != rows[1][2].upper():
            continue
        proposals.append(JournalProposal(
            currency=rows[0][2],
            references=[source.reference],
            lines=[JournalLine(side=side.lower(), account=account, amount=amount)
                   for side, account, _, amount in rows],
        ))
    return proposals


def accounting_analysis(ollama, messages: list[dict[str, str]], sources: tuple[SourceChunk, ...]) -> str:
    heading = "## Accounting analysis and journal entry proposals (unposted)"
    structured = getattr(ollama, "structured_general_chat", None)
    if structured is None:
        return heading + "\n" + ollama.chat(messages, [source.reference for source in sources])
    allowed = {source.reference for source in sources if not source.injection_detected}
    if not allowed:
        raise ValueError("No accounting source without instruction-like content was retrieved.")
    allowed_list = ", ".join(sorted(allowed))
    instructions = (
        "Return the requested JSON object. Populate every references array with one or more "
        f"identifiers from this list, without brackets: {allowed_list}."
    )
    scoped_messages = [messages[0], {"role": "system", "content": instructions}, *messages[1:]]
    try:
        report = AccountingAnalysis.model_validate_json(structured(scoped_messages, AccountingAnalysis.model_json_schema()))
    except ValidationError as exc:
        raise ValueError("Accounting AI returned an invalid report format. Try generating again.") from exc

    def references(items: list[str], minimum: int = 1) -> str:
        refs = list(dict.fromkeys(item.strip().removeprefix("[").removesuffix("]") for item in items))
        if len(refs) < minimum or not set(refs) <= allowed:
            return ""
        return " ".join(f"[{ref}]" for ref in refs)

    def finding_lines(items: list[AccountingFinding], minimum_references: int = 1) -> list[str]:
        findings = []
        for item in items:
            refs = references(item.references, minimum_references)
            text = " ".join(item.text.split())
            line = f"- {text} {refs}"
            if refs and text and "[" not in text and valid_cited_claim_lines(line, sources):
                findings.append(line)
        return findings

    sections = [heading]
    transactions = finding_lines(report.transactions)
    if not transactions:
        trusted = [source for source in sources if source.reference in allowed]
        transactions = [
            f'- Source excerpt: "{" ".join(source.text.split()).replace("[", "(").replace("]", ")")}" [{source.reference}]'
            for source in trusted
        ]
    sections.extend(["## Transactions", *transactions])
    duplicates = finding_lines(report.possible_duplicates, minimum_references=2)
    if duplicates:
        sections.extend(["## Possible duplicates", *duplicates])

    def render_proposals(proposals):
        proposal_lines = []
        for proposal in proposals:
            refs = references(proposal.references)
            currency = proposal.currency.strip().upper()
            if not refs or not re.fullmatch(r"[A-Z]{3}", currency) or not proposal.lines:
                continue
            totals = {"debit": Decimal(0), "credit": Decimal(0)}
            lines = []
            for entry in proposal.lines:
                amount = entry.amount.strip()
                account = " ".join(entry.account.split())
                if not account or "[" in account or not _AMOUNT.fullmatch(amount) or Decimal(amount) <= 0:
                    break
                totals[entry.side] += Decimal(amount)
                lines.append(f"- Proposed {entry.side}: {account} {currency} {amount} {refs}")
            if len(lines) == len(proposal.lines) and totals["debit"] == totals["credit"]:
                proposal_lines.extend(lines)
        return proposal_lines

    proposal_lines = render_proposals(report.journal_proposals)
    if not proposal_lines:
        proposal_lines = render_proposals(documented_journals(sources))
    if proposal_lines:
        sections.extend(["## Proposed journal entries (unposted)", *proposal_lines])

    verification = finding_lines(report.verification)
    if not proposal_lines:
        first_ref = next(source.reference for source in sources if source.reference in allowed)
        verification.append(f"- Verify the source amounts and classifications before proposing a balanced journal. [{first_ref}]")
    if verification:
        sections.extend(["## Items to verify", *verification])
    return "\n".join(sections)


_MONTH = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|"
          r"Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
_DOCUMENTARY_DATE = re.compile(
    r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[/.]\d{1,2}[/.]\d{2,4}"
    rf"|\b{_MONTH}\s+\d|\d{{1,2}}\s+{_MONTH}\b"
    r"|\b(?:date|dated|due|deadline|reminder|must|shall|required|requirement)\b",
    re.IGNORECASE,
)
_CORPORATE_DETAIL = re.compile(
    r"\b(?:minutes|attendees|quorum|directors?|resolution|decision|register|signatures?|approved|authorization)\b",
    re.IGNORECASE,
)
_MODEL_LINE = re.compile(r"^- (Proposed resolution|Verify): (.+?)((?:\s+\[D\d+:C\d+\])+)$")
_LEGAL_LANGUAGE = re.compile(
    r"\d|\b(?:must|shall|required|requirement|statute|statutory|legal|mandate|deadline|"
    r"regulation|compliant|noncompliant|obligation|due|within|filing|filed|penalty|mandatory)\b", re.IGNORECASE,
)


def compliance_report(result: ChatResult) -> ChatResult:
    sources = tuple(source for source in result.sources if not source.injection_detected)
    if not sources:
        raise ValueError("Upload or select a corporate source without instruction-like content.")
    valid = {source.reference for source in sources}
    proposals, checklist = [], []
    for line in result.answer.splitlines():
        match = _MODEL_LINE.fullmatch(line.strip())
        if not match:
            continue
        kind, text, references = match.groups()
        if not cited_references(references) <= valid or _LEGAL_LANGUAGE.search(text) or "[" in text:
            continue
        if kind == "Proposed resolution":
            proposals.append(f"- Proposed wording: {text}{references}")
        elif text.endswith("?"):
            checklist.append(f"- {text}{references}")
    dates, documentary = [], []
    seen = set()
    for source in sources:
        for raw in source.text.splitlines():
            line = raw.strip()
            if not line or line in seen:
                continue
            excerpt = line.replace("[", "(").replace("]", ")")
            claim = f'- Source excerpt: "{excerpt}" [{source.reference}]'
            if _DOCUMENTARY_DATE.search(line):
                dates.append(claim)
            elif _CORPORATE_DETAIL.search(line):
                documentary.append(claim)
            seen.add(line)
    ref = sources[0].reference
    return ChatResult("\n".join([
        *(["## Corporate document observations", *documentary] if documentary else []),
        "## Draft board resolution",
        *(proposals or [f"- Proposed wording: [Insert decision after reviewing the corporate record.] [{ref}]"]),
        "## Documented dates and requirements",
        *(dates or [f"- No date or requirement was identified in the retrieved excerpts. [{ref}]"]),
        "## Checklist for professional verification",
        *(checklist or [f"- Does the record establish the decision, meeting attendance, and approval authority? [{ref}]"]),
    ]), sources)
