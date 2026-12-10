"""Workflow prompts and simple citation checks for saved AI drafts."""

from __future__ import annotations

import re

from app.retrieval import SourceChunk


MODULES = {
    "audit": {"slug": "audit", "title": "System Audit AI", "documents": "Audit Documents"},
    "accounting": {"slug": "accounting", "title": "Accounting AI", "documents": "Accounting Documents"},
    "cosec": {"slug": "compliance", "title": "Compliance AI", "documents": "Corporate Documents"},
}
MODULE_SERVICES = {module["slug"]: service for service, module in MODULES.items()}

WORKFLOWS = {
    "audit": {
        "type": "audit_risk_note",
        "title": "Audit exception risk note",
        "description": "Review ledger anomalies such as round amounts, weekend entries, and duplicates.",
        "prompt": (
            "Review the synthetic general-ledger source chunks. Draft concise risk-note bullets and flag only "
            "source-supported round amounts, weekend postings, and duplicate entries. Make each "
            "flagged entry a separate claim. Do not infer unsupported facts."
        ),
    },
    "accounting": {
        "type": "accounting_journal_proposal",
        "title": "Invoice and receipt analysis",
        "description": "Extract transaction details, flag possible invoice duplicates, and prepare a cited accounting report with proposed journal entries.",
        "prompt": (
            "Prepare a preliminary accounting report using only the provided synthetic invoices, receipts, and transaction records. "
            "Extract supplier, reference, transaction date, currency, description, subtotal before tax, tax, and invoice total where stated. "
            "Report a possible duplicate only if two separate source records support it. "
            "Propose a balanced journal with supported classifications and amounts only if the evidence is sufficient. "
            "Otherwise leave journals empty and flag missing facts for professional verification. "
            "Use positive decimal amounts as strings, with no separators, and indicate debit or credit for each entry. "
            "Keep the report concise. Use one short transaction finding per source record and at most two proposals. "
            "Use at most three verification findings. Use source references such as D12:C0. "
            "No entry has been posted. Do not estimate reconciliation totals or claim a reconciliation was performed."
            " Treat the applicable Malaysian reporting framework and reporting period as unconfirmed unless"
            " stated in the source. Leave framework applicability, recognition and measurement for reviewer"
            " verification. Never assert MFRS or MPERS compliance."
        ),
    },
    "cosec": {
        "type": "cosec_resolution_checklist",
        "title": "Corporate documents and compliance checklist",
        "description": "Analyze minutes and registers, draft a board resolution, and identify documented dates and items for professional verification.",
        "prompt": (
            "Use only the cited fictional corporate documents or meeting minutes. "
            "Write a preliminary board resolution as a conditional proposal and add questions to verify documentation completeness "
            "such as the attendees, quorum evidence, signatures, registers and authorization recorded in the source. "
            "Use placeholders where details are absent. Do not write any dates, deadlines, statutes, rules, legal obligations, or compliance conclusions. "
            "Use only these line formats, with no headings: '- Proposed resolution: <draft wording> [D12:C0]' and "
            "'- Verify: <a question ending with a question mark> [D12:C0]'. Each line must use an actual provided source reference."
        ),
    },
}

_CITATION = re.compile(r"\[D(\d+):C(\d+)\]")


def valid_cited_claim_lines(content: str, sources: tuple[SourceChunk, ...]) -> bool:
    """Every non-heading claim line must cite a source that retrieval actually returned."""
    valid_references = {source.reference for source in sources}
    cited_any = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or (line.endswith(":") and not _CITATION.search(line)):
            continue
        references = [f"D{doc}:C{chunk}" for doc, chunk in _CITATION.findall(line)]
        if not references or any(reference not in valid_references for reference in references):
            return False
        cited_any = True
    return cited_any


def cited_references(content: str) -> set[str]:
    return {match.group(0)[1:-1] for match in _CITATION.finditer(content)}
