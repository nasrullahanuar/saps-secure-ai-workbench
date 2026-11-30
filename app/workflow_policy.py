"""Workflow prompts and simple citation checks for saved AI drafts."""

from __future__ import annotations

import re

from app.retrieval import SourceChunk


WORKFLOWS = {
    "audit": {
        "type": "audit_risk_note",
        "title": "Audit exception risk note",
        "prompt": (
            "Review the synthetic general-ledger source chunks. Draft concise risk-note bullets and flag only "
            "source-supported round amounts, weekend postings, and duplicate entries. Make each "
            "flagged entry a separate claim. Do not infer unsupported facts."
        ),
    },
    "accounting": {
        "type": "accounting_journal_proposal",
        "title": "Accounting invoice extraction and journal proposal",
        "prompt": (
            "From the synthetic invoice source chunks, write seven claims: (1) supplier, (2) invoice date, "
            "(3) subtotal before tax, (4) tax, (5) invoice total, (6) 'Proposed debit: ' plus a suggested expense account, "
            "(7) 'Proposed credit: ' plus a suggested payable account. Mark missing fields as not stated. This is a proposal only; "
            "never post or imply that anything was posted."
        ),
    },
    "cosec": {
        "type": "cosec_resolution_checklist",
        "title": "Company secretarial resolution and deadline checklist",
        "prompt": (
            "Using only the synthetic register and minutes source chunks, write claims that each start with "
            "'Resolution template:' (a resolution discussed in the minutes) or 'Checklist:' (a date or reminder "
            "stated in those sources). Do not repeat these instructions. Do not invent "
            "legal requirements or calculate statutory deadlines. Make each resolution paragraph and checklist "
            "item a separate claim. Use placeholders for unsupported template details."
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
