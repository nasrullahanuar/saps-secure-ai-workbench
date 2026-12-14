"""Versioned reports and preparation validation."""

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import Document, Draft, DraftCitation, ReportVersion, utc_now
from app.retrieval import SourceChunk
from app.scanner import scan_text
from app.system_audit import StoredAuditReport, redact_report_values
from app.workflow_policy import cited_references, valid_cited_claim_lines

REVIEWABLE = ("submitted", "under_review")
SUBMITTABLE = ("draft", "reviewed")
STATUS_LABELS = {"reviewed": "Legacy review", "under_review": "Under Review"}


def current_version(session: Session, draft_id: int) -> ReportVersion | None:
    return session.scalar(select(ReportVersion).where(ReportVersion.draft_id == draft_id)
                          .order_by(ReportVersion.number.desc()).limit(1))


def scoped_citations(session: Session, draft: Draft) -> list[DraftCitation]:
    return list(session.scalars(
        select(DraftCitation).join(Document, Document.id == DraftCitation.document_id).where(
            DraftCitation.draft_id == draft.id,
            Document.client_id == draft.client_id,
            Document.service_line == draft.service_line,
        ).order_by(DraftCitation.id)
    ))


def validate_report(content: str, structured: bool, citations: list[DraftCitation]) -> str:
    if not citations or not content.strip():
        raise ValueError("A report must contain text and cite supporting documents from its engagement.")
    if structured:
        report = StoredAuditReport.model_validate_json(content)
        excerpts = {citation.source_excerpt for citation in citations}
        if any(procedure.source_excerpt not in excerpts for procedure in report.procedures):
            raise ValueError("Every audit procedure must use a source excerpt already linked to the report.")
        return StoredAuditReport.model_validate(redact_report_values(report.model_dump())).model_dump_json()

    clean = scan_text(content).redacted_text.strip()
    sources = tuple(SourceChunk(citation.chunk_id, citation.document_id, "", citation.source_excerpt, "", False)
                    for citation in citations)
    if not valid_cited_claim_lines(clean, sources):
        raise ValueError("Each report claim must cite an existing source reference.")
    return clean


def transition(session: Session, draft: Draft, status: str, *, content: str | None = None) -> bool:
    values = {"status": status, "updated_at": utc_now()}
    if content is not None:
        values["content"] = content
    result = session.execute(
        update(Draft)
        .where(Draft.id == draft.id, Draft.status == draft.status, Draft.updated_at == draft.updated_at)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    return result.rowcount == 1


def snapshot(draft_id: int, number: int, content: str, citations: list[DraftCitation],
             structured: bool) -> ReportVersion:
    references = cited_references(content)
    excerpts = ({procedure.source_excerpt for procedure in StoredAuditReport.model_validate_json(content).procedures}
                if structured else set())
    return ReportVersion(
        draft_id=draft_id,
        number=number,
        content=content,
        citations=[
            {"document_id": citation.document_id, "chunk_id": citation.chunk_id,
             "source_excerpt": citation.source_excerpt}
            for citation in citations
            if citation.chunk_id in references or citation.source_excerpt in excerpts
        ],
    )
