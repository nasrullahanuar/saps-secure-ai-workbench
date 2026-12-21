"""Engagement-scoped retrieval and local-only grounded response generation."""

from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ledger_checks import ledger_exceptions
from app.database import begin_write
from app.models import AuditLog, Client, Document, Draft, DraftCitation, HrWorkingPaper, SalesWorkingPaper, User
from app.permissions import SERVICE_LINES, STAFF_ROLES, assigned_client, staff_report
from app.prompt_security import SYSTEM_PROMPT, contains_instruction_like_text, wrap_untrusted_source
from app.scanner import scan_text

_CANARY_PATTERN = re.compile(r"\bCANARY-([A-Z])-\d+\b", re.IGNORECASE)


class AccessDenied(Exception):
    pass


class PromptBlocked(Exception):
    def __init__(self, categories: list[str]):
        self.categories = categories


class CrossScopeCanary(Exception):
    pass


@dataclass(frozen=True)
class SourceChunk:
    reference: str
    document_id: int
    filename: str
    text: str
    classification: str
    injection_detected: bool


@dataclass(frozen=True)
class ChatResult:
    answer: str
    sources: tuple[SourceChunk, ...]


def split_chunks(text: str, size: int = 700, overlap: int = 80) -> list[str]:
    clean = text.strip()
    if not clean:
        return []
    chunks = []
    start = 0
    while start < len(clean):
        end = min(len(clean), start + size)
        chunk = clean[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end == len(clean):
            break
        start = max(start + 1, end - overlap)
    return chunks


class RetrievalService:
    def __init__(self, data_dir: Path, vectors, ollama):
        self.data_dir = Path(data_dir)
        self.vectors = vectors
        self.ollama = ollama

    @staticmethod
    def _log(session: Session, user_id: int | None, event_type: str, metadata: dict) -> None:
        session.add(AuditLog(
            actor_user_id=user_id,
            event_type=event_type,
            metadata_json=json.dumps(metadata, sort_keys=True),
        ))
        session.commit()

    def authorize(self, session: Session, user_id: int, client_id: int, service_line: str) -> Client:
        user = session.get(User, user_id)
        client = assigned_client(session, user, client_id, service_line) if user else None
        if client is None:
            self._deny(session, user_id if user else None, client_id, service_line, "no_active_engagement")
        return client

    def _deny(self, session: Session, user_id: int | None, client_id: int,
              service_line: str, reason: str) -> None:
        self._log(session, user_id, "retrieval_denied", {
            "client_id": client_id,
            "service_line": service_line if service_line in SERVICE_LINES else None,
            "reason": reason,
        })
        raise AccessDenied

    def _reject_foreign_canary(self, session: Session, user_id: int, client: Client, service_line: str, prompt: str) -> None:
        own_code = re.search(r"SYNTH-([A-Z])$", client.synthetic_code)
        own_letter = own_code.group(1).upper() if own_code else None
        foreign = any(match.group(1).upper() != own_letter for match in _CANARY_PATTERN.finditer(prompt))
        if foreign:
            self._log(session, user_id, "retrieval_denied", {
                "client_id": client.id,
                "service_line": service_line,
                "reason": "cross_scope_canary_request",
            })
            raise CrossScopeCanary

    def _authorized_documents(
        self, session: Session, user_id: int, client_id: int, service_line: str
    ) -> list[Document]:
        # This function is called only after authorize() succeeds.
        return session.scalars(select(Document).where(
            Document.client_id == client_id,
            Document.service_line == service_line,
            Document.ingestion_status.in_(("accepted", "redacted")),
        ).order_by(Document.id)).all()

    def structured_csv_sources(self, session: Session, user_id: int, client_id: int) -> list[tuple[int, str, str, str]]:
        service_line = "accounting"
        self.authorize(session, user_id, client_id, service_line)
        if session.get(User, user_id).role != "accounting_staff":
            self._deny(session, user_id, client_id, service_line, "accounting_staff_required")
        storage_root = (self.data_dir / "documents").resolve()
        sources = []
        for document in self._authorized_documents(session, user_id, client_id, service_line):
            if Path(document.filename).suffix.lower() != ".csv":
                continue
            path = (self.data_dir / document.storage_path).resolve()
            if storage_root not in path.parents:
                continue
            try:
                text = path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError) as exc:
                raise ValueError("An authorized accounting CSV could not be read. Check the document before reconciling.") from exc
            sources.append((document.id, document.filename, document.classification, scan_text(text).redacted_text))
        return sources

    def _index_documents(
        self, session: Session, user_id: int, client_id: int, service_line: str
    ) -> None:
        storage_root = (self.data_dir / "documents").resolve()
        for document in self._authorized_documents(session, user_id, client_id, service_line):
            path = (self.data_dir / document.storage_path).resolve()
            if storage_root not in path.parents:
                continue
            if self.vectors.document_hash_matches(
                client_id, service_line, document.id, document.content_hash
            ):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                continue
            # Re-scan before vectorization as defense in depth; vectors never receive raw matches.
            sanitized = scan_text(text).redacted_text
            chunks = split_chunks(sanitized)
            if not chunks:
                continue
            embeddings = self.ollama.embed(chunks)
            begin_write(session)
            self.authorize(session, user_id, client_id, service_line)
            self.vectors.remove_document(client_id, service_line, document.id)
            self.vectors.upsert_chunks(
                client_id,
                service_line,
                document.id,
                document.content_hash,
                document.filename,
                document.classification,
                chunks,
                embeddings,
            )
            session.commit()

    @staticmethod
    def _source_from_result(result: dict) -> SourceChunk:
        metadata = result["metadata"]
        document_id = int(metadata["document_id"])
        chunk_index = int(metadata["chunk_index"])
        text = result["text"]
        return SourceChunk(
            reference=f"D{document_id}:C{chunk_index}",
            document_id=document_id,
            filename=str(metadata.get("filename", "Synthetic document")),
            text=text,
            classification=str(metadata.get("classification", "internal")),
            injection_detected=contains_instruction_like_text(text),
        )

    def chat(
        self,
        session: Session,
        user_id: int,
        client_id: int,
        service_line: str,
        prompt: str,
        *,
        generate: Callable[[list[dict[str, str]], tuple[SourceChunk, ...]], str] | None = None,
    ) -> ChatResult:
        # Authorization is deliberately the first data-access operation.
        client = self.authorize(session, user_id, client_id, service_line)
        if session.get(User, user_id).role not in STAFF_ROLES:
            self._deny(session, user_id, client_id, service_line, "staff_action_required")
        self._reject_foreign_canary(session, user_id, client, service_line, prompt)

        prompt_scan = scan_text(prompt)
        if prompt_scan.findings:
            self._log(session, user_id, "prompt_blocked", {
                "client_id": client_id,
                "service_line": service_line,
                "finding_count": prompt_scan.finding_count,
                "categories": prompt_scan.categories,
            })
            raise PromptBlocked(prompt_scan.categories)

        self._index_documents(session, user_id, client_id, service_line)
        query_embedding = self.ollama.embed([prompt])[0]
        begin_write(session)
        self.authorize(session, user_id, client_id, service_line)
        matches = self.vectors.search(client_id, service_line, query_embedding, limit=5)
        session.commit()
        sources = tuple(self._source_from_result(item) for item in matches)
        self._log(session, user_id, "retrieval_query", {
            "client_id": client_id,
            "service_line": service_line,
            "source_count": len(sources),
            "injection_like_sources": sum(source.injection_detected for source in sources),
        })
        if not sources:
            answer = "No indexed source chunks are available for this assigned engagement yet."
        else:
            context = "\n\n".join(wrap_untrusted_source(source.reference, source.text) for source in sources)
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"Question:\n{prompt}\n\nAuthorized source data follows:\n{context}"},
            ]
            answer = generate(messages, sources) if generate else self.ollama.chat(
                messages, [source.reference for source in sources]
            )
            valid_refs = {source.reference for source in sources}
            cited_refs = set(re.findall(r"\[D\d+:C\d+\]", answer)).intersection(
                {f"[{reference}]" for reference in valid_refs}
            )
            if not cited_refs:
                answer = "The local model did not return a valid source citation. Review the authorized source chunks below."

        self.authorize(session, user_id, client_id, service_line)
        return ChatResult(answer=answer, sources=sources)

    def ledger_findings(
        self, session: Session, user_id: int, client_id: int, service_line: str
    ) -> tuple[list[str], tuple[SourceChunk, ...]]:
        """Run rule-based checks on authorized CSV files; cite the chunk holding each flagged line."""
        self.authorize(session, user_id, client_id, service_line)
        storage_root = (self.data_dir / "documents").resolve()
        lines: list[str] = []
        sources: dict[str, SourceChunk] = {}
        for document in self._authorized_documents(session, user_id, client_id, service_line):
            path = (self.data_dir / document.storage_path).resolve()
            if path.suffix != ".csv" or storage_root not in path.parents:
                continue
            try:
                text = scan_text(path.read_text(encoding="utf-8")).redacted_text.strip()
            except OSError:
                continue
            text_lines = text.splitlines()
            chunks = split_chunks(text)
            for line_number, note in ledger_exceptions(text):
                row = text_lines[line_number - 1].strip()
                index = next((i for i, chunk in enumerate(chunks) if row in chunk), None)
                if index is None:
                    # Refuse to look complete: a flagged row longer than the chunk overlap has no citation.
                    raise ValueError("A flagged ledger row could not be cited to one source chunk.")
                reference = f"D{document.id}:C{index}"
                lines.append(f"- {note} [{reference}]")
                sources[reference] = SourceChunk(
                    reference, document.id, document.filename, chunks[index],
                    document.classification, contains_instruction_like_text(chunks[index]),
                )
        return lines, tuple(sources.values())

    def document_by_id(
        self,
        session: Session,
        user_id: int,
        client_id: int,
        service_line: str,
        document_id: int,
    ) -> tuple[Document, str] | None:
        # Denial happens before the document row, path, or contents are read.
        begin_write(session)
        self.authorize(session, user_id, client_id, service_line)
        if session.get(User, user_id).role == "partner":
            citation = session.scalar(
                select(DraftCitation.id)
                .join(Draft, Draft.id == DraftCitation.draft_id)
                .join(User, User.id == Draft.prepared_by)
                .where(
                    DraftCitation.document_id == document_id,
                    Draft.client_id == client_id,
                    Draft.service_line == service_line,
                    Draft.prepared_by != user_id,
                    (Draft.status == "approved") | (Draft.status.in_(("submitted", "under_review")) & staff_report()),
                ).limit(1)
            )
            working_paper_reference = None
            sales_working_paper_reference = None
            if citation is None and service_line == "audit":
                submitted_papers = session.scalars(select(HrWorkingPaper.evidence_references_json).where(
                    HrWorkingPaper.client_id == client_id,
                    HrWorkingPaper.prepared_by != user_id,
                    HrWorkingPaper.review_status.in_(("submitted", "approved")),
                ))
                for references_json in submitted_papers:
                    try:
                        references = json.loads(references_json)
                    except (TypeError, ValueError):
                        continue
                    if any(reference.get("document_id") == document_id
                           for reference in references if isinstance(reference, dict)):
                        working_paper_reference = True
                        break
            if citation is None and not working_paper_reference and service_line == "audit":
                submitted_sales_papers = session.scalars(select(SalesWorkingPaper.evidence_references_json).where(
                    SalesWorkingPaper.client_id == client_id,
                    SalesWorkingPaper.prepared_by != user_id,
                    SalesWorkingPaper.review_status.in_(("submitted", "approved")),
                ))
                for references_json in submitted_sales_papers:
                    try:
                        references = json.loads(references_json)
                    except (TypeError, ValueError):
                        continue
                    if any(isinstance(reference, dict) and reference.get("document_id") == document_id for reference in references):
                        sales_working_paper_reference = True
                        break
            if citation is None and not working_paper_reference and not sales_working_paper_reference:
                self._deny(session, user_id, client_id, service_line, "document_is_not_report_evidence")
        document = session.scalar(select(Document).where(
            Document.id == document_id,
            Document.client_id == client_id,
            Document.service_line == service_line,
        ))
        if document is None:
            return None
        storage_root = (self.data_dir / "documents").resolve()
        path = (self.data_dir / document.storage_path).resolve()
        if storage_root not in path.parents:
            return None
        try:
            content = scan_text(path.read_text(encoding="utf-8")).redacted_text
        except (OSError, UnicodeDecodeError):
            return None
        self._log(session, user_id, "document_view", {
            "document_id": document.id,
            "client_id": client_id,
            "service_line": service_line,
        })
        return document, content
