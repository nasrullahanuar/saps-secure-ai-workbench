"""Privileged operational actions that never return client content."""

import hashlib
import json
import re
from pathlib import Path
import shutil
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Approval, AuditFeeProposal, AuditGenerationJob, AuditLog, AuditTaskReminder, Client, ComplianceTask, CorporateDocumentProfile, Document, Draft, DraftCitation, Engagement, ReportReviewVersion, ReportVersion, utc_now


def secure_delete_client(session: Session, data_dir: Path | str, client_id: int, actor_user_id: int,
                         vector_store) -> dict:
    """Remove a client's stored files, vectors, drafts, and document rows, retaining a tombstone/log."""
    client = session.get(Client, client_id)
    if client is None:
        raise LookupError("Client not found")
    # Fetch only identifiers and storage paths. In particular, never materialize document or draft text.
    document_ids = session.scalars(select(Document.id).where(Document.client_id == client_id)).all()
    document_paths = session.scalars(select(Document.storage_path).where(Document.client_id == client_id)).all()
    content_hashes = session.scalars(
        select(Document.content_hash).where(Document.client_id == client_id).order_by(Document.id)
    ).all()
    draft_ids = session.scalars(select(Draft.id).where(Draft.client_id == client_id)).all()
    root = (Path(data_dir) / "documents").resolve()
    directory_names = {str(client_id)}
    match = re.fullmatch(r"SYNTH-([ABC])", client.synthetic_code)
    if match:
        directory_names.add(f"client_{match[1]}")
    client_roots = [root / name for name in sorted(directory_names)]
    if any(path.resolve() != path for path in client_roots):
        raise ValueError("Unsafe client document directory")
    for storage_path in document_paths:
        stored = (Path(data_dir) / storage_path).resolve()
        if not any(path in stored.parents for path in client_roots):
            raise ValueError("A stored document path is outside the client workspace")

    engagement_ids = select(Engagement.id).where(Engagement.client_id == client_id)
    session.execute(ComplianceTask.__table__.delete().where(ComplianceTask.engagement_id.in_(engagement_ids)))
    session.execute(AuditGenerationJob.__table__.delete().where(AuditGenerationJob.client_id == client_id))
    if document_ids:
        session.execute(CorporateDocumentProfile.__table__.delete().where(
            CorporateDocumentProfile.document_id.in_(document_ids),
        ))
        session.execute(DraftCitation.__table__.delete().where(DraftCitation.document_id.in_(document_ids)))
    if draft_ids:
        session.execute(AuditTaskReminder.__table__.delete().where(AuditTaskReminder.draft_id.in_(draft_ids)))
        session.execute(AuditFeeProposal.__table__.delete().where(AuditFeeProposal.draft_id.in_(draft_ids)))
        version_ids = select(ReportVersion.id).where(ReportVersion.draft_id.in_(draft_ids))
        session.execute(ReportReviewVersion.__table__.delete().where(
            ReportReviewVersion.version_id.in_(version_ids)
        ))
        session.execute(ReportVersion.__table__.delete().where(ReportVersion.draft_id.in_(draft_ids)))
        session.execute(Approval.__table__.delete().where(Approval.draft_id.in_(draft_ids)))
        session.execute(DraftCitation.__table__.delete().where(DraftCitation.draft_id.in_(draft_ids)))
    session.execute(Draft.__table__.delete().where(Draft.client_id == client_id))

    for path in client_roots:
        if path.exists():
            shutil.rmtree(path)

    vector_removed = False
    remove_client = getattr(vector_store, "delete_client", None)
    if remove_client is None:
        raise RuntimeError("Vector store does not support client deletion")
    vector_removed = bool(remove_client(client_id))
    session.execute(Document.__table__.delete().where(Document.client_id == client_id))
    session.execute(Engagement.__table__.update().where(
        Engagement.client_id == client_id,
    ).values(status="deleted"))
    client.deleted_at = utc_now()
    # The certificate identifies the removed files by hash, without keeping their content.
    certificate = {
        "certificate_id": uuid4().hex,
        "client_id": client_id,
        "document_count": len(document_paths),
        "draft_count": len(draft_ids),
        "vectors_removed": vector_removed,
        "manifest_sha256": hashlib.sha256("\n".join(content_hashes).encode()).hexdigest(),
    }
    session.add(AuditLog(
        actor_user_id=actor_user_id,
        event_type="client_data_deleted",
        metadata_json=json.dumps(certificate, sort_keys=True),
    ))
    session.commit()
    return certificate
