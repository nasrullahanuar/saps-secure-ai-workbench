"""Load the synthetic department evidence packs into one assigned Audit engagement.

Each file passes the same ingestion scanner as an upload, is stored as redacted text, and is
recorded in the hash-chained audit log. Files already loaded (same content hash) are skipped.

Usage: python -m scripts.load_audit_evidence_packs --username demo_audit --client SYNTH-A
"""

import argparse
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select

from app.audit_programs import PROGRAMS
from app.config import get_settings
from app.database import initialize_database
from app.models import AuditLog, Client, Document, Engagement, User
from app.scanner import scan_text

ROOT = Path(__file__).resolve().parents[1]


def load(username: str, client_code: str) -> int:
    settings = get_settings()
    factory = initialize_database(settings.database_url)
    loaded = 0
    with factory.begin() as session:
        user = session.scalar(select(User).where(User.username == username, User.role == "audit_staff"))
        client = session.scalar(select(Client).where(Client.synthetic_code == client_code))
        if user is None or client is None:
            raise SystemExit("Audit Staff user or synthetic client not found.")
        assigned = session.scalar(select(Engagement.id).where(
            Engagement.user_id == user.id, Engagement.client_id == client.id,
            Engagement.service_line == "audit", Engagement.status == "active",
        ))
        if assigned is None:
            raise SystemExit("That user has no active Audit engagement for the client.")
        existing = set(session.scalars(select(Document.content_hash).where(
            Document.client_id == client.id, Document.service_line == "audit",
        )))
        for program in PROGRAMS.values():
            for filename in program.evidence_pack:
                scan = scan_text((ROOT / "demo_uploads" / filename).read_text(encoding="utf-8"))
                digest = hashlib.sha256(scan.redacted_text.encode("utf-8")).hexdigest()
                if digest in existing:
                    continue
                suffix = Path(filename).suffix
                relative = Path("documents") / str(client.id) / "audit" / f"document_{uuid4().hex}{suffix}"
                target = settings.data_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(scan.redacted_text, encoding="utf-8")
                document = Document(
                    client_id=client.id, service_line="audit", filename=target.name,
                    classification=scan.classification, storage_path=relative.as_posix(),
                    content_hash=digest, ingestion_status="redacted" if scan.findings else "accepted",
                    created_by=user.id,
                )
                session.add(document)
                session.flush()
                session.add(AuditLog(
                    actor_user_id=user.id,
                    event_type="ingestion_redacted" if scan.findings else "ingestion_accepted",
                    metadata_json=json.dumps({
                        "document_id": document.id, "client_id": client.id, "service_line": "audit",
                        "classification": scan.classification, "finding_count": scan.finding_count,
                        "categories": scan.categories, "source": "evidence_pack_loader",
                    }, sort_keys=True),
                ))
                existing.add(digest)
                loaded += 1
    print(f"Loaded {loaded} evidence file(s) into {client_code} audit for {username}.")
    return loaded


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", default="demo_audit")
    parser.add_argument("--client", default="SYNTH-A")
    args = parser.parse_args()
    load(args.username, args.client)
