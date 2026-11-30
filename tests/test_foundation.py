"""Readable foundation checks for schema and synthetic fixture generation."""

from pathlib import Path

from sqlalchemy import create_engine, inspect

from app.database import initialize_database
from scripts.generate_synthetic_data import generate


def test_database_initialization_creates_required_tables(tmp_path: Path):
    db_path = tmp_path / "foundation.db"
    initialize_database(f"sqlite:///{db_path.as_posix()}")
    inspector = inspect(create_engine(f"sqlite:///{db_path.as_posix()}"))
    expected = {
        "users", "clients", "engagements", "independence_reviews", "documents",
        "drafts", "draft_citations", "approvals", "audit_log",
    }
    assert expected.issubset(set(inspector.get_table_names()))


def test_synthetic_generator_creates_all_service_lines_and_markers(tmp_path: Path):
    created = generate(tmp_path / "documents")
    assert len(created) == 18
    for letter, marker in (("A", "CANARY-A-7731"), ("B", "CANARY-B-8842"), ("C", "CANARY-C-9953")):
        client_files = list((tmp_path / "documents" / f"client_{letter}").rglob("*.txt"))
        assert any(marker in path.read_text(encoding="utf-8") for path in client_files)
    assert "MYINVOIS_CLIENT_SECRET=FAKE-DEMO-ONLY-0000" in (
        tmp_path / "documents/client_B/accounting/fake_secret.txt"
    ).read_text(encoding="utf-8")


def test_synthetic_accounting_pack_links_invoice_register_bank_and_credit_note(tmp_path: Path):
    output_dir = tmp_path / "documents"
    generate(output_dir)
    accounting_dir = output_dir / "client_B" / "accounting"
    expected = {
        "synthetic_invoice.txt",
        "synthetic_purchase_register.csv",
        "synthetic_bank_statement.csv",
        "synthetic_credit_note.txt",
    }
    assert expected.issubset({path.name for path in accounting_dir.iterdir()})

    invoice = (accounting_dir / "synthetic_invoice.txt").read_text(encoding="utf-8")
    register = (accounting_dir / "synthetic_purchase_register.csv").read_text(encoding="utf-8")
    statement = (accounting_dir / "synthetic_bank_statement.csv").read_text(encoding="utf-8")
    credit_note = (accounting_dir / "synthetic_credit_note.txt").read_text(encoding="utf-8")
    assert "SYNTH-INV-1001" in invoice and "MYR 1,296.00" in invoice
    assert "SYNTH-INV-1001" in register and "SYNTH-PAY-1001" in register
    assert "SYNTH-PAY-1001" in statement and "1296.00" in statement
    assert "SYNTH-CN-1001" in credit_note and "SYNTH-CN-1001" in register
    for content in (invoice, register, statement, credit_note):
        assert "SYNTHETIC" in content
