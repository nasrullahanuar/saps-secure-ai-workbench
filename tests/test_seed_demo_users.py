"""Demo seed creates role accounts with generated credentials and isolated access."""

from sqlalchemy import select

from app.database import initialize_database
from app.models import Engagement, User
from scripts.seed_demo_users import seed


def test_seed_creates_demo_roles_and_prints_generated_setup(tmp_path, capsys):
    database_url = f"sqlite:///{(tmp_path / 'seed.db').as_posix()}"
    seed(database_url)
    output = capsys.readouterr().out

    for role in ("partner", "audit_staff", "accounting_staff", "cosec_staff", "it_admin"):
        assert role in output
    assert "Demo password:" in output
    assert "TOTP secret:" in output

    factory = initialize_database(database_url)
    with factory() as session:
        users = session.scalars(select(User)).all()
        assert {user.role for user in users} == {
            "partner", "audit_staff", "accounting_staff", "cosec_staff", "it_admin",
        }
        partner = next(user for user in users if user.role == "partner")
        partner_assignments = session.scalars(
            select(Engagement).where(Engagement.user_id == partner.id)
        ).all()
        assert {(item.client_id, item.service_line) for item in partner_assignments} == {
            (client_id, service_line)
            for client_id in range(1, 4)
            for service_line in ("audit", "accounting", "cosec")
        }
        staff = [user for user in users if user.role.endswith("_staff")]
        for user in staff:
            assert len(session.scalars(
                select(Engagement).where(Engagement.user_id == user.id)
            ).all()) == 1
        admin = next(user for user in users if user.role == "it_admin")
        assert session.scalar(select(Engagement).where(Engagement.user_id == admin.id)) is None


def test_reseed_adds_missing_partner_demo_assignments(tmp_path, capsys):
    database_url = f"sqlite:///{(tmp_path / 'reseed.db').as_posix()}"
    seed(database_url)
    factory = initialize_database(database_url)
    with factory.begin() as session:
        partner = session.scalar(select(User).where(User.username == "demo_partner"))
        engagements = session.scalars(
            select(Engagement).where(Engagement.user_id == partner.id)
        ).all()
        session.delete(engagements[-1])

    capsys.readouterr()
    seed(database_url)
    output = capsys.readouterr().out
    assert "demo_partner: already exists; ensured 9 demo assignment(s) (1 added" in output

    with factory() as session:
        partner = session.scalar(select(User).where(User.username == "demo_partner"))
        assert len(session.scalars(
            select(Engagement).where(Engagement.user_id == partner.id)
        ).all()) == 9
