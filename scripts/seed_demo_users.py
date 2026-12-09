"""Seed fictional clients, role accounts, and demo engagements."""

import argparse
import json
import secrets

import pyotp
from sqlalchemy import select

from app.auth import hash_password
from app.config import get_settings
from app.database import initialize_database
from app.models import AuditLog, Client, Engagement, User

SERVICE_LINES = ("audit", "accounting", "cosec")
ALL_SYNTHETIC_ASSIGNMENTS = tuple(
    (letter, service_line)
    for letter in "ABC"
    for service_line in SERVICE_LINES
)

DEMO_USERS = (
    ("demo_partner", "partner", ALL_SYNTHETIC_ASSIGNMENTS),
    ("demo_audit", "audit_staff", (("A", "audit"),)),
    ("demo_accounting", "accounting_staff", (("B", "accounting"),)),
    ("demo_cosec", "cosec_staff", (("C", "cosec"),)),
    ("demo_it_admin", "it_admin", ()),
)


def seed(database_url: str | None = None, reset_credentials: bool = False) -> None:
    require_mfa = get_settings().mfa_required
    factory = initialize_database(database_url)
    with factory.begin() as session:
        clients = {}
        for letter in "ABC":
            code = f"SYNTH-{letter}"
            client = session.scalar(select(Client).where(Client.synthetic_code == code))
            if client is None:
                client = Client(name=f"Client {letter} (Fictional)", synthetic_code=code)
                session.add(client)
                session.flush()
            clients[letter] = client

        for username, role, assignments in DEMO_USERS:
            user = session.scalar(select(User).where(User.username == username))
            created = user is None
            credentials_generated = created or reset_credentials
            if credentials_generated:
                password = secrets.token_urlsafe(18)
                totp_secret = pyotp.random_base32()
                if created:
                    user = User(
                        username=username,
                        password_hash=hash_password(password),
                        totp_secret=totp_secret,
                        role=role,
                    )
                    session.add(user)
                    session.flush()
                else:
                    user.password_hash = hash_password(password)
                    user.totp_secret = totp_secret
                    session.add(AuditLog(
                        actor_user_id=None,
                        event_type="demo_credentials_reset",
                        metadata_json=json.dumps(
                            {"username": username, "method": "seed_cli_reset"},
                            sort_keys=True,
                        ),
                    ))

            existing = {
                (engagement.client_id, engagement.service_line): engagement
                for engagement in session.scalars(
                    select(Engagement).where(Engagement.user_id == user.id)
                )
            }
            added = 0
            for letter, service_line in assignments:
                key = (clients[letter].id, service_line)
                engagement = existing.get(key)
                if engagement is None:
                    session.add(Engagement(
                        user_id=user.id,
                        client_id=clients[letter].id,
                        service_line=service_line,
                    ))
                    added += 1
                elif username == "demo_partner":
                    # Reseeding deliberately restores the broad synthetic partner demo account.
                    engagement.status = "active"

            if not credentials_generated:
                print(
                    f"{username}: already exists; ensured {len(assignments)} demo assignment(s) "
                    f"({added} added; no password printed)."
                )
                continue

            provisioning_uri = pyotp.TOTP(totp_secret).provisioning_uri(
                name=username, issuer_name="SAPS Local Lab"
            )
            print(f"\n{username} ({role})")
            print(f"  Demo password: {password}")
            if not require_mfa:
                print("  Optional authenticator setup for future MFA:")
            print(f"  TOTP secret: {totp_secret}")
            print(f"  Authenticator URI: {provisioning_uri}")
    print(
        "\nDemo assignments: partner has all synthetic client/service combinations; "
        "each staff role has one engagement; IT admin has none."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--reset-credentials",
        action="store_true",
        help=(
            "rotate passwords and TOTP secrets for every demo account and print their new setup; "
            "existing demo credentials will stop working"
        ),
    )
    args = parser.parse_args()
    seed(reset_credentials=args.reset_credentials)
