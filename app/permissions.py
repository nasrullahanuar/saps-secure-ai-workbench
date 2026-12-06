"""Role and engagement policy shared by HTTP routes and retrieval."""

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session

from app.models import Client, DeletionRequest, Draft, Engagement, User


STAFF_SERVICE = {
    "audit_staff": "audit",
    "accounting_staff": "accounting",
    "cosec_staff": "cosec",
}
STAFF_ROLES = frozenset(STAFF_SERVICE)
BUSINESS_ROLES = STAFF_ROLES | {"partner"}
ROLES = BUSINESS_ROLES | {"it_admin"}
SERVICE_LINES = frozenset(STAFF_SERVICE.values())


def allows_service(role: str, service_line: str) -> bool:
    return service_line in SERVICE_LINES and (
        role == "partner" or STAFF_SERVICE.get(role) == service_line
    )


def client_available():
    return and_(
        Client.deleted_at.is_(None),
        ~exists().where(DeletionRequest.client_id == Client.id,
                        DeletionRequest.status.in_(("executing", "failed"))),
    )


def assigned_client(session: Session, user: User, client_id: int, service_line: str) -> Client | None:
    if not user.is_active or not allows_service(user.role, service_line):
        return None
    return session.scalar(
        select(Client)
        .join(Engagement, Engagement.client_id == Client.id)
        .where(
            Client.id == client_id,
            client_available(),
            Engagement.user_id == user.id,
            Engagement.service_line == service_line,
            Engagement.status == "active",
        )
    )


def staff_report():
    """Match reports with a preparer from the report's service line."""
    return or_(*(
        and_(User.role == role, Draft.service_line == service_line)
        for role, service_line in STAFF_SERVICE.items()
    ))
