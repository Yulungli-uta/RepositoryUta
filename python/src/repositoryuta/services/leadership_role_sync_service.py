"""Sincronizacion del rol R_JEFE_INMEDIATO con las jefaturas de HR.

Espejo de LeadershipRoleSyncService.cs. No hay cache de roles: se leen de la BD en
cada emision/validacion de token, asi que no hay nada que invalidar.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from repositoryuta.core import clock
from repositoryuta.models.audit import AuditLog, RoleChangeHistory
from repositoryuta.models.identity import User, UserEmployee
from repositoryuta.models.rbac import Role, UserRole

logger = logging.getLogger(__name__)

ROLE_NAME = "R_JEFE_INMEDIATO"
ACTOR = "HR_LEADERSHIP_SYNC"
_REASON_MAX = 300


class RoleNotAvailableError(Exception):
    """El rol R_JEFE_INMEDIATO no existe o esta inactivo."""


@dataclass
class SyncItem:
    employee_id: int
    grant: bool
    expires_at: datetime | None
    reason: str | None


@dataclass
class SyncResult:
    granted: int = 0
    revoked: int = 0
    skipped: list[dict] = field(default_factory=list)


def _truncate(value: str | None) -> str | None:
    return None if value is None else value[:_REASON_MAX]


def _audit(
    session: Session,
    *,
    action: str,
    role_id: int,
    user_id: UUID,
    old_values: str | None = None,
    new_values: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    session.add(
        AuditLog(
            action=action,
            module="UserRoles",
            entity_id=str(role_id),
            old_values=old_values,
            new_values=new_values,
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            timestamp=clock.now(),
        )
    )


def _revoke(
    session: Session,
    item: SyncItem,
    all_users_by_employee: dict[int, set[UUID]],
    role_id: int,
    now: datetime,
    result: SyncResult,
    ip_address: str | None,
    user_agent: str | None,
) -> None:
    """Revoca el rol asignado por la sincronizacion en todas las cuentas vinculadas al empleado."""
    user_ids = all_users_by_employee.get(item.employee_id)
    if not user_ids:
        result.skipped.append(
            {"employeeId": item.employee_id, "reason": "empleado sin cuenta de usuario vinculada"}
        )
        return

    reason = _truncate(item.reason)
    count = 0
    manual = False
    for user_id in sorted(user_ids, key=str):
        row = session.get(UserRole, (user_id, role_id))
        if row is None or row.is_deleted:
            continue
        if row.assigned_via != ACTOR:
            manual = True
            continue

        row.is_deleted = True
        session.add(
            RoleChangeHistory(
                user_id=user_id,
                role_id=role_id,
                change_type="Revoked",
                changed_by=ACTOR,
                change_reason=reason,
                previous_value=str(role_id),
                effective_from=now,
                change_date_time=now,
                approval_required=False,
            )
        )
        _audit(
            session,
            action="RoleUnassigned",
            role_id=role_id,
            user_id=user_id,
            old_values=f"UserId={user_id}; RemovedBy={ACTOR}",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        count += 1

    result.revoked += count
    if count == 0:
        result.skipped.append(
            {
                "employeeId": item.employee_id,
                "reason": "asignación manual existente" if manual else "sin asignación activa que revocar",
            }
        )


def sync_leadership_roles(
    session: Session,
    items: list[SyncItem],
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> SyncResult:
    """Aplica los cambios dentro de la transaccion de la Session (commit/rollback lo
    hace get_db_session). Solo toca filas con AssignedVia = HR_LEADERSHIP_SYNC."""
    role_id = session.scalar(
        select(Role.id).where(
            Role.name == ROLE_NAME, Role.is_deleted.is_(False), Role.is_active.is_(True)
        )
    )
    if role_id is None:
        raise RoleNotAvailableError(ROLE_NAME)

    now = clock.now()
    result = SyncResult()

    employee_ids = {i.employee_id for i in items}
    # Incluye vinculos inactivos: otorgar usa solo los activos; revocar usa todas las cuentas.
    links = session.execute(
        select(
            UserEmployee.hr_employee_id, UserEmployee.user_id, UserEmployee.is_active
        ).where(UserEmployee.hr_employee_id.in_(employee_ids))
    ).all()
    users_by_employee: dict[int, set[UUID]] = {}
    all_users_by_employee: dict[int, set[UUID]] = {}
    for emp_id, user_id, link_active in links:
        all_users_by_employee.setdefault(emp_id, set()).add(user_id)
        if link_active:
            users_by_employee.setdefault(emp_id, set()).add(user_id)

    all_user_ids = {u for users in users_by_employee.values() for u in users}
    active_users: set[UUID] = set()
    if all_user_ids:
        active_users = set(
            session.scalars(
                select(User.id).where(
                    User.id.in_(all_user_ids), User.is_active.is_(True), User.is_deleted.is_(False)
                )
            )
        )

    def skip(employee_id: int, reason: str) -> None:
        result.skipped.append({"employeeId": employee_id, "reason": reason})

    for item in items:
        if not item.grant:
            _revoke(session, item, all_users_by_employee, role_id, now, result, ip_address, user_agent)
            continue

        candidates = users_by_employee.get(item.employee_id)
        if not candidates:
            skip(item.employee_id, "empleado sin cuenta de usuario vinculada")
            continue
        if len(candidates) > 1:
            skip(item.employee_id, "empleado vinculado a más de una cuenta")
            continue

        user_id = next(iter(candidates))
        reason = _truncate(item.reason)
        row = session.get(UserRole, (user_id, role_id))
        is_active = (
            row is not None
            and not row.is_deleted
            and (row.expires_at is None or row.expires_at > now)
        )

        if user_id not in active_users:
            skip(item.employee_id, "cuenta de usuario inactiva o eliminada")
            continue
        if item.expires_at is not None and item.expires_at <= now:
            skip(item.employee_id, "vencimiento en el pasado")
            continue
        # Solo se tocan filas creadas por esta sincronizacion; una revocacion manual debe respetarse.
        if row is not None and (row.assigned_via != ACTOR or row.assigned_by != ACTOR):
            skip(
                item.employee_id,
                "revocación manual existente" if row.is_deleted else "asignación manual existente",
            )
            continue

        # Fila de la sincronizacion revocada a mano por un administrador: la revocacion manual manda.
        if row is not None and row.is_deleted:
            last_change = session.execute(
                select(RoleChangeHistory.change_type, RoleChangeHistory.changed_by)
                .where(RoleChangeHistory.user_id == user_id, RoleChangeHistory.role_id == role_id)
                .order_by(RoleChangeHistory.id.desc())
                .limit(1)
            ).first()
            if last_change is not None and last_change.change_type == "Revoked" and last_change.changed_by != ACTOR:
                skip(item.employee_id, "revocación manual existente")
                continue

        # Sin cambios reales: no se escribe nada.
        if is_active and row.expires_at == item.expires_at and row.reason == reason:
            continue

        if is_active:
            row.expires_at = item.expires_at
            row.reason = reason
        elif row is not None:
            # (UserId, RoleId) es la PK: se reactiva la fila inactiva.
            row.is_deleted = False
            row.assigned_at = now
            row.expires_at = item.expires_at
            row.assigned_by = ACTOR
            row.reason = reason
            row.assigned_via = ACTOR
        else:
            session.add(
                UserRole(
                    user_id=user_id,
                    role_id=role_id,
                    assigned_at=now,
                    expires_at=item.expires_at,
                    assigned_by=ACTOR,
                    reason=reason,
                    is_deleted=False,
                    assigned_via=ACTOR,
                )
            )

        session.add(
            RoleChangeHistory(
                user_id=user_id,
                role_id=role_id,
                change_type="Assigned",
                changed_by=ACTOR,
                change_reason=reason,
                new_value=str(role_id),
                effective_from=now,
                effective_to=item.expires_at,
                change_date_time=now,
                approval_required=False,
            )
        )
        _audit(
            session,
            action="RoleAssigned",
            role_id=role_id,
            user_id=user_id,
            new_values=(
                f"UserId={user_id}; ExpiresAt={item.expires_at}; "
                f"Reason={reason}; AssignedBy={ACTOR}"
            ),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        result.granted += 1

    session.flush()
    return result
