"""Politica de sesion unica por usuario (espejo de SingleSessionPolicy.cs).

Se controla con el parametro HR.tbl_Parameters.SINGLE_SESSION_MODE (ON/OFF, por defecto OFF):
con OFF no hace nada. Cualquier fallo al leer parametros o sesiones deja la politica apagada:
nunca impide un login.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

import jwt as pyjwt
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from repositoryuta.core import clock
from repositoryuta.core.ttl_cache import TtlCache
from repositoryuta.models.identity import User
from repositoryuta.models.session import UserSession

logger = logging.getLogger(__name__)

MODE_PARAM = "SINGLE_SESSION_MODE"
EXEMPT_PARAM = "SINGLE_SESSION_EXEMPT_EMAILS"
STALE_PARAM = "SINGLE_SESSION_STALE_MINUTES"
DEFAULT_STALE_MINUTES = 120
PARAM_CACHE_TTL_SECONDS = 60

_param_cache = TtlCache()
_MISSING = "__missing__"


@dataclass(frozen=True)
class ActiveSessionInfo:
    device_info: str | None
    ip_address: str | None
    started_at: datetime
    last_activity_at: datetime | None


@dataclass(frozen=True)
class SingleSessionCheck:
    applies: bool
    other: ActiveSessionInfo | None = None
    user_id: UUID | None = None
    session_id: UUID | None = None


class SessionConflictError(Exception):
    """Hay otra sesion activa y el usuario debe confirmar que se cierre (HTTP 409)."""

    def __init__(self, info: ActiveSessionInfo) -> None:
        super().__init__("SESSION_ALREADY_ACTIVE")
        self.info = info


def reset_caches() -> None:
    """Solo para pruebas."""
    _param_cache.clear()


def _get_param(session: Session, name: str) -> str | None:
    cached = _param_cache.get("p:" + name)
    if cached is not None:
        return None if cached == _MISSING else cached
    value: str | None = None
    try:
        # SAVEPOINT: si la lectura falla solo se revierte ella, nunca lo pendiente del login.
        with session.begin_nested():
            row = session.execute(
                text(
                    "SELECT TOP 1 CAST(Pvalues AS nvarchar(4000)) FROM HR.tbl_Parameters "
                    "WHERE name = :n AND IsActive = 1"
                ),
                {"n": name},
            ).first()
        value = row[0] if row else None
    except Exception:
        # Sin acceso al parametro la politica NO se aplica: nunca debe impedir un inicio de sesion.
        logger.warning(
            "No se pudo leer el parametro %s; sesion unica desactivada", name, exc_info=True
        )
    _param_cache.set("p:" + name, _MISSING if value is None else value, PARAM_CACHE_TTL_SECONDS)
    return value


def _applies(session: Session, email: str | None) -> bool:
    mode = _get_param(session, MODE_PARAM)
    if (mode or "").strip().upper() != "ON":
        return False
    exempt = _get_param(session, EXEMPT_PARAM)
    if exempt and email:
        items = [
            x.strip().lower()
            for x in exempt.replace(";", ",").replace(" ", ",").split(",")
            if x.strip()
        ]
        if email.strip().lower() in items:
            return False
    return True


def _find_live_other(
    session: Session, user_id: UUID, browser_id: str | None, except_session_id: UUID | None
) -> ActiveSessionInfo | None:
    stale_raw = (_get_param(session, STALE_PARAM) or "").strip()
    stale = int(stale_raw) if stale_raw.isdigit() and int(stale_raw) > 0 else DEFAULT_STALE_MINUTES
    now = clock.now()
    since = now - timedelta(minutes=stale)
    stmt = select(UserSession).where(
        UserSession.user_id == user_id,
        UserSession.is_active,
        UserSession.expires_at > now,
    )
    if except_session_id is not None:
        stmt = stmt.where(UserSession.session_id != except_session_id)
    if browser_id and browser_id.strip():
        # NULL != valor da NULL en SQL: una sesion sin BrowserId cuenta como "de otro navegador".
        stmt = stmt.where(
            (UserSession.browser_id.is_(None)) | (UserSession.browser_id != browser_id)
        )
    rows = session.scalars(stmt).all()
    live = [r for r in rows if (r.last_activity_at or r.created_at) >= since]
    if not live:
        return None
    s = max(live, key=lambda r: r.last_activity_at or r.created_at)
    return ActiveSessionInfo(s.device_info, s.ip_address, s.created_at, s.last_activity_at)


def evaluate(
    session: Session, user_id: UUID, email: str, browser_id: str | None
) -> SingleSessionCheck:
    """Evalua un login local, antes de crear la sesion nueva."""
    try:
        if not _applies(session, email):
            return SingleSessionCheck(False, None, user_id)
        return SingleSessionCheck(
            True, _find_live_other(session, user_id, browser_id, None), user_id
        )
    except Exception:
        logger.exception("Fallo evaluando la sesion unica; se permite el login")
        return SingleSessionCheck(False, None, user_id)


def evaluate_issued(
    session: Session, access_token: str, browser_id: str | None
) -> SingleSessionCheck:
    """Evalua tokens ya emitidos (Office 365): la sesion nueva se identifica por el claim sid."""
    try:
        claims = pyjwt.decode(access_token, options={"verify_signature": False})
        sid = UUID(str(claims.get("sid")))
        row = session.get(UserSession, sid)
        if row is None:
            return SingleSessionCheck(False)
        email = session.scalar(select(User.email).where(User.id == row.user_id))
        if not _applies(session, email):
            return SingleSessionCheck(False, None, row.user_id, sid)
        other = _find_live_other(session, row.user_id, browser_id or row.browser_id, sid)
        return SingleSessionCheck(True, other, row.user_id, sid)
    except Exception:
        logger.exception(
            "Fallo evaluando la sesion unica de tokens emitidos; se permite la entrega"
        )
        return SingleSessionCheck(False)


def enforce(session: Session, user_id: UUID, browser_id: str | None, keep_session_id: UUID) -> None:
    """Cierra las demas sesiones activas del usuario (el mismo navegador ya lo cierra el reemplazo).
    Las revocadas dejan de validar (claim sid) al vencer la cache de validate-token (~2 min)."""
    try:
        stmt = (
            update(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.is_active,
                UserSession.session_id != keep_session_id,
            )
            .values(
                is_active=False, status="SingleSession", revoked_at=clock.now(), revoked_by="System"
            )
        )
        if browser_id and browser_id.strip():
            stmt = stmt.where(
                (UserSession.browser_id.is_(None)) | (UserSession.browser_id != browser_id)
            )
        closed = session.execute(stmt).rowcount
        if closed:
            logger.info("Sesion unica: %s sesion(es) cerradas", closed)
    except Exception:
        logger.exception("Fallo cerrando las demas sesiones por sesion unica")


def discard(session: Session, session_id: UUID) -> None:
    """Descarta la sesion recien emitida cuando el usuario cancela el aviso."""
    try:
        row = session.get(UserSession, session_id)
        if row is not None and row.is_active:
            row.is_active = False
            row.status = "Cancelled"
            row.revoked_at = clock.now()
            row.revoked_by = "User"
            session.commit()
    except Exception:
        logger.exception("No se pudo descartar la sesion %s", session_id)
