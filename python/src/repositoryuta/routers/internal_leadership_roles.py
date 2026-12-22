import hashlib
import hmac
import logging
import re
from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from repositoryuta.config import get_settings
from repositoryuta.core.rate_limit import limiter
from repositoryuta.routers.dependencies import get_db_session
from repositoryuta.services import leadership_role_sync_service as svc

logger = logging.getLogger(__name__)

# Espejo de InternalLeadershipRolesController.cs: canal servicio-a-servicio que se autentica
# SOLO con X-Internal-Api-Key (no acepta JWT de usuario) y ninguna otra ruta acepta esa clave.
router = APIRouter(prefix="/api/internal/leadership-roles", tags=["internal"])

_MAX_ITEMS = 2000
# Tráfico bajo y fijo (un job nocturno), igual a la politica "internal-sync" del .NET.
_INTERNAL_SYNC_RATE_LIMIT = "20/minute"
# Longitud minima de la clave; una mas corta se trata como no configurada (503).
_MIN_KEY_LENGTH = 32
# El contrato manda hora local de Ecuador sin zona: yyyy-MM-ddTHH:mm:ss (sin Z ni desplazamiento).
_EXPIRES_AT_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")


class _Item(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    employee_id: int = Field(alias="employeeId", gt=0)
    grant: bool
    # Texto crudo: se valida a mano para responder 400 y rechazar valores con zona horaria.
    expires_at: str | None = Field(default=None, alias="expiresAt")
    reason: str | None = None


class _Request(BaseModel):
    items: list[_Item] = Field(max_length=_MAX_ITEMS)


def _parse_expires_at(value: str | None) -> datetime | None:
    """Acepta solo hora local de Ecuador yyyy-MM-ddTHH:mm:ss; con zona (Z o +hh:mm) responde 400."""
    if value is None or not value.strip():
        return None
    if not _EXPIRES_AT_PATTERN.match(value):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="expiresAt inválido: use yyyy-MM-ddTHH:mm:ss sin zona horaria",
        )
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
    except ValueError as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="expiresAt inválido: use yyyy-MM-ddTHH:mm:ss sin zona horaria",
        ) from exc


def is_key_usable(key: str | None) -> bool:
    """La clave es utilizable si no esta vacia y tiene al menos 32 caracteres."""
    return bool(key and key.strip()) and len(key) >= _MIN_KEY_LENGTH


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def require_internal_api_key(
    request: Request,
    x_internal_api_key: str | None = Header(default=None, alias="X-Internal-Api-Key"),
) -> None:
    """Falla cerrado: sin clave configurada 503; clave ausente o incorrecta 401 sin motivo.
    Comparacion en tiempo constante; la clave nunca se registra en logs."""
    expected = get_settings().internalapi.leadershiproleskey
    if not is_key_usable(expected):
        logger.error(
            "Canal interno de roles de jefatura no configurado o con clave menor a %d caracteres "
            "(InternalApi__LeadershipRolesKey).",
            _MIN_KEY_LENGTH,
        )
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE)

    provided = x_internal_api_key or ""
    if not provided or not hmac.compare_digest(_digest(provided), _digest(expected)):
        client = request.client.host if request.client else "unknown"
        logger.warning("Clave interna invalida o ausente desde %s.", client)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED)


@router.post("/sync")
@limiter.limit(_INTERNAL_SYNC_RATE_LIMIT)
def sync_leadership_roles(
    request: Request,
    body: _Request,
    _auth: None = Depends(require_internal_api_key),
    session: Session = Depends(get_db_session),
) -> dict:
    items = [
        svc.SyncItem(i.employee_id, i.grant, _parse_expires_at(i.expires_at), i.reason)
        for i in body.items
    ]
    try:
        result = svc.sync_leadership_roles(
            session,
            items,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("User-Agent"),
        )
    except svc.RoleNotAvailableError as exc:
        logger.error("Sincronizacion de jefaturas no disponible: rol inexistente o inactivo.")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE) from exc
    return {"granted": result.granted, "revoked": result.revoked, "skipped": result.skipped}
