import hashlib
import logging
import time

from sqlalchemy.orm import Session

from repositoryuta.config import get_settings
from repositoryuta.repositories.app_param_repository import AppParamRepository

logger = logging.getLogger(__name__)

_ACCESS_TOKEN_LIFETIME_PARAM = "Jwt:AccessTokenLifetimeMinutes"
_CACHE_DURATION_SECONDS = 5 * 60


class _AccessTokenLifetimeCache:
    """Espejo del IMemoryCache de 5 min que usa JwtTokenService.cs para no
    pegarle a la BD en cada login/refresh."""

    def __init__(self) -> None:
        self._minutes: int | None = None
        self._cached_at: float = 0.0

    def get(self) -> int | None:
        if self._minutes is None:
            return None
        if (time.monotonic() - self._cached_at) >= _CACHE_DURATION_SECONDS:
            return None
        return self._minutes

    def set(self, minutes: int) -> None:
        self._minutes = minutes
        self._cached_at = time.monotonic()

    def clear(self) -> None:
        self._minutes = None
        self._cached_at = 0.0


_lifetime_cache = _AccessTokenLifetimeCache()


def reset_lifetime_cache() -> None:
    """Solo para pruebas — el cache real vive todo el ciclo de vida del proceso."""
    _lifetime_cache.clear()


def get_access_token_lifetime_minutes(session: Session) -> int:
    """Espejo de JwtTokenService.GetAccessTokenLifetimeAsync: lee
    auth.tbl_AppParams['Jwt:AccessTokenLifetimeMinutes'] con cache de 5 min; si
    la fila no existe, no es un entero valido, o la BD falla, cae a
    settings.jwt.access_token_lifetime_minutes (appsettings.json) — la emision
    de tokens nunca debe bloquearse por un problema de configuracion.
    """
    cached = _lifetime_cache.get()
    if cached is not None:
        return cached

    settings = get_settings()
    fallback = settings.jwt.access_token_lifetime_minutes
    lifetime = fallback

    try:
        raw = AppParamRepository(session).get_value(_ACCESS_TOKEN_LIFETIME_PARAM)
        if raw is not None:
            minutes = int(raw)
            if minutes > 0:
                lifetime = minutes
    except (ValueError, TypeError):
        logger.warning(
            "%s en auth.tbl_AppParams no es un entero valido, usando fallback de %s min",
            _ACCESS_TOKEN_LIFETIME_PARAM,
            fallback,
        )
    except Exception:
        logger.warning(
            "No se pudo leer %s de auth.tbl_AppParams, usando fallback de %s min",
            _ACCESS_TOKEN_LIFETIME_PARAM,
            fallback,
        )

    _lifetime_cache.set(lifetime)
    return lifetime


_SESSION_IDLE_PARAM = "Session:IdleTimeoutMinutes"
_SESSION_MAX_PARAM = "Session:MaxLifetimeMinutes"
DEFAULT_SESSION_IDLE_MINUTES = 27
DEFAULT_SESSION_MAX_MINUTES = 12 * 60

_session_policy_cache: dict[str, tuple[int, float]] = {}


def _get_cached_int_param(session: Session, nemonic: str, fallback: int) -> int:
    """Lee un entero positivo de auth.tbl_AppParams con cache de 5 min; ante fila ausente,
    valor invalido o fallo de BD usa el fallback (la politica nunca bloquea por configuracion)."""
    hit = _session_policy_cache.get(nemonic)
    if hit is not None and (time.monotonic() - hit[1]) < _CACHE_DURATION_SECONDS:
        return hit[0]
    value = fallback
    try:
        with session.begin_nested():  # un fallo de BD no invalida la transaccion del llamador
            raw = AppParamRepository(session).get_value(nemonic)
        if raw is not None and int(raw) > 0:
            value = int(raw)
    except Exception:
        logger.warning("No se pudo leer %s de auth.tbl_AppParams, usando %s", nemonic, fallback)
    _session_policy_cache[nemonic] = (value, time.monotonic())
    return value


def get_session_idle_minutes(session: Session) -> int:
    """Minutos maximos entre renovaciones: si se superan, la sesion se considera abandonada.
    Se cuenta desde la ultima renovacion, que puede ser hasta un token (10 min) anterior al inicio
    de la pausa: 15 de inactividad + 10 del token + 2 de margen = 27."""
    return _get_cached_int_param(session, _SESSION_IDLE_PARAM, DEFAULT_SESSION_IDLE_MINUTES)


def get_session_max_minutes(session: Session) -> int:
    """Duracion maxima de una sesion desde el inicio de sesion, aunque haya actividad continua."""
    return _get_cached_int_param(session, _SESSION_MAX_PARAM, DEFAULT_SESSION_MAX_MINUTES)


def reset_session_policy_cache() -> None:
    """Solo para pruebas."""
    _session_policy_cache.clear()


def hash_token(value: str) -> str:
    """Espejo de TokenService.Hash: SHA-256 hex en MAYUSCULAS (Convert.ToHexString
    de .NET produce hex uppercase) — usado para hashear el refresh token antes
    de guardarlo en UserSession.refresh_token. El casing importa: debe poder
    comparar contra hashes ya escritos por el .NET durante la convivencia.
    """
    return hashlib.sha256(value.encode("utf-8")).hexdigest().upper()
