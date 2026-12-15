import base64
import contextlib
import hashlib
import hmac
import json
import logging
import secrets
import uuid
from datetime import timedelta
from uuid import UUID

import jwt as pyjwt
import msal
import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from repositoryuta.config import get_settings
from repositoryuta.core import clock
from repositoryuta.core.security import jwt as jwt_core
from repositoryuta.core.ttl_cache import TtlCache
from repositoryuta.models.identity import User
from repositoryuta.models.session import UserSession
from repositoryuta.repositories.application_repository import ApplicationRepository
from repositoryuta.repositories.audit_repository import AuditRepository
from repositoryuta.repositories.session_repository import SessionRepository
from repositoryuta.repositories.user_repository import UserRepository
from repositoryuta.schemas.audit import LoginHistoryCreate
from repositoryuta.schemas.auth import TokenPair
from repositoryuta.services import auth_service, single_session_service, token_service

logger = logging.getLogger(__name__)

# Espejo de AzureAuthService.cs: flujo OAuth2/PKCE (RFC 7636) de login
# institucional vía Azure AD, usando MSAL (msal-python, mismo fabricante que
# Microsoft.Identity.Client en .NET). El relay del deliveryCode hacia la
# pestaña original (hoy via SignalR en el .NET) se resuelve en el router con
# window.opener.postMessage, en paralelo — no aqui, este modulo solo produce
# el deliveryCode, igual que CompleteLoginAndIssueDeliveryCodeAsync.

# El .NET real pide ["openid", "profile", "email", "offline_access", "User.Read"]
# explicitos y MSAL.NET lo tolera; MSAL Python (msal 1.31.1) RECHAZA con
# ValueError si le pasas explicito cualquiera de los 3 scopes reservados
# (openid/profile/offline_access) porque los agrega el solo. El permiso
# efectivo pedido a Azure AD queda identico en ambos casos (verificado: la URL
# de autorización final incluye los 5 scopes igual) — es solo una diferencia
# de uso de la API entre MSAL.NET y MSAL Python, no una reduccion de alcance.
_SCOPES = ["email", "User.Read"]
_STATE_TTL_SECONDS = 600
_DELIVERY_CODE_TTL_SECONDS = 300

# Codigos genericos que se muestran al usuario; el motivo exacto queda solo en log y auditoria.
FAILURE_CANCELLED = "CANCELLED"
FAILURE_EXPIRED_ATTEMPT = "EXPIRED_ATTEMPT"
FAILURE_NO_ACCESS = "NO_ACCESS"
FAILURE_SERVER_ERROR = "SERVER_ERROR"


class AzureLoginRejected(PermissionError):
    """Rechazo del login Azure con un codigo generico para el usuario. Hereda de
    PermissionError para no cambiar quien la captura."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


_state_cache = TtlCache()
_delivery_cache = TtlCache()


def reset_caches() -> None:
    """Solo para pruebas — los caches reales viven todo el ciclo del proceso."""
    _state_cache.clear()
    _delivery_cache.clear()


def _pending_key(browser_id: str, code_challenge: str) -> str:
    """Indice del reclamo (browserId, codeChallenge) -> deliveryCode. Clave hash: ninguno queda
    en claro."""
    digest = hashlib.sha256(f"{browser_id}|{code_challenge}".encode()).hexdigest()
    return f"pending:{digest}"


def record_login_failure(
    session: Session,
    reason: str,
    email: str | None,
    reference: str | None,
    ip_address: str | None,
    user_agent: str | None,
    device_info: str | None,
) -> None:
    """Deja constancia en el historial de acceso de un intento Azure que no termino en sesion.
    Nunca lanza: es auditoria y no debe tapar el error original del login."""
    try:
        detail = f"{reason} ref={reference or '-'}" + (f" email={email}" if email else "")
        AuditRepository(session).insert_login(
            LoginHistoryCreate(
                login_type="AzureAD",
                login_status="Failed",
                failure_reason=detail[:300],
                ip_address=ip_address,
                user_agent=user_agent,
                device_info=device_info,
            )
        )
    except Exception:
        logger.exception("[AZURE-LOGIN] No se pudo registrar el intento fallido en el historial.")


def _msal_app() -> msal.ConfidentialClientApplication:
    settings = get_settings().azure_ad
    return msal.ConfidentialClientApplication(
        settings.client_id,
        client_credential=settings.client_secret,
        authority=f"https://login.microsoftonline.com/{settings.tenant_id}",
    )


def _validate_client_application(session: Session, client_id: str | None) -> None:
    """Espejo de ValidateClientApplicationAsync."""
    normalized = (client_id or "").strip()
    if not normalized or not ApplicationRepository(session).exists_active_client(normalized):
        raise PermissionError("Aplicación cliente no autorizada.")


def build_auth_url(
    session: Session,
    client_id: str | None,
    browser_id: str | None = None,
    code_challenge: str | None = None,
    device_info: str | None = None,
) -> tuple[str, str]:
    """Espejo de AzureAuthService.BuildAuthUrlAsync."""
    _validate_client_application(session, client_id)
    normalized_client_id = (client_id or "").strip()
    state_id = uuid.uuid4().hex

    state_data = {
        "stateId": state_id,
        "clientId": normalized_client_id,
        "browserId": browser_id,
        "deviceInfo": device_info,
        "codeChallenge": code_challenge,
        "timestamp": clock.now().isoformat(),
        "source": "azure_auth",
    }
    state_encoded = base64.b64encode(json.dumps(state_data).encode("utf-8")).decode("ascii")
    _state_cache.set(f"ms_state:{state_id}", state_data, _STATE_TTL_SECONDS)

    settings = get_settings().azure_ad
    url = _msal_app().get_authorization_request_url(
        _SCOPES, state=state_encoded, redirect_uri=settings.redirect_uri
    )
    return url, state_encoded


def _decode_state(state: str) -> dict:
    state_json = base64.b64decode(state).decode("utf-8")
    return json.loads(state_json)


def handle_callback(
    session: Session,
    code: str,
    state: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
    device_info: str | None = None,
    reference: str | None = None,
) -> TokenPair | None:
    """Espejo de AzureAuthService.HandleCallbackAsync. Retorna None si el MFA
    de Azure fue exitoso pero no existe usuario local para ese correo (no es
    un error — el .NET real tampoco lo trata como excepción)."""
    state_data = _decode_state(state)
    state_id = state_data.get("stateId")
    cache_key = f"ms_state:{state_id}"

    if _state_cache.get(cache_key) is None:
        record_login_failure(
            session, "AZURE_STATE_INVALID", None, reference, ip_address, user_agent, device_info
        )
        raise AzureLoginRejected(FAILURE_EXPIRED_ATTEMPT, "State inválido o expirado.")
    _state_cache.remove(cache_key)

    client_id = state_data.get("clientId")
    browser_id = state_data.get("browserId")
    # El callback de Azure es una navegacion del navegador (redirect de Microsoft), no
    # un fetch con headers propios — X-Device-Info nunca llega aqui. Por eso viaja
    # dentro del "state" (igual que browser_id) desde build_auth_url.
    device_info = state_data.get("deviceInfo") or device_info
    _validate_client_application(session, client_id)

    settings = get_settings().azure_ad
    result = _msal_app().acquire_token_by_authorization_code(
        code, scopes=_SCOPES, redirect_uri=settings.redirect_uri
    )
    if "access_token" not in result:
        raise RuntimeError(
            result.get("error_description") or "No se pudo obtener el token de Azure AD."
        )

    response = requests.get(
        "https://graph.microsoft.com/v1.0/me",
        headers={"Authorization": f"Bearer {result['access_token']}"},
        timeout=10,
    )
    response.raise_for_status()
    me = response.json()
    email = me.get("userPrincipalName") or ""
    azure_id_str = me.get("id")

    allowed_domain = settings.allowed_domain
    if allowed_domain and not email.lower().endswith(f"@{allowed_domain.lower()}"):
        record_login_failure(
            session, "AZURE_DOMAIN_REJECTED", email, reference, ip_address, user_agent, device_info
        )
        raise AzureLoginRejected(FAILURE_NO_ACCESS, "Solo se permiten cuentas institucionales.")

    users = UserRepository(session)
    user = users.find_by_email(email)
    if user is None:
        logger.warning(
            "[AZURE-LOGIN] MFA exitoso pero no existe usuario local para este correo. ref=%s",
            reference,
        )
        record_login_failure(
            session, "AZURE_NO_LOCAL_USER", email, reference, ip_address, user_agent, device_info
        )
        return None

    if not user.is_active:
        logger.warning("[AZURE-LOGIN] Rechazado: usuario local inactivo. ref=%s", reference)
        record_login_failure(
            session, "AZURE_USER_INACTIVE", email, reference, ip_address, user_agent, device_info
        )
        raise AzureLoginRejected(FAILURE_NO_ACCESS, "Acceso no permitido.")

    if azure_id_str:
        with contextlib.suppress(ValueError):
            users.sync_azure_object_id(user.id, UUID(azure_id_str))

    roles = users.get_roles(user.id)
    ad_groups = auth_service.get_ad_groups(email)
    hr_employee_id = users.get_hr_employee_id(user.id)

    new_session_id = uuid.uuid4()
    access_token = jwt_core.create_user_token(
        str(user.id),
        email,
        roles,
        ad_groups=ad_groups,
        employee_id=hr_employee_id,
        session_id=str(new_session_id),
    )
    refresh_token = base64.b64encode(secrets.token_bytes(48)).decode("ascii")
    refresh_hash = token_service.hash_token(refresh_token)

    now = clock.now()
    sessions = SessionRepository(session)
    session_row = sessions.create_session(
        user_id=user.id,
        access_token=access_token,
        refresh_token_hash=refresh_hash,
        expires_at=now + timedelta(days=7),
        device=device_info,
        ip_address=ip_address,
        user_agent=user_agent,
        browser_id=browser_id,
        session_id=new_session_id,
    )
    auth_service.supersede_previous_browser_sessions(
        sessions, user.id, browser_id, session_row.session_id
    )
    users.set_last_login(user.id, now)

    AuditRepository(session).insert_login(
        LoginHistoryCreate(
            user_id=user.id,
            login_type="AzureAD",
            login_status="Success",
            session_id=session_row.session_id,
            ip_address=ip_address,
            user_agent=user_agent,
            device_info=device_info,
        )
    )
    return TokenPair(access_token=access_token, refresh_token=refresh_token)


def _compute_code_challenge(code_verifier: str) -> str:
    """codeChallenge = base64url(SHA-256(codeVerifier)), RFC 7636."""
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii").replace("+", "-").replace("/", "_").rstrip("=")


def complete_login_and_issue_delivery_code(
    session: Session,
    code: str,
    state: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
    device_info: str | None = None,
    reference: str | None = None,
) -> tuple[TokenPair | None, str | None]:
    """Espejo de CompleteLoginAndIssueDeliveryCodeAsync."""
    code_challenge = None
    state_browser_id = None
    try:
        state_data = _decode_state(state)
        code_challenge = state_data.get("codeChallenge")
        state_browser_id = state_data.get("browserId")
    except Exception:
        pass  # handle_callback lanzará su propia validación de state abajo.

    pair = handle_callback(session, code, state, ip_address, user_agent, device_info, reference)
    if pair is None:
        return None, None

    if not code_challenge:
        return pair, None

    delivery_code = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    _delivery_cache.set(
        f"delivery:{delivery_code}",
        {"pair": pair, "code_challenge": code_challenge, "browser_id": state_browser_id},
        _DELIVERY_CODE_TTL_SECONDS,
    )
    if get_settings().azure_ad.pending_claim_enabled and state_browser_id:
        _delivery_cache.set(
            _pending_key(state_browser_id, code_challenge),
            delivery_code,
            _DELIVERY_CODE_TTL_SECONDS,
        )
    return pair, delivery_code


def claim_pending_delivery(browser_id: str, code_challenge: str) -> str | None:
    """Reclamo del login pendiente: devuelve el deliveryCode del intento de esa pestana si el
    aviso de entrega no le llego. Retorna None si no hay nada pendiente (sin distinguir el
    motivo) o si esta deshabilitado. El codigo solo se puede canjear con el codeVerifier que
    unicamente esa pestana conoce (PKCE)."""
    if not get_settings().azure_ad.pending_claim_enabled:
        return None
    if not browser_id or not browser_id.strip() or not code_challenge or not code_challenge.strip():
        return None

    delivery_code = _delivery_cache.get(_pending_key(browser_id, code_challenge))
    if delivery_code is None or _delivery_cache.get(f"delivery:{delivery_code}") is None:
        return None
    logger.info(
        "[AZURE-LOGIN] Login pendiente reclamado por la pestaña (la entrega no había llegado)."
    )
    return delivery_code


def _issued_session_is_usable(session: Session, access_token: str) -> bool:
    """True si la sesion del token emitido sigue activa y su usuario tambien. Un token
    sin claim "sid" (formato legado) no se puede comprobar y se deja pasar."""
    try:
        claims = pyjwt.decode(access_token, options={"verify_signature": False})
        sid = UUID(str(claims["sid"]))
    except Exception:
        return True
    row = session.get(UserSession, sid)
    if row is None or not row.is_active:
        return False
    return bool(session.scalar(select(User.is_active).where(User.id == row.user_id)))


def exchange_delivery_code(
    delivery_code: str,
    code_verifier: str,
    session: Session | None = None,
    confirm_takeover: bool = False,
    cancel: bool = False,
) -> TokenPair | None:
    """Espejo de ExchangeDeliveryCodeAsync: canje de un solo uso, comparación
    en tiempo constante. Con `session` aplica la sesión única (SINGLE_SESSION_MODE)
    aquí porque es la pestaña, con su codeVerifier, quien puede confirmar."""
    cache_key = f"delivery:{delivery_code}"
    entry = _delivery_cache.get(cache_key)
    if entry is None:
        return None

    computed = _compute_code_challenge(code_verifier)
    matches = hmac.compare_digest(computed.encode("utf-8"), entry["code_challenge"].encode("utf-8"))
    if not matches:
        return None

    browser_id = entry.get("browser_id")

    def _consume() -> None:
        _delivery_cache.remove(cache_key)
        if browser_id:
            _delivery_cache.remove(_pending_key(browser_id, entry["code_challenge"]))

    # La sesion puede haberse revocado (o el usuario desactivarse) entre la emision y el
    # canje: se responde igual que un codigo invalido, sin revelar el motivo.
    if session is not None and not _issued_session_is_usable(session, entry["pair"].access_token):
        logger.warning("[AZURE-LOGIN] Canje de deliveryCode rechazado: sesion revocada o usuario inactivo.")
        _consume()
        return None

    if session is not None:
        single = single_session_service.evaluate_issued(
            session, entry["pair"].access_token, browser_id
        )
        if cancel:
            if single.session_id is not None:
                single_session_service.discard(session, single.session_id)
            _consume()
            return None
        if single.applies and single.other is not None and not confirm_takeover:
            # El codigo NO se consume: la pestaña puede reintentar tras confirmar.
            raise single_session_service.SessionConflictError(single.other)
        if single.applies and single.user_id is not None and single.session_id is not None:
            single_session_service.enforce(session, single.user_id, browser_id, single.session_id)

    _consume()
    return entry["pair"]
