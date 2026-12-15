"""Pruebas de la sesion unica por usuario (SINGLE_SESSION_MODE): login local y Office 365."""

from datetime import timedelta
from uuid import uuid4

import pytest

from repositoryuta.core import clock
from repositoryuta.core.security import jwt as jwt_core
from repositoryuta.core.security.password import hash_password
from repositoryuta.models.identity import LocalUserCredential, User
from repositoryuta.models.session import UserSession
from repositoryuta.repositories.session_repository import SessionRepository
from repositoryuta.schemas.auth import TokenPair
from repositoryuta.services import auth_service, azure_auth_service, single_session_service


@pytest.fixture(autouse=True)
def _reset() -> None:
    single_session_service.reset_caches()
    azure_auth_service.reset_caches()


def _params(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    monkeypatch.setattr(single_session_service, "_get_param", lambda s, n: values.get(n))


def _user(session, email="juan@uta.edu.ec") -> User:
    user = User(id=uuid4(), email=email, user_type="Local", is_active=True)
    session.add(user)
    session.flush()
    session.add(
        LocalUserCredential(
            user_id=user.id,
            password_hash=hash_password("Sup3rSecret"),
            password_created_at=clock.now(),
        )
    )
    session.flush()
    return user


def _login(session, browser_id, confirm=False):
    return auth_service.login_local(
        session,
        "juan@uta.edu.ec",
        "Sup3rSecret",
        device_info="Chrome | Windows",
        ip_address="10.0.0.1",
        browser_id=browser_id,
        confirm_takeover=confirm,
    )


def _active(session, user) -> list[UserSession]:
    return session.query(UserSession).filter_by(user_id=user.id, is_active=True).all()


def test_off_permite_varias_sesiones(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="OFF")
    user = _user(sqlite_session)
    assert _login(sqlite_session, "browser-A") is not None
    assert _login(sqlite_session, "browser-B") is not None
    assert len(_active(sqlite_session, user)) == 2


def test_parametro_ausente_se_comporta_como_off(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch)
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    _login(sqlite_session, "browser-B")
    assert len(_active(sqlite_session, user)) == 2


def test_lectura_de_parametro_fallida_no_impide_el_login(sqlite_session) -> None:
    # SQLite no tiene HR.tbl_Parameters: la lectura falla y la politica queda apagada.
    user = _user(sqlite_session)
    assert _login(sqlite_session, "browser-A") is not None
    assert _login(sqlite_session, "browser-B") is not None
    assert len(_active(sqlite_session, user)) == 2


def test_on_con_otra_sesion_viva_pide_confirmacion(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")

    with pytest.raises(single_session_service.SessionConflictError) as exc:
        _login(sqlite_session, "browser-B")

    assert exc.value.info.device_info == "Chrome | Windows"
    assert exc.value.info.ip_address == "10.0.0.1"
    # No se creó sesión nueva y la primera sigue activa.
    assert len(sqlite_session.query(UserSession).filter_by(user_id=user.id).all()) == 1
    assert len(_active(sqlite_session, user)) == 1


def test_on_con_confirmacion_cierra_la_otra_sesion(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")

    assert _login(sqlite_session, "browser-B", confirm=True) is not None

    active = _active(sqlite_session, user)
    assert [s.browser_id for s in active] == ["browser-B"]
    old = sqlite_session.query(UserSession).filter_by(user_id=user.id, browser_id="browser-A").one()
    assert old.is_active is False and old.status == "SingleSession"


def test_on_mismo_navegador_no_pide_confirmacion(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")

    assert _login(sqlite_session, "browser-A") is not None

    assert len(_active(sqlite_session, user)) == 1


def test_on_sesion_abandonada_no_pide_confirmacion_pero_se_cierra(
    sqlite_session, monkeypatch
) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON", SINGLE_SESSION_STALE_MINUTES="120")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    old = sqlite_session.query(UserSession).filter_by(user_id=user.id).one()
    old.created_at = clock.now() - timedelta(hours=5)
    sqlite_session.flush()

    assert _login(sqlite_session, "browser-B") is not None

    assert [s.browser_id for s in _active(sqlite_session, user)] == ["browser-B"]


def test_on_usuario_exento_conserva_varias_sesiones(sqlite_session, monkeypatch) -> None:
    _params(
        monkeypatch,
        SINGLE_SESSION_MODE="ON",
        SINGLE_SESSION_EXEMPT_EMAILS="qa@uta.edu.ec, JUAN@uta.edu.ec",
    )
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    assert _login(sqlite_session, "browser-B") is not None
    assert len(_active(sqlite_session, user)) == 2


def test_on_sesion_expirada_o_revocada_no_cuenta(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    old = sqlite_session.query(UserSession).filter_by(user_id=user.id).one()
    SessionRepository(sqlite_session).revoke_session(old.session_id, "Logout")

    assert _login(sqlite_session, "browser-B") is not None


# ── Office 365: la decisión se toma al canjear el deliveryCode ───────────────────────────────────


def _issue_azure_delivery(session, user, browser_id: str) -> tuple[str, str, UserSession]:
    """Simula lo que deja el callback: sesión creada + tokens guardados bajo un deliveryCode."""
    sessions = SessionRepository(session)
    sid = uuid4()
    token = jwt_core.create_user_token(
        str(user.id), user.email, [], ad_groups=[], employee_id=None, session_id=str(sid)
    )
    row = sessions.create_session(
        user_id=user.id,
        access_token=token,
        refresh_token_hash="h" + uuid4().hex,
        expires_at=clock.now() + timedelta(days=7),
        device="Edge | Windows",
        ip_address="10.0.0.2",
        browser_id=browser_id,
        session_id=sid,
    )
    verifier = "verifier-" + uuid4().hex
    code = "code-" + uuid4().hex
    azure_auth_service._delivery_cache.set(
        f"delivery:{code}",
        {
            "pair": TokenPair(access_token=token, refresh_token="r"),
            "code_challenge": azure_auth_service._compute_code_challenge(verifier),
            "browser_id": browser_id,
        },
        300,
    )
    return code, verifier, row


def test_azure_conflicto_no_consume_el_codigo_y_confirmar_cierra_la_otra(
    sqlite_session, monkeypatch
) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    code, verifier, new_row = _issue_azure_delivery(sqlite_session, user, "browser-B")

    with pytest.raises(single_session_service.SessionConflictError):
        azure_auth_service.exchange_delivery_code(code, verifier, session=sqlite_session)

    # El código sigue vigente: la pestaña puede confirmar.
    pair = azure_auth_service.exchange_delivery_code(
        code, verifier, session=sqlite_session, confirm_takeover=True
    )
    assert pair is not None
    assert [s.session_id for s in _active(sqlite_session, user)] == [new_row.session_id]
    # Un solo uso.
    assert azure_auth_service.exchange_delivery_code(code, verifier, session=sqlite_session) is None


def test_azure_cancelar_descarta_la_sesion_nueva_y_conserva_la_anterior(
    sqlite_session, monkeypatch
) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    code, verifier, new_row = _issue_azure_delivery(sqlite_session, user, "browser-B")

    result = azure_auth_service.exchange_delivery_code(
        code, verifier, session=sqlite_session, cancel=True
    )

    assert result is None
    assert [s.browser_id for s in _active(sqlite_session, user)] == ["browser-A"]
    discarded = sqlite_session.get(UserSession, new_row.session_id)
    assert discarded.is_active is False and discarded.status == "Cancelled"


def test_azure_sin_sesion_unica_entrega_normal(sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="OFF")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    code, verifier, _ = _issue_azure_delivery(sqlite_session, user, "browser-B")

    pair = azure_auth_service.exchange_delivery_code(code, verifier, session=sqlite_session)

    assert pair is not None
    assert len(_active(sqlite_session, user)) == 2


# ── Nivel HTTP: forma del 409 y reintento con confirmTakeover ────────────────────────────────────


def test_http_login_409_y_reintento_con_confirmacion(client, sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    body = {"email": "juan@uta.edu.ec", "password": "Sup3rSecret"}
    assert client.post("/api/auth/login", json={**body, "browserId": "A"}).status_code == 200

    conflict = client.post("/api/auth/login", json={**body, "browserId": "B"})

    assert conflict.status_code == 409
    payload = conflict.json()
    assert payload["success"] is False
    assert payload["code"] == "SESSION_ALREADY_ACTIVE"
    assert set(payload["data"]) == {"deviceInfo", "ipAddress", "startedAt", "lastActivityAt"}
    assert len(_active(sqlite_session, user)) == 1

    ok = client.post("/api/auth/login", json={**body, "browserId": "B", "confirmTakeover": True})

    assert ok.status_code == 200 and ok.json()["data"]["accessToken"]
    assert [s.browser_id for s in _active(sqlite_session, user)] == ["B"]


def test_http_azure_exchange_409_confirmar_y_cancelar(client, sqlite_session, monkeypatch) -> None:
    _params(monkeypatch, SINGLE_SESSION_MODE="ON")
    user = _user(sqlite_session)
    _login(sqlite_session, "browser-A")
    code, verifier, _ = _issue_azure_delivery(sqlite_session, user, "browser-B")

    conflict = client.post(
        "/api/auth/azure/exchange", json={"deliveryCode": code, "codeVerifier": verifier}
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "SESSION_ALREADY_ACTIVE"

    ok = client.post(
        "/api/auth/azure/exchange",
        json={"deliveryCode": code, "codeVerifier": verifier, "confirmTakeover": True},
    )
    assert ok.status_code == 200 and ok.json()["data"]["accessToken"]

    code2, verifier2, _ = _issue_azure_delivery(sqlite_session, user, "browser-C")
    cancelled = client.post(
        "/api/auth/azure/exchange",
        json={"deliveryCode": code2, "codeVerifier": verifier2, "cancel": True},
    )
    assert cancelled.status_code == 200 and cancelled.json()["data"] is None
