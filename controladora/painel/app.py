"""API FastAPI e entrega da SPA da controladora."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from controladora.inventario import InventoryError

from .security import (
    SESSION_COOKIE,
    LoginRateLimiter,
    RequestRateLimiter,
    SessionManager,
    security_settings_from_environment,
)
from .service import ControllerService, ControllerSettings


LOGGER = logging.getLogger("controladora.painel")
PACKAGE_ROOT = Path(__file__).resolve().parent
STATIC_ROOT = PACKAGE_ROOT / "static"
TEMPLATE_ROOT = PACKAGE_ROOT / "templates"


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=512)


class EnrollmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_class: str = Field(min_length=1, max_length=80)
    vlan: int = Field(ge=1, le=4094)
    source_mac: str = Field(min_length=11, max_length=32)
    dhcp_fingerprint: str = Field(min_length=1, max_length=500)
    manufacturer: str = Field(min_length=1, max_length=160)
    traffic_profile: str = Field(min_length=1, max_length=160)


class ObservationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(ge=1, le=510)
    source_mac: str = Field(min_length=11, max_length=32)
    dhcp_fingerprint: str = Field(min_length=1, max_length=500)
    manufacturer: str = Field(min_length=1, max_length=160)
    traffic_profile: str = Field(min_length=1, max_length=160)


class PendingApprovalRequest(BaseModel):
    """Decisão humana que transforma uma observação em ativo aprovado."""

    model_config = ConfigDict(extra="forbid")
    device_class: str = Field(min_length=1, max_length=80)
    vlan: int = Field(ge=1, le=4094)


class SimulatorMoveRequest(BaseModel):
    """Solicitação de mudança física no switch virtual."""

    model_config = ConfigDict(extra="forbid")
    source_port: int = Field(ge=1, le=510)
    target_port: int = Field(ge=1, le=510)


class LinkDownRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(ge=1, le=510)


class ProfileStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str = Field(pattern="^(approved|suspended|revoked)$")


def _request_client(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def _security_headers(response: Response) -> None:
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'self'; connect-src 'self'; font-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; "
        "object-src 'none'; script-src 'self'; style-src 'self'"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
    response.headers["Cache-Control"] = "no-store"
    if "server" in response.headers:
        del response.headers["server"]


def create_app(
    settings: ControllerSettings | None = None,
    *,
    session_manager: SessionManager | None = None,
    trusted_hosts: list[str] | None = None,
) -> FastAPI:
    """Cria a aplicação sem acoplar as rotas ao processo CLI.

    ``session_manager`` é injetável para testes; em execução normal as
    credenciais são lidas exclusivamente de variáveis de ambiente.
    """

    service = ControllerService(settings or ControllerSettings())
    sessions = session_manager or SessionManager(security_settings_from_environment())
    login_limiter = LoginRateLimiter()
    api_limiter = RequestRateLimiter()
    templates = Jinja2Templates(directory=str(TEMPLATE_ROOT))
    app = FastAPI(
        title="Controladora de Segmentação VLAN por Identidade Observada",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.controller_service = service
    app.state.session_manager = sessions
    app.mount("/static", StaticFiles(directory=str(STATIC_ROOT)), name="static")
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=trusted_hosts or ["127.0.0.1", "localhost", "testserver"],
    )

    @app.middleware("http")
    async def secure_response(request: Request, call_next):  # type: ignore[no-untyped-def]
        request_id = secrets.token_hex(8)
        if request.url.path.startswith("/api/") and request.url.path != "/api/session":
            if not api_limiter.allow(_request_client(request)):
                response = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"error": "rate_limited", "message": "muitas requisições; aguarde um instante"},
                )
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        _security_headers(response)
        if sessions.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response

    @app.exception_handler(InventoryError)
    async def store_error(_: Request, exc: InventoryError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": "inventory_error", "message": str(exc)})

    @app.exception_handler(ValueError)
    async def value_error(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": "invalid_request", "message": str(exc)})

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"error": "validation_error", "message": "Revise os campos informados."})

    def require_operator(request: Request) -> dict[str, object]:
        return sessions.require_session(request)

    def require_operator_write(request: Request) -> dict[str, object]:
        return sessions.require_session(request, csrf=True)

    @app.get("/healthz", response_class=JSONResponse)
    def healthz() -> dict[str, object]:
        return {"status": "ok", "service": "identity-vlan-controller-web"}

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        if not sessions.password_protection_enabled:
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        if sessions.verify(request.cookies.get(SESSION_COOKIE)) is not None:
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(request, "login.html", {})

    @app.get("/", response_class=HTMLResponse)
    def dashboard_page(request: Request) -> Response:
        try:
            payload = sessions.require_session(request)
        except HTTPException:
            if sessions.password_protection_enabled:
                return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
            raise
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "auth_required": sessions.password_protection_enabled,
                "csrf_token": str(payload.get("csrf", "")),
                "project_title": "Segmentação de VLANs por Identidade Observada em P4",
                "connected": service.connected,
            },
        )

    @app.get("/switch-simulator", response_class=HTMLResponse)
    def switch_simulator_page(request: Request) -> Response:
        """Interface didática que emite eventos físicos para a mesma API."""

        try:
            payload = sessions.require_session(request)
        except HTTPException:
            if sessions.password_protection_enabled:
                return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
            raise
        if service.connected:
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(
            request,
            "switch.html",
            {
                "auth_required": sessions.password_protection_enabled,
                "csrf_token": str(payload.get("csrf", "")),
                "project_title": "Simulador físico · Segmentação de VLANs por Identidade Observada em P4",
            },
        )

    @app.post("/api/session", response_class=JSONResponse)
    def login(request: Request, payload: LoginRequest) -> Response:
        if not sessions.password_protection_enabled:
            return JSONResponse({"authenticated": True, "mode": "local_loopback"})
        client = _request_client(request)
        if not login_limiter.allowed(client):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="aguarde antes de tentar novamente")
        if not sessions.password_matches(payload.password):
            login_limiter.record_failure(client)
            LOGGER.warning("falha de autenticação no painel: client=%s", client)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="credencial de operador inválida")
        login_limiter.clear(client)
        token, csrf_token = sessions.create()
        response = JSONResponse({"authenticated": True, "csrf_token": csrf_token})
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=sessions.session_ttl_seconds,
            httponly=True,
            samesite="strict",
            secure=sessions.secure_cookies,
            path="/",
        )
        LOGGER.info("sessão de operador criada: client=%s", client)
        return response

    @app.delete("/api/session", response_class=JSONResponse)
    def logout(request: Request, _: dict[str, object] = Depends(require_operator_write)) -> Response:
        response = JSONResponse({"authenticated": False})
        response.delete_cookie(SESSION_COOKIE, path="/")
        LOGGER.info("sessão de operador encerrada: client=%s", _request_client(request))
        return response

    @app.get("/api/session", response_class=JSONResponse)
    def session_state(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return {
            "authenticated": True,
            "mode": "password" if sessions.password_protection_enabled else "local_loopback",
            "csrf_required": sessions.password_protection_enabled,
        }

    @app.get("/api/dashboard", response_class=JSONResponse)
    def dashboard(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.dashboard()

    @app.get("/api/inventory", response_class=JSONResponse)
    def inventory(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.inventory()

    @app.get("/api/leases", response_class=JSONResponse)
    def leases(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.leases()

    @app.get("/api/events", response_class=JSONResponse)
    def events(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.events()

    @app.get("/api/pending-observations", response_class=JSONResponse)
    def pending_observations(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.pending_observations()

    @app.get("/api/simulator/switch", response_class=JSONResponse)
    def simulator_state(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.simulator_state()

    @app.get("/api/p4-policy", response_class=JSONResponse)
    def p4_policy(_: dict[str, object] = Depends(require_operator)) -> dict[str, object]:
        return service.p4_policy()

    @app.post("/api/inventory", status_code=status.HTTP_201_CREATED, response_class=JSONResponse)
    def enroll(
        payload: EnrollmentRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.enroll(**payload.model_dump())
        LOGGER.info("ativo aprovado pelo painel: client=%s vlan=%s", _request_client(request), result["vlan"])
        return result

    @app.patch("/api/inventory/{fingerprint_tag:path}", response_class=JSONResponse)
    def change_status(
        fingerprint_tag: str,
        payload: ProfileStatusRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.set_profile_status(fingerprint_tag, payload.status)
        LOGGER.info("status de ativo alterado pelo painel: client=%s status=%s", _request_client(request), result["status"])
        return result

    @app.post("/api/observations", response_class=JSONResponse)
    def observe(
        payload: ObservationRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.observe(**payload.model_dump())
        LOGGER.info("observação processada pelo painel: client=%s port=%s accepted=%s", _request_client(request), payload.port, result["accepted"])
        return result

    @app.post("/api/simulator/connect", response_class=JSONResponse)
    def simulator_connect(
        payload: ObservationRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.simulator_connect(**payload.model_dump())
        LOGGER.info(
            "conexão simulada: client=%s port=%s accepted=%s",
            _request_client(request),
            payload.port,
            result["accepted"],
        )
        return result

    @app.post("/api/simulator/move", response_class=JSONResponse)
    def simulator_move(
        payload: SimulatorMoveRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.simulator_move(**payload.model_dump())
        LOGGER.info(
            "movimentação simulada: client=%s origem=p%s destino=p%s",
            _request_client(request),
            payload.source_port,
            payload.target_port,
        )
        return result

    @app.post("/api/simulator/ports/{port}/disconnect", response_class=JSONResponse)
    def simulator_disconnect(
        port: int,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.simulator_disconnect(port=port)
        LOGGER.info("desconexão simulada: client=%s port=p%s", _request_client(request), port)
        return result

    @app.post("/api/pending-observations/{pending_observation_id}/approve", response_class=JSONResponse)
    def approve_pending_observation(
        pending_observation_id: str,
        payload: PendingApprovalRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.approve_pending_observation(
            pending_observation_id,
            device_class=payload.device_class,
            vlan=payload.vlan,
        )
        LOGGER.info(
            "observação pendente aprovada pelo painel: client=%s vlan=%s",
            _request_client(request),
            result["assigned_vlan"],
        )
        return result

    @app.post("/api/link-down", response_class=JSONResponse)
    def link_down(
        payload: LinkDownRequest,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.link_down(payload.port)
        LOGGER.info("link-down processado pelo painel: client=%s port=%s", _request_client(request), payload.port)
        return result

    @app.post("/api/leases/{fingerprint_tag}/approve", response_class=JSONResponse)
    def approve_port(
        fingerprint_tag: str,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        try:
            result = service.approve_port(fingerprint_tag)
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        LOGGER.info("acesso completo liberado pelo painel: client=%s", _request_client(request))
        return result

    @app.post("/api/conflicts/{conflict_id}/resolve", response_class=JSONResponse)
    def resolve_conflict(
        conflict_id: str,
        request: Request,
        _: dict[str, object] = Depends(require_operator_write),
    ) -> dict[str, object]:
        result = service.resolve_conflict(conflict_id)
        if not result.get("resolved"):
            raise HTTPException(status_code=404, detail="conflito não encontrado")
        LOGGER.info("conflito resolvido pelo painel: client=%s", _request_client(request))
        return result

    return app


def app_from_environment() -> FastAPI:
    """Factory ASGI para ``uvicorn --factory controladora.painel.app:app_from_environment``."""

    bootstrap_demo = os.environ.get("PAINEL_DEMO", "").strip().casefold() in {"1", "true", "yes"}
    settings = ControllerSettings(bootstrap_demo_inventory=bootstrap_demo)
    return create_app(settings)
