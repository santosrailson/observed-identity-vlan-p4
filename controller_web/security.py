"""Autenticação local e proteções HTTP do painel administrativo.

O modo sem senha é deliberadamente limitado à ligação de loopback. Para uma
implantação exposta na rede, use senha no ambiente, TLS no proxy reverso e um
provedor corporativo de identidade antes de liberar o painel a operadores.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque

from fastapi import HTTPException, Request, status


SESSION_COOKIE = "controller_session"
CSRF_HEADER = "x-csrf-token"


def _b64_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


@dataclass(frozen=True)
class SecuritySettings:
    admin_password: str | None = None
    session_secret: str | None = None
    secure_cookies: bool = False
    session_ttl_seconds: int = 28_800


class SessionManager:
    """Cookie assinado com HMAC; nenhuma credencial é guardada no browser."""

    def __init__(self, settings: SecuritySettings) -> None:
        if settings.session_ttl_seconds <= 0:
            raise ValueError("session_ttl_seconds deve ser positivo")
        raw_secret = settings.session_secret or secrets.token_urlsafe(48)
        if len(raw_secret) < 32:
            raise ValueError("session_secret deve conter ao menos 32 caracteres")
        self._secret = raw_secret.encode("utf-8")
        self.admin_password = settings.admin_password
        self.secure_cookies = bool(settings.secure_cookies)
        self.session_ttl_seconds = int(settings.session_ttl_seconds)

    @property
    def password_protection_enabled(self) -> bool:
        return bool(self.admin_password)

    def create(self) -> tuple[str, str]:
        now = int(time.time())
        csrf = secrets.token_urlsafe(24)
        payload = {"sub": "operator", "iat": now, "exp": now + self.session_ttl_seconds, "csrf": csrf}
        encoded = _b64_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signature = _b64_encode(hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest())
        return f"{encoded}.{signature}", csrf

    def verify(self, token: str | None) -> dict[str, object] | None:
        if not token or "." not in token:
            return None
        encoded, signature = token.rsplit(".", 1)
        expected = _b64_encode(hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None
        try:
            payload = json.loads(_b64_decode(encoded))
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if not isinstance(payload, dict) or payload.get("sub") != "operator":
            return None
        if not isinstance(payload.get("exp"), int) or int(payload["exp"]) < int(time.time()):
            return None
        if not isinstance(payload.get("csrf"), str):
            return None
        return payload

    def require_session(self, request: Request, *, csrf: bool = False) -> dict[str, object]:
        if not self.password_protection_enabled:
            return {"sub": "local-operator", "csrf": "local"}
        payload = self.verify(request.cookies.get(SESSION_COOKIE))
        if payload is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="sessão de operador necessária")
        if csrf:
            supplied = request.headers.get(CSRF_HEADER, "")
            if not hmac.compare_digest(supplied, str(payload["csrf"])):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="validação CSRF recusada")
        return payload

    def password_matches(self, candidate: str) -> bool:
        return bool(self.admin_password) and hmac.compare_digest(candidate, self.admin_password)


class LoginRateLimiter:
    """Pequeno limitador em memória para tentativas de login da interface local."""

    def __init__(self, *, attempts: int = 5, window_seconds: int = 60) -> None:
        self.attempts = attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, client_id: str, now: float) -> Deque[float]:
        records = self._failures[client_id]
        while records and now - records[0] > self.window_seconds:
            records.popleft()
        return records

    def allowed(self, client_id: str) -> bool:
        with self._lock:
            return len(self._prune(client_id, time.monotonic())) < self.attempts

    def record_failure(self, client_id: str) -> None:
        with self._lock:
            self._prune(client_id, time.monotonic()).append(time.monotonic())

    def clear(self, client_id: str) -> None:
        with self._lock:
            self._failures.pop(client_id, None)


class RequestRateLimiter:
    """Janela deslizante simples para a API do painel de controlador único."""

    def __init__(self, *, requests: int = 180, window_seconds: int = 60) -> None:
        self.requests = requests
        self.window_seconds = window_seconds
        self._requests: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_id: str) -> bool:
        now = time.monotonic()
        with self._lock:
            records = self._requests[client_id]
            while records and now - records[0] > self.window_seconds:
                records.popleft()
            if len(records) >= self.requests:
                return False
            records.append(now)
            return True


def security_settings_from_environment(
    *,
    password_environment: str = "C3_WEB_ADMIN_PASSWORD",
    session_secret_environment: str = "C3_WEB_SESSION_SECRET",
    secure_cookies: bool = False,
) -> SecuritySettings:
    password = os.environ.get(password_environment, "").strip() or None
    secret = os.environ.get(session_secret_environment, "").strip() or None
    return SecuritySettings(admin_password=password, session_secret=secret, secure_cookies=secure_cookies)
