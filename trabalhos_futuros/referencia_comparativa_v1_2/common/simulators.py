"""Modelos pequenos e determinísticos usados pelo testbed de referência.

O repositório continua contendo os artefatos P4 originais. Estes modelos não
tentam fingir que um switch foi executado: eles tornam explícitas as regras
que podem ser demonstradas, testadas e posteriormente ligadas a um adaptador
BMv2/P4Runtime. Assim a estatística não depende de ``random.uniform`` solto
nem de resultados que não podem ser auditados.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import deque
from dataclasses import dataclass
from typing import Iterable, Mapping


DOMAIN = b"colorless-ports-testbed-v1"
RADIUS_VLAN_ATTRIBUTES = {
    "Tunnel-Type": "VLAN",
    "Tunnel-Medium-Type": "IEEE-802",
    "Tunnel-Private-Group-ID": "vlan",
}


@dataclass(frozen=True)
class Device:
    """Identidade de um dispositivo de laboratório.

    ``kd`` representa uma chave provisionada por dispositivo. Ela existe
    somente em memória e nunca é serializada nos resultados.
    """

    device_id: str
    device_class: str
    mac: str
    vlan: int
    kd: bytes


def normalize_mac(value: str) -> str:
    """Normaliza um MAC Ethernet antes de usá-lo como contexto de segurança."""

    if not isinstance(value, str):
        raise ValueError("MAC deve ser uma string")
    compact = value.replace(":", "").replace("-", "").lower()
    if len(compact) != 12 or any(char not in "0123456789abcdef" for char in compact):
        raise ValueError(f"MAC inválido: {value}")
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def canonical_identity_message(
    device_id: str,
    source_mac: str,
    client_nonce: bytes,
    server_nonce: bytes,
    session_id: str,
) -> bytes:
    """Monta a transcrição HMAC C3-v1 com o MAC observado no enlace.

    O MAC é codificado nos seis bytes Ethernet, não como texto livre. Ele é
    contexto de sessão e não substitui a prova de posse de Kd.
    """

    normalized_mac = normalize_mac(source_mac)
    return b"|".join(
        (
            device_id.encode("utf-8"),
            bytes.fromhex(normalized_mac.replace(":", "")),
            bytes(client_nonce),
            bytes(server_nonce),
            session_id.encode("utf-8"),
            DOMAIN,
        )
    )


def provision_devices(seed: int) -> dict[str, Device]:
    """Provisiona um conjunto fixo de dispositivos com Kd reproduzível.

    Em uma implantação real, a chamada equivalente deve usar uma fonte de
    entropia segura e um HSM/secret store. A derivação determinística aqui é
    intencional para que cada bloco seja reproduzível sem expor material
    secreto no JSONL.
    """

    profiles = (
        ("pc-01", "pc", "02:00:00:00:00:01", 10),
        ("user-01", "pc", "02:00:00:00:00:02", 20),
        ("iot-01", "iot", "02:00:00:00:00:03", 30),
        ("attacker-01", "attacker", "02:00:00:00:00:99", 666),
    )
    seed_bytes = str(seed).encode("ascii")
    return {
        device_id: Device(
            device_id=device_id,
            device_class=device_class,
            mac=mac,
            vlan=vlan,
            kd=hmac.new(seed_bytes, device_id.encode("utf-8"), hashlib.sha256).digest(),
        )
        for device_id, device_class, mac, vlan in profiles
    }


def bounded_jitter(rng, base_ms: float, relative: float = 0.06) -> float:
    """Aplica variação limitada, suficiente para gerar amostras não idênticas."""

    lower = max(0.001, base_ms * (1.0 - relative))
    upper = base_ms * (1.0 + relative)
    return round(rng.uniform(lower, upper), 4)


class StaticPortPolicy:
    """Política C1: VLAN determinada apenas pela porta do switch."""

    def __init__(self, port_vlan: Mapping[int, int] | None = None) -> None:
        self.port_vlan = dict(port_vlan or {1: 10, 2: 20, 3: 30, 4: 10, 5: 200})

    def evaluate(self, device: Device, port: int) -> dict[str, object]:
        assigned_vlan = self.port_vlan.get(port)
        return {
            "assigned_vlan": assigned_vlan,
            "expected_vlan": device.vlan,
            "correct": assigned_vlan == device.vlan,
            "policy": "static-port-vlan",
        }


class NacPolicy:
    """Política NAC/RADIUS mínima, com PEAP, TLS e MAB observáveis."""

    def __init__(self, devices: Iterable[Device]) -> None:
        self.by_mac = {device.mac.lower(): device for device in devices}
        self.sessions: dict[str, dict[str, object]] = {}
        self._counter = 0

    def _session_id(self, device_id: str, port: int, variant: str) -> str:
        self._counter += 1
        return f"nac-{self._counter:04d}-{device_id}-{port}-{variant}"

    def authenticate(
        self,
        device: Device,
        variant: str,
        port: int,
        *,
        valid_credentials: bool = True,
        mac: str | None = None,
    ) -> dict[str, object]:
        """Executa a decisão NAC e devolve somente dados auditáveis.

        MAB é deliberadamente modelado por MAC. Isso torna o caso de clone
        demonstrável: um atacante que apresenta o MAC de um dispositivo
        autorizado é aceito pelo baseline, caracterizando falsa aceitação.
        """

        presented_mac = (mac or device.mac).lower()
        is_mab = variant == "mab"
        matched = self.by_mac.get(presented_mac)
        if is_mab:
            authorized = matched is not None
            assigned_vlan = matched.vlan if matched else None
            identity_device_id = matched.device_id if matched else None
            reason = None if authorized else "mab_mac_not_registered"
            radius_requests = 2
            auth_messages = 3
        else:
            authorized = bool(valid_credentials)
            assigned_vlan = device.vlan if authorized else None
            identity_device_id = device.device_id if authorized else None
            reason = None if authorized else "invalid_credentials"
            radius_requests = 1
            auth_messages = {"peap": 5, "tls-full": 7, "tls-resume": 4}.get(variant, 5)

        session_id = self._session_id(device.device_id, port, variant)
        if authorized:
            self.sessions[session_id] = {
                "device_id": identity_device_id,
                "presented_mac": presented_mac,
                "port": port,
                "vlan": assigned_vlan,
                "variant": variant,
            }
        return {
            "authorized": authorized,
            "session_id": session_id if authorized else None,
            "assigned_vlan": assigned_vlan,
            "identity_device_id": identity_device_id,
            "radius_attributes": (
                {
                    **RADIUS_VLAN_ATTRIBUTES,
                    "Tunnel-Private-Group-ID": str(assigned_vlan),
                }
                if authorized
                else {}
            ),
            "radius_requests": radius_requests,
            "auth_messages": auth_messages,
            "control_bytes": 384 + 32 * auth_messages,
            "failure_reason": reason,
            "presented_mac": presented_mac,
        }

    def disconnect(self, port: int, mac: str | None = None) -> int:
        """Remove sessões de uma porta, opcionalmente filtrando pelo MAC."""

        normalized = mac.lower() if mac else None
        removed = 0
        for session_id, session in list(self.sessions.items()):
            if session["port"] != port:
                continue
            if normalized is not None and session["presented_mac"] != normalized:
                continue
            del self.sessions[session_id]
            removed += 1
        return removed

    def coa_quarantine(self, session_id: str) -> dict[str, object]:
        """Representa uma mudança de autorização para VLAN de quarentena."""

        session = self.sessions.get(session_id)
        if session is None:
            return {"authorized": False, "failure_reason": "unknown_session"}
        session["vlan"] = 999
        return {
            "authorized": True,
            "assigned_vlan": 999,
            "radius_attributes": {
                **RADIUS_VLAN_ATTRIBUTES,
                "Tunnel-Private-Group-ID": "999",
            },
        }


class SlidingWindowLimiter:
    """Rate limiter de janela deslizante para misses de autenticação."""

    def __init__(self, limit: int = 8, window_ns: int = 1_000_000_000) -> None:
        self.limit = limit
        self.window_ns = window_ns
        self.attempts: deque[int] = deque()

    def allow(self, now_ns: int) -> bool:
        while self.attempts and self.attempts[0] <= now_ns - self.window_ns:
            self.attempts.popleft()
        if len(self.attempts) >= self.limit:
            return False
        self.attempts.append(now_ns)
        return True


class SecureIdentityEngine:
    """Referência C3-v1: challenge-response e sessão ligada à porta.

    A chave lógica da sessão é exatamente (ingress_port, source_mac,
    device_id, session_id). O source MAC canônico também integra a transcrição
    HMAC. O caminho rápido só aceita essa tupla e a sessão expirada ou removida
    por link-down deixa de ser válida.
    """

    def __init__(
        self,
        devices: Mapping[str, Device],
        *,
        challenge_ttl_ns: int = 2_000_000_000,
        session_ttl_ns: int = 1_800_000_000_000_000,
        max_cached_challenges: int = 64,
        nonce_factory=None,
    ) -> None:
        self.devices = dict(devices)
        self.challenge_ttl_ns = challenge_ttl_ns
        self.session_ttl_ns = session_ttl_ns
        self.max_cached_challenges = max_cached_challenges
        self.challenges: dict[str, dict[str, object]] = {}
        self.sessions: dict[tuple[int, str, str, str], dict[str, object]] = {}
        self._counter = 0
        self._nonce_factory = nonce_factory
        self._limiter = SlidingWindowLimiter()

    def _nonce(self, label: str) -> bytes:
        self._counter += 1
        if self._nonce_factory is not None:
            return bytes(self._nonce_factory(label, self._counter))[:16]
        return secrets.token_bytes(16)

    @staticmethod
    def canonical_message(
        device_id: str,
        source_mac: str,
        client_nonce: bytes,
        server_nonce: bytes,
        session_id: str,
    ) -> bytes:
        return canonical_identity_message(
            device_id,
            source_mac,
            client_nonce,
            server_nonce,
            session_id,
        )

    def request(
        self,
        device_id: str,
        port: int,
        now_ns: int,
        *,
        source_mac: str,
        client_nonce: bytes | None = None,
    ) -> dict[str, object]:
        # Cache anti-replay bounded: desafios usados/expirados não ocupam o
        # controlador indefinidamente durante um miss-flood.
        for old_id, old in list(self.challenges.items()):
            if bool(old["used"]) or now_ns > int(old["expires_ns"]):
                del self.challenges[old_id]
        while len(self.challenges) >= self.max_cached_challenges:
            oldest_id = next(iter(self.challenges))
            del self.challenges[oldest_id]
        device = self.devices.get(device_id)
        if device is None:
            return {"accepted": False, "failure_reason": "unknown_device"}
        try:
            normalized_source_mac = normalize_mac(source_mac)
        except ValueError:
            return {"accepted": False, "failure_reason": "invalid_source_mac"}
        client = bytes(client_nonce) if client_nonce is not None else self._nonce("client")
        server = self._nonce("server")
        challenge_id = f"ch-{self._counter:04d}-{device_id}-{port}"
        # 128 bits não sequenciais, como especificado para C3-v1.
        session_id = hashlib.sha256(server + client + device_id.encode()).hexdigest()[:32]
        challenge = {
            "challenge_id": challenge_id,
            "device_id": device_id,
            "port": port,
            "source_mac": normalized_source_mac,
            "client_nonce": client,
            "server_nonce": server,
            "session_id": session_id,
            "issued_ns": now_ns,
            "expires_ns": now_ns + self.challenge_ttl_ns,
            "used": False,
        }
        self.challenges[challenge_id] = challenge
        return {"accepted": True, **challenge}

    def proof_for(self, challenge: Mapping[str, object]) -> bytes:
        device = self.devices[str(challenge["device_id"])]
        message = self.canonical_message(
            str(challenge["device_id"]),
            str(challenge["source_mac"]),
            bytes(challenge["client_nonce"]),
            bytes(challenge["server_nonce"]),
            str(challenge["session_id"]),
        )
        return hmac.new(device.kd, message, hashlib.sha256).digest()

    def prove(
        self,
        challenge_id: str,
        proof: bytes,
        now_ns: int,
        *,
        device_id: str | None = None,
        port: int | None = None,
        source_mac: str | None = None,
    ) -> dict[str, object]:
        challenge = self.challenges.get(challenge_id)
        if challenge is None:
            return {"accepted": False, "failure_reason": "unknown_challenge"}
        if challenge["used"]:
            return {"accepted": False, "failure_reason": "challenge_replay"}
        if now_ns > int(challenge["expires_ns"]):
            return {"accepted": False, "failure_reason": "challenge_expired"}
        if device_id is not None and device_id != challenge["device_id"]:
            return {"accepted": False, "failure_reason": "device_binding_mismatch"}
        if port is not None and port != challenge["port"]:
            return {"accepted": False, "failure_reason": "port_binding_mismatch"}
        if source_mac is None:
            return {"accepted": False, "failure_reason": "source_mac_required"}
        try:
            normalized_source_mac = normalize_mac(source_mac)
        except ValueError:
            return {"accepted": False, "failure_reason": "invalid_source_mac"}
        if normalized_source_mac != challenge["source_mac"]:
            return {"accepted": False, "failure_reason": "source_mac_binding_mismatch"}
        expected = self.proof_for(challenge)
        challenge["used"] = True
        if not hmac.compare_digest(bytes(proof), expected):
            return {"accepted": False, "failure_reason": "invalid_proof"}

        device_key = str(challenge["device_id"])
        for key in list(self.sessions):
            if key[2] == device_key:
                del self.sessions[key]
        key = (
            int(challenge["port"]),
            normalized_source_mac,
            device_key,
            str(challenge["session_id"]),
        )
        self.sessions[key] = {
            "created_ns": now_ns,
            "expires_ns": now_ns + self.session_ttl_ns,
            "device_id": device_key,
            "port": int(challenge["port"]),
            "source_mac": normalized_source_mac,
            "session_id": str(challenge["session_id"]),
        }
        return {
            "accepted": True,
            "session_id": str(challenge["session_id"]),
            "port": int(challenge["port"]),
            "device_id": device_key,
            "source_mac": normalized_source_mac,
            "failure_reason": None,
        }

    def fast_path(
        self,
        port: int,
        device_id: str,
        session_id: str,
        now_ns: int,
        *,
        source_mac: str | None = None,
    ) -> dict[str, object]:
        if source_mac is None:
            return {"accepted": False, "failure_reason": "source_mac_required"}
        try:
            normalized_source_mac = normalize_mac(source_mac)
        except ValueError:
            return {"accepted": False, "failure_reason": "invalid_source_mac"}
        key = (port, normalized_source_mac, device_id, session_id)
        session = self.sessions.get(key)
        if session is None:
            matching_session = any(
                candidate[0] == port
                and candidate[2] == device_id
                and candidate[3] == session_id
                for candidate in self.sessions
            )
            return {
                "accepted": False,
                "failure_reason": (
                    "source_mac_session_mismatch" if matching_session else "session_not_found"
                ),
            }
        if now_ns > int(session["expires_ns"]):
            del self.sessions[key]
            return {"accepted": False, "failure_reason": "session_expired"}
        return {
            "accepted": True,
            "source_mac": normalized_source_mac,
            "failure_reason": None,
        }

    def link_down(self, port: int) -> int:
        removed = 0
        for key in list(self.sessions):
            if key[0] == port:
                del self.sessions[key]
                removed += 1
        return removed

    def issue_v0_token(self, device: Device, epoch: int) -> str:
        message = b"|".join((device.device_id.encode(), device.mac.encode(), str(epoch).encode()))
        token = hmac.new(device.kd, message, hashlib.sha256).hexdigest()[:32]
        self._v0_token = getattr(self, "_v0_token", {})
        self._v0_token[(token, epoch)] = device.device_id
        return token

    def accept_v0(self, token: str, epoch: int, port: int) -> dict[str, object]:
        table = getattr(self, "_v0_token", {})
        device_id = table.get((token, epoch))
        if device_id is None:
            return {"accepted": False, "failure_reason": "invalid_token"}
        # C3-v0 não inclui nonce, sessão ou porta na chave: replay é aceito.
        return {
            "accepted": True,
            "device_id": device_id,
            "port": port,
            "failure_reason": None,
        }

    def miss_flood(self, attempts: int, start_ns: int, spacing_ns: int = 1_000_000) -> dict[str, object]:
        accepted = 0
        rejected = 0
        for index in range(attempts):
            if self._limiter.allow(start_ns + index * spacing_ns):
                accepted += 1
            else:
                rejected += 1
        return {
            "attempts": attempts,
            "accepted": accepted,
            "rate_limited": rejected,
            "available": rejected > 0 and accepted <= self._limiter.limit,
        }
