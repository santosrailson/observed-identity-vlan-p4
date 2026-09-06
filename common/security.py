"""Smoke tests A1–A11 do modelo de ameaça do SDD 1.2."""

from __future__ import annotations

from dataclasses import dataclass

from .simulators import NacPolicy, SecureIdentityEngine, provision_devices


@dataclass(frozen=True)
class SecurityCheck:
    case: str
    attack: str
    expected: str
    observed: str
    passed: bool
    details: dict[str, object]

    def as_dict(self) -> dict[str, object]:
        return {
            "case": self.case,
            "attack": self.attack,
            "expected": self.expected,
            "observed": self.observed,
            "passed": self.passed,
            "details": self.details,
        }


def _engine() -> tuple[dict, SecureIdentityEngine]:
    devices = provision_devices(404)
    return devices, SecureIdentityEngine(devices)


def run_security_smoke() -> list[SecurityCheck]:
    """Executa casos independentes, sem tocar nos resultados da matriz."""

    checks: list[SecurityCheck] = []
    devices, engine = _engine()
    device = devices["pc-01"]

    challenge = engine.request(device.device_id, 1, 1_000, source_mac=device.mac, client_nonce=b"a" * 16)
    random_proof = b"\x00" * 32
    random_result = engine.prove(
        challenge["challenge_id"],
        random_proof,
        2_000,
        device_id=device.device_id,
        port=1,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A1", "proof aleatório", "rejeitar", str(random_result["failure_reason"]), not random_result["accepted"], random_result))

    altered = engine.request(device.device_id, 1, 3_000, source_mac=device.mac, client_nonce=b"b" * 16)
    altered_proof = bytearray(engine.proof_for(altered))
    altered_proof[0] ^= 1
    altered_result = engine.prove(
        altered["challenge_id"],
        bytes(altered_proof),
        4_000,
        device_id=device.device_id,
        port=1,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A2", "alteração de um bit", "rejeitar", str(altered_result["failure_reason"]), not altered_result["accepted"], altered_result))

    v0_token = engine.issue_v0_token(device, 1)
    v0_first = engine.accept_v0(v0_token, 1, 1)
    v0_replay = engine.accept_v0(v0_token, 1, 2)
    checks.append(SecurityCheck("A3", "replay C3-v0 no mesmo epoch", "demonstrar aceitação", "aceito" if v0_replay["accepted"] else "rejeitado", bool(v0_first["accepted"] and v0_replay["accepted"]), {"first": v0_first, "replay": v0_replay}))

    a4 = engine.request(device.device_id, 1, 5_000, source_mac=device.mac, client_nonce=b"c" * 16)
    a4_proof = engine.proof_for(a4)
    a4_first = engine.prove(
        a4["challenge_id"],
        a4_proof,
        6_000,
        device_id=device.device_id,
        port=1,
        source_mac=device.mac,
    )
    a4_result = engine.fast_path(
        2,
        device.device_id,
        str(a4_first.get("session_id")),
        7_000,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A4", "replay C3-v1 em outra porta", "rejeitar", str(a4_result["failure_reason"]), not a4_result["accepted"], a4_result))

    a5 = engine.request(device.device_id, 3, 7_000, source_mac=device.mac, client_nonce=b"d" * 16)
    a5_proof = engine.proof_for(a5)
    a5_first = engine.prove(
        a5["challenge_id"],
        a5_proof,
        8_000,
        device_id=device.device_id,
        port=3,
        source_mac=device.mac,
    )
    revoked = engine.link_down(3)
    a5_fast = engine.fast_path(
        3,
        device.device_id,
        str(a5_first.get("session_id")),
        9_000,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A5", "replay após link-down", "rejeitar", str(a5_fast["failure_reason"]), bool(a5_first["accepted"] and not a5_fast["accepted"]), {"revoked": revoked, "fast_path": a5_fast}))

    a6 = engine.request(device.device_id, 1, 10_000, source_mac=device.mac, client_nonce=b"e" * 16)
    a6_proof = engine.proof_for(a6)
    a6_result = engine.prove(
        a6["challenge_id"],
        a6_proof,
        11_000,
        device_id="attacker-01",
        port=1,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A6", "proof válido com device_id alterado", "rejeitar", str(a6_result["failure_reason"]), not a6_result["accepted"], a6_result))

    nac = NacPolicy(devices.values())
    clone = nac.authenticate(devices["attacker-01"], "mab", 2, mac=device.mac)
    checks.append(SecurityCheck("A7", "MAC clonado no MAB", "aceitação possível", "aceito" if clone["authorized"] else "rejeitado", bool(clone["authorized"]), {"false_acceptance": True, "decision": clone}))

    a8_one = engine.request(device.device_id, 1, 12_000, source_mac=device.mac, client_nonce=b"f" * 16)
    a8_one_result = engine.prove(
        a8_one["challenge_id"],
        engine.proof_for(a8_one),
        13_000,
        device_id=device.device_id,
        port=1,
        source_mac=device.mac,
    )
    a8_two = engine.request(device.device_id, 2, 14_000, source_mac=device.mac, client_nonce=b"g" * 16)
    a8_two_result = engine.prove(
        a8_two["challenge_id"],
        engine.proof_for(a8_two),
        15_000,
        device_id=device.device_id,
        port=2,
        source_mac=device.mac,
    )
    old_path = engine.fast_path(
        1,
        device.device_id,
        str(a8_one_result.get("session_id")),
        16_000,
        source_mac=device.mac,
    )
    new_path = engine.fast_path(
        2,
        device.device_id,
        str(a8_two_result.get("session_id")),
        16_000,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A8", "duas portas simultâneas", "anular sessão antiga", "sessão antiga anulada", bool(a8_two_result["accepted"] and not old_path["accepted"] and new_path["accepted"]), {"old": old_path, "new": new_path}))

    a9 = engine.miss_flood(100, 17_000)
    checks.append(SecurityCheck("A9", "flood de identidades desconhecidas", "manter disponibilidade", "rate-limit ativo" if a9["available"] else "indisponível", bool(a9["available"]), a9))

    a10 = engine.request(device.device_id, 4, 18_000, source_mac=device.mac, client_nonce=b"h" * 16)
    a10_result = engine.prove(
        a10["challenge_id"],
        engine.proof_for(a10),
        19_000,
        device_id=device.device_id,
        port=4,
        source_mac=device.mac,
    )
    removed = engine.link_down(4)
    a10_after = engine.fast_path(
        4,
        device.device_id,
        str(a10_result.get("session_id")),
        20_000,
        source_mac=device.mac,
    )
    checks.append(SecurityCheck("A10", "revogação", "bloquear dentro da janela", "bloqueado", bool(a10_result["accepted"] and removed == 1 and not a10_after["accepted"]), {"removed": removed, "after": a10_after}))

    a11 = engine.request(device.device_id, 1, 21_000, source_mac=device.mac, client_nonce=b"i" * 16)
    a11_first = engine.prove(
        a11["challenge_id"],
        engine.proof_for(a11),
        22_000,
        device_id=device.device_id,
        port=1,
        source_mac=device.mac,
    )
    attacker = devices["attacker-01"]
    a11_different_mac = engine.fast_path(
        1,
        device.device_id,
        str(a11_first.get("session_id")),
        23_000,
        source_mac=attacker.mac,
    )
    a11_spoofed_mac = engine.fast_path(
        1,
        device.device_id,
        str(a11_first.get("session_id")),
        24_000,
        source_mac=device.mac,
    )
    checks.append(
        SecurityCheck(
            "A11",
            "cópia de sessão na mesma porta com MAC divergente",
            "rejeitar",
            str(a11_different_mac["failure_reason"]),
            bool(a11_first["accepted"] and not a11_different_mac["accepted"]),
            {
                "different_mac": a11_different_mac,
                "spoofed_mac_residual": a11_spoofed_mac,
                "scope": "MAC falsificado no mesmo domínio Ethernet continua indistinguível no fast path",
            },
        )
    )
    return checks
