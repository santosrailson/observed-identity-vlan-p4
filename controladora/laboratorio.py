"""Catálogo sintético e determinístico do laboratório.

Ele não contém credencial de dispositivo: os objetos representam somente sinais
que a controladora pode observar ou manter no seu inventário.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LabDevice:
    """Ativo de laboratório para os experimentos."""

    device_id: str
    device_class: str
    mac: str
    vlan: int


def provision_lab_devices(seed: int = 20260909) -> dict[str, LabDevice]:
    """Retorna ativos estáveis para ensaios reproduzíveis.

    ``seed`` é preservada na assinatura e no manifesto da coleta, embora o
    inventário-base seja fixo. A variabilidade estatística vem exclusivamente
    da ordem bloqueada e do jitter limitado dos tempos de referência.
    """

    del seed
    profiles = (
        ("pc-01", "pc", "02:00:00:00:00:01", 10),
        ("iot-01", "iot", "02:00:00:00:00:03", 30),
        ("attacker-01", "attacker", "02:00:00:00:00:99", 666),
    )
    return {
        device_id: LabDevice(
            device_id=device_id,
            device_class=device_class,
            mac=mac,
            vlan=vlan,
        )
        for device_id, device_class, mac, vlan in profiles
    }
