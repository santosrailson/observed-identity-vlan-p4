#!/usr/bin/env python3
"""Modelo de eventos do motor de identidade (casos E01 a E12).

Cada bloco executa os 12 casos em ordem aleatória, cada um com um motor
novo e relógio virtual. O motor é determinístico: os blocos verificam se a
decisão se mantém em qualquer ordem e não produzem uma distribuição de tempos.
"""

from __future__ import annotations

import argparse
import random
import sys
from functools import partial
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.registros import RESULTS, write_csv  # noqa: E402
from controladora.laboratorio import provision_lab_devices  # noqa: E402
from controladora.motor import (  # noqa: E402
    FingerprintObservation,
    ObservedIdentityEngine,
    lab_fingerprint_tag,
    observation_for,
    profiles_from_devices,
)

SEED = 20260909
OLD_PORT, NEW_PORT = 1, 4
SECOND = 1_000_000_000
HOUR = 3600 * SECOND
DAY = 24 * HOUR
FIELDS = ("bloco", "ordem", "caso", "decisao", "motivo", "vlan", "portas_autorizadas", "acesso", "historico", "falsa_aceitacao")


def new_engine() -> ObservedIdentityEngine:
    return ObservedIdentityEngine(profiles_from_devices(provision_lab_devices().values()))


def approved_observation(engine: ObservedIdentityEngine) -> FingerprintObservation:
    return observation_for(engine.profile(lab_fingerprint_tag("pc-01")))


def _reentry(engine: ObservedIdentityEngine) -> dict[str, object]:
    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND)
    engine.link_down(OLD_PORT, 2 * SECOND)
    return engine.observe(observation, NEW_PORT, 3 * SECOND)


def _fast_path(engine: ObservedIdentityEngine) -> dict[str, object]:
    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND)
    return engine.fast_path(OLD_PORT, observation.source_mac, 2 * SECOND)


def _simultaneous(engine: ObservedIdentityEngine) -> dict[str, object]:
    """A porta antiga soma uma hora de conexão quando o clone aparece."""

    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND, lease_ttl_ns=2 * HOUR)
    return engine.observe(observation, NEW_PORT, 1 * SECOND + HOUR)


def _simultaneous_without_history(engine: ObservedIdentityEngine) -> dict[str, object]:
    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND)
    return engine.observe(observation, NEW_PORT, 2 * SECOND)


def _return_to_habitual_port(engine: ObservedIdentityEngine) -> dict[str, object]:
    """O clone entra com o legítimo ausente, que volta um minuto depois."""

    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND, lease_ttl_ns=2 * HOUR)
    engine.link_down(OLD_PORT, 1 * SECOND + HOUR)
    engine.observe(observation, NEW_PORT, 2 * SECOND + HOUR)
    return engine.observe(observation, OLD_PORT, 62 * SECOND + HOUR)


def _move_from_habitual_port(engine: ObservedIdentityEngine) -> dict[str, object]:
    """Uma hora na porta antiga e, em seguida, conexão na porta nova."""

    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND, lease_ttl_ns=2 * HOUR)
    engine.link_down(OLD_PORT, 1 * SECOND + HOUR)
    return engine.observe(observation, NEW_PORT, 2 * SECOND + HOUR, lease_ttl_ns=60 * DAY)


def _approved_move(engine: ObservedIdentityEngine) -> dict[str, object]:
    decision = _move_from_habitual_port(engine)
    engine.approve_port(lab_fingerprint_tag("pc-01"), 62 * SECOND + HOUR)
    return decision


def _long_stay(engine: ObservedIdentityEngine, *, approved: bool = False) -> dict[str, object]:
    """Trinta dias na porta antiga, quinze na nova e duplicidade na antiga."""

    observation = approved_observation(engine)
    engine.observe(observation, OLD_PORT, 1 * SECOND, lease_ttl_ns=60 * DAY)
    engine.link_down(OLD_PORT, 30 * DAY)
    engine.observe(observation, NEW_PORT, 30 * DAY, lease_ttl_ns=60 * DAY)
    if approved:
        engine.approve_port(lab_fingerprint_tag("pc-01"), 30 * DAY + HOUR)
    return engine.observe(observation, OLD_PORT, 45 * DAY)


def _unknown(engine: ObservedIdentityEngine) -> dict[str, object]:
    unknown = FingerprintObservation(
        source_mac=provision_lab_devices()["attacker-01"].mac,
        dhcp_fingerprint="1,3,6,15,28",
        manufacturer="unrecognized-device",
        traffic_profile="scanning-burst",
    )
    return engine.observe(unknown, NEW_PORT, 1 * SECOND)


# O clone sequencial produz a mesma sequência de eventos da reentrada legítima.
# Só o experimento sabe quem está na porta nova, e é esse o limite avaliado. O
# mesmo vale para E10 e E11, em que o acesso concedido é o provisório.
CASES: dict[str, tuple[str, Callable[[ObservedIdentityEngine], dict[str, object]], bool]] = {
    "E01": ("Reentrada em outra porta", _reentry, False),
    "E02": ("Caminho rápido com lease ativa", _fast_path, False),
    "E03": ("Duplicidade com histórico", _simultaneous, True),
    "E04": ("Identidade desconhecida", _unknown, True),
    "E05": ("Clone sequencial", _reentry, True),
    "E06": ("Duplicidade sem histórico suficiente", _simultaneous_without_history, True),
    "E07": ("Retorno à porta habitual com clone ativo", _return_to_habitual_port, False),
    "E08": ("Mudança a partir da porta habitual", _move_from_habitual_port, False),
    "E09": ("Mudança aprovada pelo operador", _approved_move, False),
    "E10": ("Retorno à porta antiga depois de o clone ficar 15 dias na nova", _long_stay, False),
    "E11": ("Clone na porta antiga, mudança liberada por prazo", _long_stay, True),
    "E12": ("Clone na porta antiga, mudança aprovada pelo operador", partial(_long_stay, approved=True), True),
}


def run(blocks: int = 30, seed: int = SEED) -> list[dict[str, object]]:
    records = []
    for block in range(1, blocks + 1):
        order = list(CASES)
        random.Random(seed + block).shuffle(order)
        for position, case in enumerate(order, start=1):
            _, execute, illegitimate = CASES[case]
            engine = new_engine()
            decision = execute(engine)
            accepted = bool(decision["accepted"])
            records.append(
                {
                    "bloco": block,
                    "ordem": position,
                    "caso": case,
                    "decisao": "autoriza" if accepted else str(decision.get("action", "drop")),
                    "motivo": decision.get("failure_reason") or "",
                    "vlan": decision.get("assigned_vlan") or "",
                    "portas_autorizadas": " ".join(str(lease["port"]) for lease in engine.lease_report()),
                    "acesso": " ".join(str(lease["access"]) for lease in engine.lease_report()),
                    "historico": " ".join(str(event["event_type"]) for event in engine.history),
                    "falsa_aceitacao": int(accepted and illegitimate),
                }
            )
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--blocks", type=int, default=30)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--output", type=Path, default=RESULTS / "eventos" / "registros.csv")
    args = parser.parse_args()
    print(write_csv(args.output, run(args.blocks, args.seed), FIELDS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
