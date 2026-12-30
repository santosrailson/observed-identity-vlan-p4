#!/usr/bin/env python3
"""Modelo de gestão (casos G01 a G04): identidade observada e 802.1X/RADIUS.

Os dois cenários partem da preparação concluída e usam a mesma topologia
lógica. O modelo conta mensagens, ações humanas, pré-requisitos e registros.
Ele não mede tempo e não representa um equipamento Juniper.

O que é contado em cada caso:

* mensagens: operações de controle a partir do evento avaliado. A limpeza da
  sessão anterior após a queda do enlace não é contada em nenhum dos cenários;
* pré-requisitos: o que precisa existir no dispositivo;
* auditoria: registros persistentes, incluindo a alteração do inventário.
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.eventos import SECOND, approved_observation, new_engine  # noqa: E402
from avaliacao.radius import RadiusModel  # noqa: E402
from avaliacao.registros import RESULTS, write_csv  # noqa: E402

SEED = 20260917
OLD_PORT, NEW_PORT, VLAN = 1, 4, 10
PRINCIPAL = "pc-01@lab.example"
OBSERVED, RADIUS = "Identidade observada", "802.1X/RADIUS"
SCENARIOS = (OBSERVED, RADIUS)
CASES = {
    "G01": "Reentrada",
    "G02": "Clone simultâneo",
    "G03": "Clone sequencial",
    "G04": "Revogação",
}
ENDPOINT_REQUIREMENTS = {OBSERVED: (), RADIUS: ("suplicante", "credencial")}
FIELDS = (
    "bloco", "ordem", "caso", "cenario", "resultado", "acesso_novo", "acesso_original",
    "falsa_aceitacao", "pre_requisitos", "mensagens", "acoes_humanas", "auditoria", "lista_de_mensagens",
)  # fmt: skip


def _row(
    *, outcome: str, new_access: bool, original_access: bool, messages: list[str], operator_actions: int, audit: int,
    false_acceptance: bool = False,
) -> dict[str, object]:  # fmt: skip
    return {
        "resultado": outcome,
        "acesso_novo": int(new_access),
        "acesso_original": int(original_access),
        "falsa_aceitacao": int(false_acceptance),
        "mensagens": len(messages),
        "acoes_humanas": operator_actions,
        "auditoria": audit,
        "lista_de_mensagens": "; ".join(messages),
    }


def observed_identity(case: str) -> dict[str, object]:
    engine = new_engine()
    observation = approved_observation(engine)
    tag = str(engine.observe(observation, OLD_PORT, 1 * SECOND)["fingerprint_tag"])
    if case == "G04":
        engine.revoke_profile(tag, reason="operator_revocation", now_ns=2 * SECOND)
        return _row(
            outcome="Revogação", new_access=False, original_access=bool(engine.active_ports(tag)),
            messages=["P4Runtime Write (remoção)"], operator_actions=1,
            audit=1,  # alteração do perfil no inventário
        )  # fmt: skip
    if case in ("G01", "G03"):
        engine.link_down(OLD_PORT, 2 * SECOND)
    decision = engine.observe(observation, NEW_PORT, 3 * SECOND)
    accepted = bool(decision["accepted"])
    outcomes = {
        "G01": "Autorização" if accepted else "Recusa",
        "G02": "Falsa aceitação" if accepted else "Bloqueio da identidade",
        "G03": "Falsa aceitação" if accepted else "Recusa",
    }
    return _row(
        outcome=outcomes[case], new_access=accepted, original_access=OLD_PORT in engine.active_ports(tag),
        messages=["Observação dos sinais", "P4Runtime Write"], operator_actions=0,
        audit=len(decision["history_events"]), false_acceptance=accepted and case != "G01",
    )  # fmt: skip


def dot1x_radius(case: str) -> dict[str, object]:
    # deny_new é a política de sessão única assumida no artigo para G02.
    model = RadiusModel({PRINCIPAL: VLAN}, single_session_policy="deny_new")
    mac = approved_observation(new_engine()).source_mac

    def authenticate(port: int, moment: int, *, valid: bool = True) -> dict[str, object]:
        return model.authenticate(
            principal=PRINCIPAL, port=port, source_mac=mac, now_ns=moment * SECOND, credential_valid=valid
        )

    authenticate(OLD_PORT, 1)
    if case == "G04":
        result = model.revoke_principal(PRINCIPAL, now_ns=2 * SECOND)
        return _row(
            outcome="Revogação", new_access=False, original_access=bool(model.sessions),
            messages=result["messages"], operator_actions=1, audit=len(result["audit_events"]),
        )  # fmt: skip
    stopped = model.link_down(OLD_PORT, now_ns=2 * SECOND) if case in ("G01", "G03") else []
    # Em G03 o clone copia os sinais visíveis, mas não tem a credencial.
    result = authenticate(NEW_PORT, 3, valid=case != "G03")
    accepted = bool(result["accepted"])
    outcomes = {
        "G01": "Autorização" if accepted else "Recusa",
        "G02": "Falsa aceitação" if accepted else "Recusa da sessão nova",
        "G03": "Falsa aceitação" if accepted else "Recusa sem credencial válida",
    }
    return _row(
        outcome=outcomes[case], new_access=accepted,
        original_access=any(session.port == OLD_PORT for session in model.sessions.values()),
        messages=result["messages"], operator_actions=0, audit=len(stopped) + len(result["audit_events"]),
        false_acceptance=accepted and case != "G01",
    )  # fmt: skip


EXECUTE = {OBSERVED: observed_identity, RADIUS: dot1x_radius}


def run(blocks: int = 30, seed: int = SEED) -> list[dict[str, object]]:
    records = []
    for block in range(1, blocks + 1):
        order = [(case, scenario) for case in CASES for scenario in SCENARIOS]
        random.Random(seed + block).shuffle(order)
        for position, (case, scenario) in enumerate(order, start=1):
            records.append(
                {
                    "bloco": block,
                    "ordem": position,
                    "caso": case,
                    "cenario": scenario,
                    "pre_requisitos": len(ENDPOINT_REQUIREMENTS[scenario]),
                    **EXECUTE[scenario](case),
                }
            )
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--blocks", type=int, default=30)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--output", type=Path, default=RESULTS / "gestao" / "registros.csv")
    args = parser.parse_args()
    print(write_csv(args.output, run(args.blocks, args.seed), FIELDS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
