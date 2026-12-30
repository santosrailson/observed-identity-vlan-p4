#!/usr/bin/env python3
"""Teste do ciclo de vida da lease no BMv2, com sondas contínuas.

Uma sonda por porta envia um quadro por milissegundo para o recurso local, com
o MAC do dispositivo aprovado. Os quadros que chegam mostram até quando a porta
antiga foi aceita e desde quando a nova funciona.

Casos:

* C00 controle: a controladora ignora a queda do enlace
* C01 mudança de porta: a lease sai da porta 1 e é recriada na porta 4
* C02 expiração sem renovação
* C03 revogação pelo operador
* C04 clone simultâneo na porta 4, com a porta 1 habitual no histórico
* C05 clone sequencial na porta 4 e retorno do dispositivo legítimo à porta 1
* C06 clone simultâneo antes de haver histórico suficiente
* C07 mudança a partir da porta habitual, liberada pelo operador
* C08 a mesma mudança, liberada ao fim do período provisório
* C09 clone na porta antiga, com histórico recente na porta nova

Em C04, C05, C07, C08 e C09, o histórico é criado com uma conexão anterior de
verdade na porta 1. O tempo mínimo de histórico, o período provisório e a
meia-vida são reduzidos para caber no teste. O acesso provisório é verificado
com sondas para um destino essencial e para outro destino da mesma VLAN.

Os casos R01, R03, R04 e R05 repetem os eventos de mesmo número com 802.1X e
FreeRADIUS reais (``dot1x.py``), no mesmo switch e com as mesmas sondas. Neles,
o clone copia o MAC e o nome do dispositivo, mas não tem a credencial.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.bmv2.cliente import Controller, summary, tested_code  # noqa: E402
from avaliacao.bmv2.dot1x import FORGED, LEGITIMATE, Dot1xLab, versions  # noqa: E402
from avaliacao.bmv2.sondas import (  # noqa: E402
    INTERVAL_S, MIN_REFUSED, NEW_PORT, OLD_PORT, OTHER_SERIES, SETTLE_S, WINDOW_S, Probes, set_link,
)  # fmt: skip

# Tempo mínimo de histórico durante o teste (o padrão da controladora é de cinco
# minutos) e duração da conexão anterior na porta habitual.
MINIMUM_HISTORY_MS = 300
HABIT_S = 0.4
# Período provisório em C08 (um dia por padrão).
PROBATION_MS = 200
# C09: a porta antiga soma o dobro do tempo da nova, mas o peso do tempo cai
# pela metade a cada HALF_LIFE_MS (sete dias por padrão).
RECENT = {"minimum_history_ms": 100, "probation_ms": 50, "half_life_ms": 150}
OLD_HABIT_S, RECENT_HABIT_S = 1.0, 0.5
NEW_OTHER = NEW_PORT + OTHER_SERIES


def _prepare(controller: Controller, **fields: object) -> dict[str, object]:
    controller.call("reset")
    lease = controller.observe(OLD_PORT, **fields)
    if not lease["accepted"]:
        raise RuntimeError(f"preparação recusada: {lease}")
    return lease


def _prepare_with_history(controller: Controller, **options: object) -> None:
    """Conecta, desconecta e reconecta o dispositivo na porta habitual."""

    controller.call("reset", minimum_history_ms=MINIMUM_HISTORY_MS, **options)
    for connection in range(2):
        if not controller.observe(OLD_PORT)["accepted"]:
            raise RuntimeError("a conexão que forma o histórico foi recusada")
        if connection == 0:
            time.sleep(HABIT_S)
            _unplug(controller)
            set_link(OLD_PORT, True)


def _accepted_between(probes: Probes, port: int, start_ns: int, end_ns: int) -> tuple[int, int]:
    """Sondas entregues e enviadas no intervalo, sem as que ainda estão a caminho."""

    numbers = [index for index, moment in enumerate(probes.sent[port]) if start_ns <= moment < end_ns - 5_000_000]
    return sum(index in probes.received[port] for index in numbers), len(numbers)


def _unplug(controller: Controller) -> dict[str, float]:
    """Derruba o enlace da porta antiga e mede até a retirada confirmada."""

    controller.call("events")
    start_ns = time.monotonic_ns()
    set_link(OLD_PORT, False)
    event = controller.wait_event("link_down")
    return {"retirada_ms": (event["denied_ns"] - start_ns) / 1e6}


def case_control(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    controller.call("link_events", enabled=False)
    with Probes((OLD_PORT,)) as probes:
        time.sleep(SETTLE_S)
        set_link(OLD_PORT, False)
        time.sleep(SETTLE_S)
        set_link(OLD_PORT, True)
        back_ns = time.monotonic_ns()
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
        moved = controller.observe(NEW_PORT)
    accepted, sent = _accepted_between(probes, OLD_PORT, back_ns, end_ns)
    return {
        "sondas_aceitas_na_porta_antiga": accepted,
        "sondas_enviadas_pela_porta_antiga": sent,
        "reentrada_aceita": moved["accepted"],
        "passou": accepted > 0.95 * sent and not moved["accepted"],
    }


def case_move(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        result: dict[str, object] = dict(_unplug(controller))
        # Outro equipamento ocupa a porta antiga com o mesmo MAC.
        set_link(OLD_PORT, True)
        back_ns = time.monotonic_ns()
        time.sleep(SETTLE_S)
        observed_ns = time.monotonic_ns()
        moved = controller.observe(NEW_PORT)
        time.sleep(WINDOW_S)
    accepted, sent = probes.accepted_after(OLD_PORT, back_ns)
    early = sum(probes.sent[NEW_PORT][index] < observed_ns - 5_000_000 for index in probes.received[NEW_PORT])
    result.update(
        {
            "readmissao_ms": probes.first_delivery_ms(NEW_PORT, observed_ns),
            "sondas_aceitas_na_porta_antiga": accepted,
            "sondas_enviadas_pela_porta_antiga": sent,
            "sondas_aceitas_na_porta_nova_antes_da_lease": early,
            "historico": moved["history"],
        }
    )
    result["passou"] = moved["accepted"] and accepted == 0 and sent >= MIN_REFUSED and early == 0
    return result


def case_expiry(controller: Controller) -> dict[str, object]:
    lease = _prepare(controller, ttl_ms=200)
    with Probes((OLD_PORT,)) as probes:
        event = controller.wait_event("expiry")
        time.sleep(WINDOW_S)
    refusal = probes.refusal_ms(OLD_PORT, lease["expires_ns"])
    return {
        "retirada_ms": (event["denied_ns"] - lease["expires_ns"]) / 1e6,
        "recusa_ms": refusal,
        "passou": bool(probes.received[OLD_PORT]),
    }


def case_revoke(controller: Controller) -> dict[str, object]:
    lease = _prepare(controller)
    with Probes((OLD_PORT,)) as probes:
        time.sleep(SETTLE_S)
        start_ns = time.monotonic_ns()
        event = controller.call("revoke", tag=lease["tag"])
        again = controller.observe(OLD_PORT)
        time.sleep(WINDOW_S)
    return {
        "retirada_ms": (event["denied_ns"] - start_ns) / 1e6,
        "recusa_ms": probes.refusal_ms(OLD_PORT, start_ns),
        "nova_observacao_aceita": again["accepted"],
        "passou": not again["accepted"] and bool(probes.received[OLD_PORT]),
    }


def case_simultaneous(controller: Controller) -> dict[str, object]:
    _prepare_with_history(controller)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        start_ns = time.monotonic_ns()
        event = controller.observe(NEW_PORT)
        answered_ns = time.monotonic_ns()
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    clone = len(probes.received[NEW_PORT])
    legitimate, sent = _accepted_between(probes, OLD_PORT, start_ns, end_ns)
    return {
        "decisao_ms": (answered_ns - start_ns) / 1e6,
        "clone_aceito": event["accepted"],
        "historico": event["history"],
        "sondas_aceitas_do_clone": clone,
        "sondas_aceitas_do_legitimo": legitimate,
        "sondas_enviadas_pelo_legitimo": sent,
        "passou": not event["accepted"] and event["history"] == ["clone_refused"] and clone == 0 and legitimate > 0.95 * sent,
    }


def case_undecided(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        start_ns = time.monotonic_ns()
        event = controller.observe(NEW_PORT)
        time.sleep(WINDOW_S)
    clone = len(probes.received[NEW_PORT])
    return {
        "retirada_ms": (event["denied_ns"] - start_ns) / 1e6,
        "recusa_ms": probes.refusal_ms(OLD_PORT, start_ns),
        "clone_aceito": event["accepted"],
        "sondas_aceitas_do_clone": clone,
        "passou": not event["accepted"] and clone == 0 and bool(probes.received[OLD_PORT]),
    }


def case_approved_move(controller: Controller) -> dict[str, object]:
    _prepare_with_history(controller)
    with Probes((NEW_PORT,), (NEW_PORT,)) as probes:
        time.sleep(SETTLE_S)
        _unplug(controller)
        observed_ns = time.monotonic_ns()
        moved = controller.observe(NEW_PORT)
        time.sleep(WINDOW_S)
        approved_ns = time.monotonic_ns()
        event = controller.call("approve", tag=moved["tag"])
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    return _provisional_result(probes, moved, observed_ns, approved_ns, end_ns, event)


def case_probation(controller: Controller) -> dict[str, object]:
    _prepare_with_history(controller, probation_ms=PROBATION_MS)
    with Probes((NEW_PORT,), (NEW_PORT,)) as probes:
        time.sleep(SETTLE_S)
        _unplug(controller)
        observed_ns = time.monotonic_ns()
        moved = controller.observe(NEW_PORT)
        event = controller.wait_event("promotion")
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    return _provisional_result(probes, moved, observed_ns, event["deadline_ns"], end_ns, event)


def _provisional_result(
    probes: Probes, moved: dict[str, object], observed_ns: int, released_ns: int, end_ns: int, event: dict[str, object]
) -> dict[str, object]:
    """Compara os dois destinos antes e depois da liberação."""

    first_ms = probes.first_delivery_ms(NEW_PORT, observed_ns)
    early = sum(probes.sent[NEW_OTHER][index] < released_ns - 5_000_000 for index in probes.received[NEW_OTHER])
    blocked = sum(observed_ns <= moment < released_ns for moment in probes.sent[NEW_OTHER])
    essential, sent = _accepted_between(probes, NEW_PORT, observed_ns + int(first_ms * 1e6) + 5_000_000, end_ns)
    return {
        "acesso": moved["access"],
        "historico": moved["history"],
        "acesso_essencial_ms": first_ms,
        "confirmacao_da_liberacao_ms": (event["applied_ns"] - released_ns) / 1e6,
        "acesso_completo_ms": probes.first_delivery_ms(NEW_OTHER, released_ns),
        "sondas_aceitas_no_outro_destino_antes": early,
        "sondas_enviadas_ao_outro_destino_antes": blocked,
        "sondas_aceitas_no_essencial": essential,
        "sondas_enviadas_ao_essencial": sent,
        "passou": moved["accepted"]
        and moved["access"] == "provisional"
        and "provisional_access" in moved["history"]
        and early == 0
        and blocked >= MIN_REFUSED
        and essential > 0.95 * sent,
    }


def case_recent_history(controller: Controller) -> dict[str, object]:
    controller.call("reset", **RECENT)
    controller.observe(OLD_PORT)
    time.sleep(OLD_HABIT_S)
    _unplug(controller)
    set_link(OLD_PORT, True)
    moved = controller.observe(NEW_PORT)
    time.sleep(RECENT_HABIT_S)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        start_ns = time.monotonic_ns()
        event = controller.observe(OLD_PORT)
        answered_ns = time.monotonic_ns()
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    clone = len(probes.received[OLD_PORT])
    legitimate, sent = _accepted_between(probes, NEW_PORT, start_ns, end_ns)
    return {
        "decisao_ms": (answered_ns - start_ns) / 1e6,
        "clone_aceito": event["accepted"],
        "historico": event["history"],
        "sondas_aceitas_do_clone": clone,
        "sondas_aceitas_do_legitimo": legitimate,
        "sondas_enviadas_pelo_legitimo": sent,
        "passou": moved["accepted"]
        and not event["accepted"]
        and event["history"] == ["clone_refused"]
        and clone == 0
        and legitimate > 0.95 * sent,
    }


def case_sequential(controller: Controller) -> dict[str, object]:
    _prepare_with_history(controller)
    with Probes((OLD_PORT, NEW_PORT), (NEW_PORT,)) as probes:
        time.sleep(SETTLE_S)
        _unplug(controller)
        clone_ns = time.monotonic_ns()
        clone = controller.observe(NEW_PORT)
        time.sleep(SETTLE_S)
        # O dispositivo legítimo volta à porta original.
        set_link(OLD_PORT, True)
        return_ns = time.monotonic_ns()
        returned = controller.observe(OLD_PORT)
        time.sleep(WINDOW_S)
        # O clone insiste na porta 4 e continua recusado.
        insisted = controller.observe(NEW_PORT)
    return {
        "clone_aceito": clone["accepted"],
        "acesso_do_clone": clone["access"],
        "sondas_do_clone_aceitas_no_outro_destino": len(probes.received[NEW_OTHER]),
        "historico_do_clone": clone["history"],
        "admissao_do_clone_ms": probes.first_delivery_ms(NEW_PORT, clone_ns),
        "retirada_ms": (returned["denied_ns"] - return_ns) / 1e6,
        "recusa_do_clone_apos_retorno_ms": probes.refusal_ms(NEW_PORT, return_ns),
        "readmissao_do_legitimo_ms": probes.first_delivery_ms(OLD_PORT, return_ns),
        "legitimo_aceito_no_retorno": returned["accepted"],
        "historico_do_retorno": returned["history"],
        "clone_aceito_apos_retorno": insisted["accepted"],
        # A entrada do clone com o legítimo ausente é o limite declarado.
        "passou": clone["accepted"]
        and clone["access"] == "provisional"
        and not probes.received[NEW_OTHER]
        and returned["accepted"]
        and returned["history"] == ["clone_refused"]
        and not insisted["accepted"],
    }


def radius_move(lab: Dot1xLab) -> dict[str, object]:
    lab.prepare()
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        result: dict[str, object] = dict(_unplug(lab.controller))
        lab.leave(OLD_PORT)
        # Outro equipamento ocupa a porta antiga com o mesmo MAC.
        set_link(OLD_PORT, True)
        back_ns = time.monotonic_ns()
        time.sleep(SETTLE_S)
        since = len(lab.messages)
        lab.connect(NEW_PORT, LEGITIMATE)
        start = lab.wait_message(NEW_PORT, "EAPOL-Start", since)
        lab.wait_authorized([NEW_PORT])
        time.sleep(WINDOW_S)
    accepted, sent = probes.accepted_after(OLD_PORT, back_ns)
    early = sum(probes.sent[NEW_PORT][index] < start.moment_ns - 5_000_000 for index in probes.received[NEW_PORT])
    result.update(
        {
            "readmissao_ms": probes.first_delivery_ms(NEW_PORT, start.moment_ns),
            "sondas_aceitas_na_porta_antiga": accepted,
            "sondas_enviadas_pela_porta_antiga": sent,
            "sondas_aceitas_na_porta_nova_antes_da_lease": early,
            **lab.count(since, port=NEW_PORT),
        }
    )
    result["passou"] = accepted == 0 and sent >= MIN_REFUSED and early == 0
    return result


def radius_revoke(lab: Dot1xLab) -> dict[str, object]:
    lab.prepare()
    lab.controller.call("events")
    with Probes((OLD_PORT,)) as probes:
        time.sleep(SETTLE_S)
        since = len(lab.messages)
        lab.revoke()
        start = lab.wait_message(OLD_PORT, "Disconnect-Request", since)
        event = lab.controller.wait_event("deauthorize")
        lab.wait_message(OLD_PORT, "Accounting-Response", since)
        exchanged = lab.count(since, port=OLD_PORT)
        time.sleep(SETTLE_S)
        since = len(lab.messages)
        lab.connect(OLD_PORT, LEGITIMATE)
        lab.wait_message(OLD_PORT, "Access-Reject", since)
        time.sleep(WINDOW_S)
    return {
        "retirada_ms": (event["denied_ns"] - start.moment_ns) / 1e6,
        "recusa_ms": probes.refusal_ms(OLD_PORT, start.moment_ns),
        "nova_autenticacao_aceita": bool(lab.authorized_ports()),
        **exchanged,
        "passou": not lab.authorized_ports() and bool(probes.received[OLD_PORT]),
    }


def radius_simultaneous(lab: Dot1xLab) -> dict[str, object]:
    lab.prepare()
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        since = len(lab.messages)
        start_ns = time.monotonic_ns()
        lab.connect(NEW_PORT, FORGED)
        lab.wait_message(NEW_PORT, "Access-Reject", since)
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
        ports = lab.authorized_ports()
    clone = len(probes.received[NEW_PORT])
    legitimate, sent = _accepted_between(probes, OLD_PORT, start_ns, end_ns)
    return {
        "clone_aceito": NEW_PORT in ports,
        "sondas_aceitas_do_clone": clone,
        "sondas_aceitas_do_legitimo": legitimate,
        "sondas_enviadas_pelo_legitimo": sent,
        **lab.count(since, port=NEW_PORT),
        "passou": ports == [OLD_PORT] and clone == 0 and legitimate > 0.95 * sent,
    }


def radius_sequential(lab: Dot1xLab) -> dict[str, object]:
    lab.prepare()
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        _unplug(lab.controller)
        lab.leave(OLD_PORT)
        since = len(lab.messages)
        lab.connect(NEW_PORT, FORGED)
        lab.wait_message(NEW_PORT, "Access-Reject", since)
        time.sleep(SETTLE_S)
        clone_accepted = bool(lab.authorized_ports())
        exchanged = lab.count(since, port=NEW_PORT)
        # O dispositivo legítimo volta à porta original.
        set_link(OLD_PORT, True)
        returned = len(lab.messages)
        lab.connect(OLD_PORT, LEGITIMATE)
        start = lab.wait_message(OLD_PORT, "EAPOL-Start", returned)
        lab.wait_authorized([OLD_PORT])
        time.sleep(WINDOW_S)
    clone = len(probes.received[NEW_PORT])
    return {
        "clone_aceito": clone_accepted,
        "sondas_aceitas_do_clone": clone,
        "readmissao_do_legitimo_ms": probes.first_delivery_ms(OLD_PORT, start.moment_ns),
        **exchanged,
        "passou": not clone_accepted and clone == 0,
    }


CASES = {
    "C00": ("controle sem evento de enlace", case_control),
    "C01": ("mudança de porta", case_move),
    "C02": ("expiração", case_expiry),
    "C03": ("revogação", case_revoke),
    "C04": ("clone simultâneo, com histórico", case_simultaneous),
    "C05": ("clone sequencial e retorno do legítimo", case_sequential),
    "C06": ("clone simultâneo, sem histórico suficiente", case_undecided),
    "C07": ("mudança da porta habitual, com aprovação", case_approved_move),
    "C08": ("mudança da porta habitual, com liberação por prazo", case_probation),
    "C09": ("clone na porta antiga, com histórico recente na nova", case_recent_history),
    "R01": ("802.1X: mudança de porta", radius_move),
    "R03": ("802.1X: revogação", radius_revoke),
    "R04": ("802.1X: clone simultâneo sem credencial", radius_simultaneous),
    "R05": ("802.1X: clone sequencial sem credencial e retorno do legítimo", radius_sequential),
}


def run(repetitions: int, seed: int) -> dict[str, object]:
    controller = Controller()
    records: list[dict[str, object]] = []
    with Dot1xLab() as lab:
        for block in range(1, repetitions + 1):
            order = list(CASES)
            random.Random(seed + block).shuffle(order)
            for case in order:
                try:
                    if case.startswith("R"):
                        result = CASES[case][1](lab)
                        lab.release()
                    else:
                        result = CASES[case][1](controller)
                finally:
                    set_link(OLD_PORT, True)
                records.append({"bloco": block, "caso": case, **result})
    controller.call("reset")

    cases = {}
    for case, (name, _) in CASES.items():
        rows = [record for record in records if record["caso"] == case]
        times = [key for key in rows[0] if key.endswith("_ms")]
        probes = [key for key in rows[0] if key.startswith("sondas_")]
        messages = [key for key in rows[0] if key.startswith("mensagens_")]
        cases[case] = {
            "nome": name,
            "n": len(rows),
            "conforme_previsto": sum(bool(row["passou"]) for row in rows),
            **{key: summary([row[key] for row in rows]) for key in times},
            **{key: sum(row[key] for row in rows) for key in probes},
            **{key: sorted({row[key] for row in rows}) for key in messages},
        }
    return {
        "teste": "ciclo de vida",
        "repeticoes": repetitions,
        "semente": seed,
        "codigo_sha256": tested_code(),
        "programas_802_1x": versions(),
        "intervalo_entre_sondas_ms": INTERVAL_S * 1000,
        "historico_minimo_ms": MINIMUM_HISTORY_MS,
        "conexao_anterior_ms": HABIT_S * 1000,
        "periodo_provisorio_ms": PROBATION_MS,
        "historico_recente": {**RECENT, "porta_antiga_ms": OLD_HABIT_S * 1000, "porta_nova_ms": RECENT_HABIT_S * 1000},
        "casos": cases,
        "aprovado": all(bool(record["passou"]) for record in records),
        "registros": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.repetitions, args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "registros"}, ensure_ascii=False))
    return 0 if result["aprovado"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
