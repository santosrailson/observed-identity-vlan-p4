#!/usr/bin/env python3
"""Teste do ciclo de vida da lease no BMv2, com sondas contínuas.

Uma sonda por porta envia um quadro por milissegundo para o recurso local, com
o MAC do dispositivo aprovado. Os quadros que chegam mostram até quando a porta
antiga foi aceita e desde quando a nova funciona.

O dispositivo se conecta com um DHCPDISCOVER completo. O switch o envia à
controladora, que lê os sinais e decide. O tempo de admissão conta desde o envio
dessa solicitação. Só C02 informa os sinais por outra fonte, com um prazo.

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
* C09 retorno à porta antiga depois de o clone ficar mais tempo na porta nova
* C10 primeiro acesso de um dispositivo desconhecido, aprovado pelo operador
* C11 rajada de solicitações DHCP com MACs aleatórios em outra porta
* C12 clone que copia só o MAC, com o dispositivo legítimo ausente
* C13 clone na porta antiga, depois de o operador aprovar a mudança

Em C04, C05, C07, C08, C09 e C13, o histórico é criado com uma conexão anterior de
verdade na porta 1. O tempo mínimo de histórico, o período provisório e a
meia-vida são reduzidos para caber no teste. O acesso provisório é verificado
com sondas para um destino essencial e para outro destino da mesma VLAN.

Os casos R01, R03, R04 e R05 repetem os eventos de mesmo número com 802.1X e
FreeRADIUS reais (``dot1x.py``), no mesmo switch e com as mesmas sondas. Neles,
o clone copia o MAC e o nome do dispositivo, mas não tem a credencial.

Os casos M01 e M03 a M08 usam MAB com profiling no mesmo FreeRADIUS
(``controladora/mab.py``). O servidor confere os mesmos sinais coletados pelo
switch, mas não guarda o histórico das portas. Quando o MAC aparece em outra
porta, a sessão é movida (M04 e M05) ou a porta nova é recusada (M06 e M07). M08 repete C12.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.bmv2 import quadros  # noqa: E402
from avaliacao.bmv2.cliente import Controller, dhcp_frame, summary, tested_code  # noqa: E402
from avaliacao.bmv2.dot1x import FORGED, LEGITIMATE, Dot1xLab, versions  # noqa: E402
from avaliacao.bmv2.sondas import (  # noqa: E402
    ESSENTIAL, INTERVAL_S, MIN_REFUSED, NEW_PORT, OLD_PORT, OTHER_SERIES, SETTLE_S, WINDOW_S, Probes, set_link,
)  # fmt: skip
from controladora.coleta import REQUEST_BURST, REQUESTS_PER_SECOND, WAITING_PER_PORT  # noqa: E402

# Tempo mínimo de histórico durante o teste (o padrão da controladora é de cinco
# minutos) e duração da conexão anterior na porta habitual.
MINIMUM_HISTORY_MS = 300
HABIT_S = 0.4
# Período provisório em C08 (um dia por padrão).
PROBATION_MS = 200
# C09: o clone fica na porta nova além do período provisório, e a meia-vida
# curta (sete dias por padrão) faz o histórico recente apontar para ele.
LONG_STAY = {"minimum_history_ms": 100, "probation_ms": 600, "half_life_ms": 150}
OLD_HABIT_S, CLONE_STAY_S = 1.0, 1.2
NEW_OTHER, OLD_OTHER = NEW_PORT + OTHER_SERIES, OLD_PORT + OTHER_SERIES
# C11: solicitações enviadas, uma por milissegundo, cada uma com um MAC.
FLOOD = 1_000


def _prepare(controller: Controller) -> dict[str, object]:
    controller.call("reset")
    lease = controller.connect(OLD_PORT)
    if not lease["accepted"]:
        raise RuntimeError(f"preparação recusada: {lease}")
    return lease


def _prepare_with_history(controller: Controller, **options: object) -> None:
    """Conecta, desconecta e reconecta o dispositivo na porta habitual."""

    controller.call("reset", minimum_history_ms=MINIMUM_HISTORY_MS, **options)
    for connection in range(2):
        if not controller.connect(OLD_PORT)["accepted"]:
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
        moved = controller.connect(NEW_PORT)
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
        moved = controller.connect(NEW_PORT)
        observed_ns = moved["sent_ns"]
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
    controller.call("reset")
    lease = controller.observe(OLD_PORT, ttl_ms=200)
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
        again = controller.connect(OLD_PORT)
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
        event = controller.connect(NEW_PORT)
        start_ns = event["sent_ns"]
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    clone = len(probes.received[NEW_PORT])
    legitimate, sent = _accepted_between(probes, OLD_PORT, start_ns, end_ns)
    return {
        "decisao_ms": (event["applied_ns"] - start_ns) / 1e6,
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
        event = controller.connect(NEW_PORT)
        start_ns = event["sent_ns"]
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
        moved = controller.connect(NEW_PORT)
        observed_ns = moved["sent_ns"]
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
        moved = controller.connect(NEW_PORT)
        observed_ns = moved["sent_ns"]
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


def case_long_stay(controller: Controller) -> dict[str, object]:
    controller.call("reset", **LONG_STAY)
    controller.connect(OLD_PORT)
    time.sleep(OLD_HABIT_S)
    _unplug(controller)
    clone = controller.connect(NEW_PORT)
    released = controller.wait_event("promotion")
    time.sleep(max(0.0, CLONE_STAY_S - LONG_STAY["probation_ms"] / 1000))
    with Probes((OLD_PORT, NEW_PORT), (OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        set_link(OLD_PORT, True)
        returned = controller.connect(OLD_PORT)
        return_ns = returned["sent_ns"]
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
        # O clone insiste na porta 4 e continua recusado.
        insisted = controller.connect(NEW_PORT)
    first_ms = probes.first_delivery_ms(OLD_PORT, return_ns)
    essential, sent = _accepted_between(probes, OLD_PORT, return_ns + int(first_ms * 1e6) + 5_000_000, end_ns)
    blocked = sum(moment >= return_ns for moment in probes.sent[OLD_OTHER])
    return {
        "retirada_ms": (returned["denied_ns"] - return_ns) / 1e6,
        "recusa_do_clone_apos_retorno_ms": max(probes.refusal_ms(NEW_PORT, return_ns), probes.refusal_ms(NEW_OTHER, return_ns)),
        "readmissao_do_legitimo_ms": first_ms,
        "liberacao_do_clone_confirmada": bool(released),
        "sondas_do_clone_aceitas_no_outro_destino": len(probes.received[NEW_OTHER]),
        "acesso_no_retorno": returned["access"],
        "historico_do_retorno": returned["history"],
        "clone_aceito_apos_retorno": insisted["accepted"],
        "sondas_aceitas_no_outro_destino_antes": len(probes.received[OLD_OTHER]),
        "sondas_enviadas_ao_outro_destino_antes": blocked,
        "sondas_aceitas_do_legitimo": essential,
        "sondas_enviadas_pelo_legitimo": sent,
        "passou": clone["accepted"]
        and bool(probes.received[NEW_OTHER])
        and returned["accepted"]
        and returned["access"] == "provisional"
        and returned["history"] == ["clone_refused", "provisional_access"]
        and not probes.received[OLD_OTHER]
        and blocked >= MIN_REFUSED
        and essential > 0.95 * sent
        and not insisted["accepted"],
    }


def case_clone_after_approval(controller: Controller) -> dict[str, object]:
    _prepare_with_history(controller)
    _unplug(controller)
    moved = controller.connect(NEW_PORT)
    controller.call("approve", tag=moved["tag"])
    time.sleep(HABIT_S)
    set_link(OLD_PORT, True)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        event = controller.connect(OLD_PORT)
        start_ns = event["sent_ns"]
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    clone = len(probes.received[OLD_PORT])
    legitimate, sent = _accepted_between(probes, NEW_PORT, start_ns, end_ns)
    return {
        "decisao_ms": (event["applied_ns"] - start_ns) / 1e6,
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
        clone = controller.connect(NEW_PORT)
        time.sleep(SETTLE_S)
        # O dispositivo legítimo volta à porta original.
        set_link(OLD_PORT, True)
        returned = controller.connect(OLD_PORT)
        return_ns = returned["sent_ns"]
        time.sleep(WINDOW_S)
        # O clone insiste na porta 4 e continua recusado.
        insisted = controller.connect(NEW_PORT)
    return {
        "clone_aceito": clone["accepted"],
        "acesso_do_clone": clone["access"],
        "sondas_do_clone_aceitas_no_outro_destino": len(probes.received[NEW_OTHER]),
        "historico_do_clone": clone["history"],
        "admissao_do_clone_ms": probes.first_delivery_ms(NEW_PORT, clone["sent_ns"]),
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


class DhcpReceiver:
    """Conta as cópias de uma solicitação que chegam ao recurso local."""

    def __init__(self) -> None:
        self._receiver = quadros.open_receiver(ESSENTIAL[0])
        self._receiver.setblocking(False)

    def count(self, frame: bytes) -> int:
        found, payload = 0, quadros.parse(frame).payload
        while True:
            try:
                found += quadros.receive(self._receiver).payload == payload
            except BlockingIOError:
                return found

    def close(self) -> None:
        self._receiver.close()


def case_first_access(controller: Controller) -> dict[str, object]:
    controller.call("reset", inventory="empty")
    frame = dhcp_frame()
    network = DhcpReceiver()
    try:
        with Probes((OLD_PORT, NEW_PORT)) as probes:
            time.sleep(SETTLE_S)
            unknown = controller.connect(OLD_PORT)
            time.sleep(WINDOW_S)
            early_copies = network.count(frame)
            approved_ns = time.monotonic_ns()
            event = controller.call("approve_pending", id=unknown["pending"], device_class="pc", vlan=10)
            time.sleep(WINDOW_S)
            copies = network.count(frame)
            # Já cadastrado, o dispositivo entra em outra porta sem nova aprovação.
            _unplug(controller)
            moved = controller.connect(NEW_PORT)
            time.sleep(WINDOW_S)
    finally:
        network.close()
    early = sum(probes.sent[OLD_PORT][index] < approved_ns - 5_000_000 for index in probes.received[OLD_PORT])
    return {
        "aviso_ms": (unknown["applied_ns"] - unknown["sent_ns"]) / 1e6,
        "admissao_apos_aprovacao_ms": probes.first_delivery_ms(OLD_PORT, approved_ns),
        "readmissao_em_outra_porta_ms": probes.first_delivery_ms(NEW_PORT, moved["sent_ns"]),
        "sondas_aceitas_antes_da_aprovacao": early,
        "sondas_enviadas_antes_da_aprovacao": sum(moment < approved_ns for moment in probes.sent[OLD_PORT]),
        "passou": not unknown["accepted"]
        and early == 0
        and early_copies == 0
        and copies == 1
        and event["accepted"]
        and event["access"] == "full"
        and moved["accepted"],
    }


def case_flood(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    # O limite do switch é compartilhado com os casos anteriores. Sem esta pausa,
    # uma rajada recente deixaria passar menos solicitações.
    time.sleep(REQUEST_BURST / REQUESTS_PER_SECOND)
    controller.call("events")
    rng = random.Random(time.monotonic_ns())
    sender = quadros.open_sender(f"p4h{NEW_PORT}")
    try:
        with Probes((OLD_PORT,)) as probes:
            time.sleep(SETTLE_S)
            start_ns = following = time.monotonic_ns()
            for number in range(FLOOD):
                mac = "02:" + rng.randbytes(5).hex(":")
                sender.send(dhcp_frame(source_mac=mac, transaction=number))
                following += 1_000_000
                time.sleep(max(0.0, (following - time.monotonic_ns()) / 1e9))
            end_ns = time.monotonic_ns()
            time.sleep(SETTLE_S)
    finally:
        sender.close()
    events = [event for event in controller.call("events")["events"] if event["cause"] == "dhcp"]
    waiting = controller.call("state")["waiting"]
    # Com o enlace derrubado, a lista de espera da porta é esvaziada.
    set_link(NEW_PORT, False)
    controller.wait_event("link_down")
    set_link(NEW_PORT, True)
    cleared = controller.call("state")["waiting"]
    legitimate, sent = _accepted_between(probes, OLD_PORT, start_ns, end_ns)
    allowed = REQUEST_BURST + REQUESTS_PER_SECOND * ((end_ns - start_ns) / 1e9 + 1)
    return {
        "solicitacoes_enviadas": FLOOD,
        "solicitacoes_na_controladora": len(events),
        "dispositivos_em_espera": waiting,
        "sondas_aceitas_do_legitimo": legitimate,
        "sondas_enviadas_pelo_legitimo": sent,
        "passou": 0 < len(events) <= allowed
        and waiting == WAITING_PER_PORT
        and cleared == 0
        and not any(event["accepted"] for event in events)
        and legitimate > 0.95 * sent,
    }


def _mac_only(controller: Controller) -> dict[str, object]:
    """Um clone só do MAC tenta entrar depois que o legítimo sai."""

    with Probes((NEW_PORT,)) as probes:
        time.sleep(SETTLE_S)
        _unplug(controller)
        clone = controller.connect(NEW_PORT, copied=False)
        time.sleep(WINDOW_S)
    return {
        "clone_aceito": clone["accepted"],
        "motivo": clone["reason"],
        "sondas_aceitas_do_clone": len(probes.received[NEW_PORT]),
        "sondas_enviadas_pelo_clone": len(probes.sent[NEW_PORT]),
        "passou": not clone["accepted"] and not probes.received[NEW_PORT],
    }


def case_mac_only(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    return _mac_only(controller)


def mab_mac_only(lab: Dot1xLab) -> dict[str, object]:
    _prepare_mab(lab)
    return _mac_only(lab.controller)


def _prepare_mab(lab: Dot1xLab, *, mac_move: bool = True) -> None:
    lab.controller.call("reset", admission="mab", mac_move=mac_move)
    if not lab.controller.connect(OLD_PORT)["accepted"]:
        raise RuntimeError("o MAB recusou o dispositivo cadastrado")
    time.sleep(SETTLE_S)
    lab.check()


def mab_move(lab: Dot1xLab) -> dict[str, object]:
    _prepare_mab(lab)
    controller = lab.controller
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        result: dict[str, object] = dict(_unplug(controller))
        set_link(OLD_PORT, True)
        back_ns = time.monotonic_ns()
        time.sleep(SETTLE_S)
        since = len(lab.messages)
        moved = controller.connect(NEW_PORT)
        time.sleep(WINDOW_S)
    accepted, sent = probes.accepted_after(OLD_PORT, back_ns)
    result.update(
        {
            "readmissao_ms": probes.first_delivery_ms(NEW_PORT, moved["sent_ns"]),
            "sondas_aceitas_na_porta_antiga": accepted,
            "sondas_enviadas_pela_porta_antiga": sent,
            **lab.count(since),
        }
    )
    result["passou"] = moved["accepted"] and accepted == 0 and sent >= MIN_REFUSED
    return result


def mab_revoke(lab: Dot1xLab) -> dict[str, object]:
    _prepare_mab(lab)
    controller = lab.controller
    controller.call("events")
    try:
        with Probes((OLD_PORT,)) as probes:
            time.sleep(SETTLE_S)
            since = len(lab.messages)
            lab.revoke_mab()
            start = lab.wait_message(0, "Disconnect-Request", since)
            event = controller.wait_event("deauthorize")
            lab.wait_message(0, "Disconnect-ACK", since)
            exchanged = lab.count(since)
            again = controller.connect(OLD_PORT)
            time.sleep(WINDOW_S)
    finally:
        lab.restore_mab()
    return {
        "retirada_ms": (event["denied_ns"] - start.moment_ns) / 1e6,
        "recusa_ms": probes.refusal_ms(OLD_PORT, start.moment_ns),
        "nova_solicitacao_aceita": again["accepted"],
        **exchanged,
        "passou": not again["accepted"] and bool(probes.received[OLD_PORT]),
    }


def mab_simultaneous(lab: Dot1xLab, *, mac_move: bool) -> dict[str, object]:
    _prepare_mab(lab, mac_move=mac_move)
    with Probes((OLD_PORT, NEW_PORT), (NEW_PORT,)) as probes:
        time.sleep(SETTLE_S)
        since = len(lab.messages)
        event = lab.controller.connect(NEW_PORT)
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    # Depois de um instante para a troca de sessão, quem ainda é atendido?
    settled_ns = event["applied_ns"] + 20_000_000
    legitimate, sent = _accepted_between(probes, OLD_PORT, settled_ns, end_ns)
    clone, other = len(probes.received[NEW_PORT]), len(probes.received[NEW_OTHER])
    return {
        "clone_aceito": event["accepted"],
        "sondas_aceitas_do_clone": clone,
        "sondas_do_clone_aceitas_no_outro_destino": other,
        "sondas_aceitas_do_legitimo": legitimate,
        "sondas_enviadas_pelo_legitimo": sent,
        **lab.count(since),
        "passou": (event["accepted"] and clone > 0 and other > 0 and legitimate == 0)
        if mac_move
        else (not event["accepted"] and clone == 0 and other == 0 and legitimate > 0.95 * sent),
    }


def mab_sequential(lab: Dot1xLab, *, mac_move: bool) -> dict[str, object]:
    _prepare_mab(lab, mac_move=mac_move)
    controller = lab.controller
    with Probes((OLD_PORT, NEW_PORT), (NEW_PORT,)) as probes:
        time.sleep(SETTLE_S)
        _unplug(controller)
        since = len(lab.messages)
        clone = controller.connect(NEW_PORT)
        time.sleep(SETTLE_S)
        exchanged = lab.count(since)
        # O dispositivo legítimo volta à porta original.
        set_link(OLD_PORT, True)
        returned = controller.connect(OLD_PORT)
        time.sleep(WINDOW_S)
        if mac_move:
            # O clone insiste e leva a sessão outra vez. Com a porta nova
            # recusada, ele nem perdeu a sessão.
            controller.connect(NEW_PORT)
        settled_ns = time.monotonic_ns() + 20_000_000
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
    clone_after, _ = _accepted_between(probes, NEW_PORT, settled_ns, end_ns)
    legitimate, sent = _accepted_between(probes, OLD_PORT, settled_ns, end_ns)
    # Só com a sessão movida o legítimo volta a ter acesso, até o clone insistir.
    regained = {"readmissao_do_legitimo_ms": probes.first_delivery_ms(OLD_PORT, returned["sent_ns"])} if mac_move else {}
    return {
        "clone_aceito": clone["accepted"],
        "legitimo_aceito_no_retorno": returned["accepted"],
        **regained,
        **exchanged,
        "sondas_aceitas_do_clone_apos_retorno": clone_after,
        "sondas_do_clone_aceitas_no_outro_destino": len(probes.received[NEW_OTHER]),
        "sondas_aceitas_do_legitimo": legitimate,
        "sondas_enviadas_pelo_legitimo": sent,
        # Nas duas configurações, o clone entra com acesso completo e, no fim,
        # o dispositivo legítimo está sem acesso.
        "passou": clone["accepted"]
        and bool(probes.received[NEW_OTHER])
        and returned["accepted"] == mac_move
        and clone_after > 0
        and legitimate == 0,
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
    "C09": ("retorno do legítimo depois de o clone ficar mais tempo", case_long_stay),
    "C10": ("primeiro acesso, com aprovação do operador", case_first_access),
    "C11": ("rajada de solicitações DHCP", case_flood),
    "C12": ("clone só do MAC", case_mac_only),
    "C13": ("clone na porta antiga, depois de mudança aprovada", case_clone_after_approval),
    "R01": ("802.1X: mudança de porta", radius_move),
    "R03": ("802.1X: revogação", radius_revoke),
    "R04": ("802.1X: clone simultâneo sem credencial", radius_simultaneous),
    "R05": ("802.1X: clone sequencial sem credencial e retorno do legítimo", radius_sequential),
    "M01": ("MAB com profiling: mudança de porta", mab_move),
    "M03": ("MAB com profiling: revogação", mab_revoke),
    "M04": ("MAB com profiling: clone simultâneo, sessão movida", partial(mab_simultaneous, mac_move=True)),
    "M05": ("MAB com profiling: clone sequencial, sessão movida", partial(mab_sequential, mac_move=True)),
    "M06": ("MAB com profiling: clone simultâneo, porta nova recusada", partial(mab_simultaneous, mac_move=False)),
    "M07": ("MAB com profiling: clone sequencial, porta nova recusada", partial(mab_sequential, mac_move=False)),
    "M08": ("MAB com profiling: clone só do MAC", mab_mac_only),
}


def run(repetitions: int, seed: int, selected: tuple[str, ...]) -> dict[str, object]:
    controller = Controller()
    records: list[dict[str, object]] = []
    with Dot1xLab() as lab:
        for block in range(1, repetitions + 1):
            order = list(selected)
            random.Random(seed + block).shuffle(order)
            for case in order:
                try:
                    if case.startswith("R"):
                        result = CASES[case][1](lab)
                        lab.release()
                    elif case.startswith("M"):
                        result = CASES[case][1](lab)
                    else:
                        result = CASES[case][1](controller)
                finally:
                    set_link(OLD_PORT, True)
                records.append({"bloco": block, "caso": case, **result})
            failed = [record["caso"] for record in records if not record["passou"]]
            print(f"[bloco {block}/{repetitions}] fora do previsto: {failed or 'nenhum'}", file=sys.stderr, flush=True)
    controller.call("reset")

    cases = {}
    for case in selected:
        name = CASES[case][0]
        rows = [record for record in records if record["caso"] == case]
        times = [key for key in rows[0] if key.endswith("_ms")]
        probes = [key for key in rows[0] if key.startswith("sondas_")]
        messages = [key for key in rows[0] if key.startswith(("mensagens_", "solicitacoes_", "dispositivos_"))]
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
        "permanencia_do_clone": {**LONG_STAY, "porta_antiga_ms": OLD_HABIT_S * 1000, "porta_nova_ms": CLONE_STAY_S * 1000},
        "casos": cases,
        "aprovado": all(bool(record["passou"]) for record in records),
        "registros": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--cases", default="", help="casos separados por vírgula; vazio executa todos")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    selected = tuple(case for case in args.cases.split(",") if case) or tuple(CASES)
    result = run(args.repetitions, args.seed, selected)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "registros"}, ensure_ascii=False))
    return 0 if result["aprovado"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
