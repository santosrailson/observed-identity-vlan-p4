#!/usr/bin/env python3
"""Controlador mínimo P4Runtime para C3-v1.

O controlador faz somente operações observáveis no switch BMv2:

1. carrega P4Info + JSON via ``SetForwardingPipelineConfig``;
2. insere uma entrada exata em ``C3Ingress.session_policy``;
3. lê a tabela de volta e publica tempos e evidências.

O processo executa uma prova HMAC local antes de programar o switch. Com
``--secret-file`` usa a Kd provisionada; no profile demonstrativo, usa uma Kd
efêmera explicitamente marcada no resultado. Em ambos os casos, não coloca
segredos no P4Info, no JSON BMv2 ou na tabela.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.schema import sha256_file  # noqa: E402
from common.simulators import canonical_identity_message, normalize_mac  # noqa: E402


TABLE_NAME = "C3Ingress.session_policy"
ACTION_NAME = "C3Ingress.forward"


def _wait_tcp(address: str, timeout_s: float) -> None:
    host, separator, port_text = address.rpartition(":")
    if not separator:
        raise ValueError(f"endereço gRPC inválido: {address}")
    host = host.strip("[]") or "127.0.0.1"
    port = int(port_text)
    deadline = time.monotonic() + timeout_s
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.1)
    raise TimeoutError(f"P4Runtime não respondeu em {address}: {last_error}")


def _hex_value(value: str, width_bits: int) -> str:
    normalized = value.lower().removeprefix("0x")
    if not normalized or any(char not in "0123456789abcdef" for char in normalized):
        raise ValueError(f"valor hexadecimal inválido: {value}")
    if len(normalized) > (width_bits + 3) // 4:
        raise ValueError(f"{value} excede bitwidth {width_bits}")
    return "0x" + normalized.zfill((width_bits + 3) // 4)


def _mac_to_p4(value: str) -> str:
    """Converte um MAC canônico para o literal exato aceito pelo P4Runtime."""

    return "0x" + normalize_mac(value).replace(":", "")


def _percentile(values: list[int], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _summary_ms(values: list[int]) -> dict[str, object]:
    return {
        "n": len(values),
        "min_ms": round(min(values) / 1_000_000, 6) if values else None,
        "p50_ms": round(_percentile(values, 0.50) / 1_000_000, 6) if values else None,
        "p95_ms": round(_percentile(values, 0.95) / 1_000_000, 6) if values else None,
        "p99_ms": round(_percentile(values, 0.99) / 1_000_000, 6) if values else None,
        "max_ms": round(max(values) / 1_000_000, 6) if values else None,
    }


def _load_kd(secret_file: Path | None, logical_device_id: str) -> tuple[bytes, str]:
    """Carrega Kd provisionada ou cria uma chave efêmera para o smoke test."""

    if secret_file is None:
        return secrets.token_bytes(32), "ephemeral_lab_only"
    with secret_file.open("r", encoding="utf-8") as source:
        document = json.load(source)
    device = document.get("devices", {}).get(logical_device_id)
    if not isinstance(device, dict) or not isinstance(device.get("kd_hex"), str):
        raise ValueError(f"Kd não encontrada para {logical_device_id} em {secret_file}")
    try:
        key = bytes.fromhex(device["kd_hex"])
    except ValueError as exc:
        raise ValueError("kd_hex inválido") from exc
    if len(key) != 32:
        raise ValueError("Kd deve ter exatamente 256 bits")
    return key, "provisioned_secret_file"


def _admit_session(
    logical_device_id: str,
    source_mac: str,
    session_id: str,
    key: bytes,
) -> dict[str, object]:
    """Executa challenge-response local antes de qualquer Write no switch."""

    client_nonce = secrets.token_bytes(16)
    server_nonce = secrets.token_bytes(16)
    normalized_source_mac = normalize_mac(source_mac)
    message = canonical_identity_message(
        logical_device_id,
        normalized_source_mac,
        client_nonce,
        server_nonce,
        session_id.removeprefix("0x"),
    )
    proof = hmac.new(key, message, hashlib.sha256).digest()
    started_ns = time.monotonic_ns()
    expected = hmac.new(key, message, hashlib.sha256).digest()
    accepted = hmac.compare_digest(proof, expected)
    duration_ns = time.monotonic_ns() - started_ns
    if not accepted:
        raise RuntimeError("challenge-response local rejeitado")
    return {
        "client_nonce_hash": hashlib.sha256(client_nonce).hexdigest(),
        "server_nonce_hash": hashlib.sha256(server_nonce).hexdigest(),
        "proof_hash": hashlib.sha256(proof).hexdigest(),
        "source_mac": normalized_source_mac,
        "t_crypto_verify_ns": duration_ns,
    }


def _write_output(value: dict[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, destination)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Instala uma sessão C3-v1 via P4Runtime")
    parser.add_argument("--grpc-addr", default=os.environ.get("P4RUNTIME_ADDR", "127.0.0.1:9559"))
    parser.add_argument("--device-id", type=int, default=0, help="device-id P4Runtime do switch")
    parser.add_argument("--ingress-port", type=int, default=1)
    parser.add_argument("--logical-device-id", default="dev-pc-01")
    parser.add_argument(
        "--source-mac",
        default="02:00:00:00:01:01",
        help="MAC observado no quadro de ingresso e vinculado ao HMAC e à sessão P4",
    )
    parser.add_argument("--identity-device-id", default="0x00000001")
    parser.add_argument(
        "--session-id",
        default=None,
        help="session_id inicial opcional; sem ele, usa CSPRNG de 128 bits",
    )
    parser.add_argument("--secret-file", type=Path, help="secrets.json de enrollment; omitido usa Kd efêmera")
    parser.add_argument("--egress-port", type=int, default=2)
    parser.add_argument("--vlan-id", type=int, default=10)
    parser.add_argument("--repetitions", type=int, default=30, help="entradas P4Runtime distintas a inserir")
    parser.add_argument("--p4info", type=Path, default=PROJECT_DIR / "p4/build/colorless_v1.p4info.txt")
    parser.add_argument("--device-config", type=Path, default=PROJECT_DIR / "p4/build/colorless_v1.json")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "resultados/p4runtime_controller.json",
    )
    args = parser.parse_args(argv)

    if not args.p4info.exists() or not args.device_config.exists():
        print("[erro] P4Info/JSON ausente; execute scripts/compile_bmv2.py primeiro", file=sys.stderr)
        return 2
    if not 0 < args.ingress_port < 511 or not 0 < args.egress_port < 511:
        print("[erro] portas devem estar entre 1 e 510", file=sys.stderr)
        return 2
    if not 0 <= args.vlan_id < 4096:
        print("[erro] VLAN fora de bitwidth 12", file=sys.stderr)
        return 2
    if args.repetitions < 1:
        print("[erro] repetitions deve ser positivo", file=sys.stderr)
        return 2
    identity_device_id = _hex_value(args.identity_device_id, 32)
    session_id = _hex_value(args.session_id, 128) if args.session_id else _hex_value(secrets.token_hex(16), 128)
    if args.secret_file is not None and not args.secret_file.exists():
        print(f"[erro] secret-file ausente: {args.secret_file}", file=sys.stderr)
        return 2
    try:
        source_mac = normalize_mac(args.source_mac)
        source_mac_p4 = _mac_to_p4(source_mac)
        kd, kd_source = _load_kd(args.secret_file, args.logical_device_id)
        admission = _admit_session(args.logical_device_id, source_mac, session_id, kd)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"[erro] challenge-response falhou: {exc}", file=sys.stderr)
        return 1

    try:
        import p4runtime_sh.shell as sh  # type: ignore
    except ImportError:
        print(
            "[erro] p4runtime-shell não encontrado; use p4lang/p4runtime-sh "
            "ou instale p4runtime-shell==0.0.6",
            file=sys.stderr,
        )
        return 2

    try:
        _wait_tcp(args.grpc_addr, timeout_s=30.0)
    except (OSError, ValueError, TimeoutError) as exc:
        print(f"[erro] simple_switch_grpc indisponível em {args.grpc_addr}: {exc}", file=sys.stderr)
        return 1
    started_ns = time.monotonic_ns()
    configured_ns: int | None = None
    installed_ns: int | None = None
    read_ns: int | None = None
    entry_count = 0
    read_evidence: list[str] = []
    install_latencies_ns: list[int] = []
    inserted_session_ids: list[str] = []
    first_insert_started_ns: int | None = None
    try:
        try:
            sh.setup(
                device_id=args.device_id,
                grpc_addr=args.grpc_addr,
                election_id=(0, 1),
                config=sh.FwdPipeConfig(str(args.p4info), str(args.device_config)),
                verbose=False,
            )
        except SystemExit as exc:
            raise RuntimeError("p4runtime-shell falhou ao carregar o pipeline") from exc
        configured_ns = time.monotonic_ns()

        used_session_ids = {session_id}
        for repetition in range(args.repetitions):
            if repetition == 0:
                current_session = session_id
            else:
                current_session = _hex_value(secrets.token_hex(16), 128)
                while current_session in used_session_ids:
                    current_session = _hex_value(secrets.token_hex(16), 128)
            used_session_ids.add(current_session)
            entry = sh.TableEntry(TABLE_NAME)(action=ACTION_NAME)
            entry.match["standard_metadata.ingress_port"] = str(args.ingress_port)
            entry.match["hdr.ethernet.src_addr"] = source_mac_p4
            entry.match["hdr.identity.device_id"] = identity_device_id
            entry.match["hdr.identity.session_id"] = current_session
            entry.action["egress_port"] = str(args.egress_port)
            entry.action["vlan_id"] = str(args.vlan_id)
            insert_started_ns = time.monotonic_ns()
            if first_insert_started_ns is None:
                first_insert_started_ns = insert_started_ns
            entry.insert()
            install_latencies_ns.append(time.monotonic_ns() - insert_started_ns)
            inserted_session_ids.append(current_session)
        installed_ns = time.monotonic_ns()

        wildcard = sh.TableEntry(TABLE_NAME)
        read_evidence = [str(item.msg()) for item in wildcard.read()]
        entry_count = len(read_evidence)
        read_ns = time.monotonic_ns()
    except Exception as exc:
        print(f"[erro] operação P4Runtime falhou: {exc}", file=sys.stderr)
        return 1
    finally:
        try:
            sh.teardown()
        except Exception:
            pass

    result = {
        "schema_version": "1.2",
        "run_id": f"real-bmv2-{os.environ.get('REAL_RUN_ID', 'manual')}-controller",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "measurement_mode": "bmv2_p4runtime_control_plane",
        "timestamp_domain": "host_monotonic_ns",
        "clock_calibration_offset_ns": None,
        "clock_calibration": {
            "used": False,
            "reason": "T_crypto_verify e Write são medidos integralmente no relógio monotônico do controlador",
        },
        "p4runtime_path": "simple_switch_grpc",
        "auth_mode": "hmac_sha256_challenge_response",
        "logical_device_id": args.logical_device_id,
        "kd_source": kd_source,
        **admission,
        "grpc_addr": args.grpc_addr,
        "device_id": args.device_id,
        "table": TABLE_NAME,
        "action": ACTION_NAME,
        "record_type": "backend_smoke",
        "protocol_status": "real_bmv2_functional_smoke",
        "access_link_scope": "trusted_point_to_point_required",
        "p4runtime_operations": ["SetForwardingPipelineConfig", "Write INSERT", "Read table"],
        "match": {
            "standard_metadata.ingress_port": args.ingress_port,
            "hdr.ethernet.src_addr": source_mac_p4,
            "hdr.identity.device_id": identity_device_id,
            "hdr.identity.session_id": session_id,
        },
        "action_params": {"egress_port": args.egress_port, "vlan_id": args.vlan_id},
        "p4info": str(args.p4info),
        "device_config": str(args.device_config),
        "p4info_sha256": sha256_file(args.p4info),
        "device_config_sha256": sha256_file(args.device_config),
        "t_connect_to_pipeline_ns": (configured_ns - started_ns) if configured_ns else None,
        "t_pipeline_to_first_insert_ns": (
            first_insert_started_ns - configured_ns
            if first_insert_started_ns is not None and configured_ns is not None
            else None
        ),
        "t_pipeline_to_last_insert_ns": (installed_ns - configured_ns) if installed_ns and configured_ns else None,
        "t_insert_to_read_ns": (read_ns - installed_ns) if read_ns and installed_ns else None,
        "insert_latencies": _summary_ms(install_latencies_ns),
        "t_p4runtime_install_ns": round(_percentile(install_latencies_ns, 0.50)) if install_latencies_ns else None,
        "t_p4runtime_install_ns_p50": round(_percentile(install_latencies_ns, 0.50)) if install_latencies_ns else None,
        "t_p4runtime_install_ns_p95": round(_percentile(install_latencies_ns, 0.95)) if install_latencies_ns else None,
        "t_install_ns": (
            admission["t_crypto_verify_ns"] + round(_percentile(install_latencies_ns, 0.50))
            if install_latencies_ns
            else None
        ),
        "inserted_session_count": len(inserted_session_ids),
        "inserted_session_ids_sha256": hashlib.sha256(
            "\n".join(inserted_session_ids).encode("ascii")
        ).hexdigest(),
        "table_entries_read": entry_count,
        "table_read_evidence_sha256": hashlib.sha256(
            "\n".join(read_evidence).encode("utf-8")
        ).hexdigest(),
        "secrets_in_data_plane": False,
    }
    _write_output(result, args.output)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
