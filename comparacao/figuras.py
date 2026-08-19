#!/usr/bin/env python3
"""Gera diagramas de arquitetura e gráficos comparativos PNG."""
from __future__ import annotations

import argparse
import os
import shutil
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

# Evita tentativa de escrita em ~/.matplotlib quando executado em sandbox.
os.environ.setdefault("MPLCONFIGDIR", "/private/tmp/sdn-p4-matplotlib")
os.environ.setdefault("MPLBACKEND", "Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

import stats


ROOT = Path(__file__).resolve().parents[1]
FIGURES_DIR = ROOT / "comparacao" / "figuras"
COLORS = {"vlan_tradicional": "#e76f51", "dot1x_peap": "#457b9d", "colorless_tese": "#2a9d8f"}
LABELS = {"vlan_tradicional": "VLAN tradicional", "dot1x_peap": "802.1X / PEAP", "colorless_tese": "Colorless / tese"}


def _box(ax, xy, text, color="#e9ecef", width=0.20, height=0.12):
    patch = FancyBboxPatch(xy, width, height, boxstyle="round,pad=0.015", linewidth=1.3,
                           edgecolor="#264653", facecolor=color)
    ax.add_patch(patch)
    ax.text(xy[0] + width / 2, xy[1] + height / 2, text, ha="center", va="center", fontsize=8, wrap=True)
    return (xy[0] + width / 2, xy[1] + height / 2)


def _arrow(ax, start, end, text=""):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="->", mutation_scale=12, linewidth=1.1, color="#264653"))
    if text:
        ax.text((start[0] + end[0]) / 2, (start[1] + end[1]) / 2 + 0.025, text, ha="center", fontsize=7)


def _canvas(title: str):
    fig, ax = plt.subplots(figsize=(10, 5.4))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off"); ax.set_title(title, fontsize=14, weight="bold", pad=14)
    return fig, ax


def architecture_vlan(destination: Path) -> None:
    fig, ax = _canvas("Cenário 1 — VLAN estática por porta")
    admin = _box(ax, (0.03, 0.72), "Operador\nCLI manual", "#f4a261")
    s1 = _box(ax, (0.38, 0.62), "s1 BMv2\nport → VLAN", "#f1faee")
    s2 = _box(ax, (0.68, 0.62), "s2 BMv2\nport → VLAN", "#f1faee")
    _arrow(ax, (0.23, 0.78), (0.38, 0.68), "configura")
    _arrow(ax, (0.58, 0.68), (0.68, 0.68), "trunk 802.1Q")
    for x, label in ((0.28, "h1\nVLAN 10"), (0.47, "h2\nVLAN 20"), (0.63, "h3\nVLAN 10"), (0.84, "h4\nVLAN 20")):
        host = _box(ax, (x, 0.23), label, "#e9ecef", 0.13, 0.10)
        if x < 0.55:
            _arrow(ax, (x + 0.065, 0.33), (0.44 if x < 0.4 else 0.53, 0.62))
        else:
            _arrow(ax, (x + 0.065, 0.33), (0.74 if x < 0.75 else 0.83, 0.62))
    ax.text(0.5, 0.05, "Dispositivo desconhecido herda a VLAN da porta: limitação demonstrada em E-D.", ha="center", fontsize=9)
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def architecture_dot1x(destination: Path) -> None:
    fig, ax = _canvas("Cenário 2 — 802.1X/PEAP semântico + VLAN dinâmica")
    supp = _box(ax, (0.03, 0.45), "Supplicant\nEAPOL", "#e9ecef")
    sw = _box(ax, (0.29, 0.45), "BMv2\ndefault deny\nEAPOL exceção", "#f1faee")
    auth = _box(ax, (0.56, 0.45), "Authenticator\nPEAP/MSCHAPv2\nsemântico", "#a8dadc")
    db = _box(ax, (0.79, 0.45), "users.db\nRADIUS", "#f4a261", width=0.18)
    _arrow(ax, (0.23, 0.51), (0.29, 0.51), "EAPOL")
    _arrow(ax, (0.49, 0.51), (0.56, 0.51), "relay/eventos")
    _arrow(ax, (0.76, 0.54), (0.79, 0.54), "Access-Request")
    _arrow(ax, (0.79, 0.48), (0.76, 0.48), "Accept + VLAN")
    _arrow(ax, (0.56, 0.42), (0.49, 0.42), "session_policy")
    coa = _box(ax, (0.54, 0.15), "Detector → CoA\nVLAN 999", "#ffddd2")
    _arrow(ax, (0.64, 0.27), (0.66, 0.45), "CoA autenticado")
    ax.text(0.5, 0.05, "A simulação preserva a máquina de estados e atributos RADIUS; não implementa TLS/MSCHAPv2 interoperável.", ha="center", fontsize=8)
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def architecture_colorless(destination: Path) -> None:
    fig, ax = _canvas("Cenário 3 — Portas Colorless definidas por identidade")
    host = _box(ax, (0.04, 0.44), "Dispositivo\nporta variável", "#e9ecef")
    stage_a = _box(ax, (0.27, 0.57), "Estágio A\nHMAC token\n+ epoch", "#a8dadc")
    stage_b = _box(ax, (0.51, 0.57), "Estágio B\nRF 13 features\n→ DT P4", "#bde0fe")
    stage_c = _box(ax, (0.75, 0.57), "Estágio C/D2\nlimiar autônomo\n→ VLAN 999", "#ffddd2")
    cp = _box(ax, (0.42, 0.18), "Plano de controle\nregistro + política", "#f4a261")
    _arrow(ax, (0.24, 0.50), (0.27, 0.63), "identity shim")
    _arrow(ax, (0.47, 0.63), (0.51, 0.63))
    _arrow(ax, (0.71, 0.63), (0.75, 0.63))
    _arrow(ax, (0.48, 0.30), (0.37, 0.57))
    _arrow(ax, (0.57, 0.30), (0.61, 0.57))
    ax.text(0.40, 0.43, "tokens", ha="center", fontsize=8)
    ax.text(0.61, 0.43, "DT / thresholds", ha="center", fontsize=8)
    ax.text(0.5, 0.05, "A identidade não é a porta. D2 avalia limiares após sua janela temporal configurada (60 s no PoC copiado).", ha="center", fontsize=8)
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def boxplots(rows: List[dict], destination: Path) -> None:
    grouped: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row["event"] in ("E-A", "E-B", "E-C"):
            grouped[row["event"]][row["scenario"]].append(float(row["latency_ms"]))
    fig, axes = plt.subplots(1, 3, figsize=(15, 5.3), constrained_layout=True)
    for ax, event in zip(axes, ("E-A", "E-B", "E-C")):
        values = [grouped[event][scenario] for scenario in stats.SCENARIOS]
        plot = ax.boxplot(values, patch_artist=True, tick_labels=[LABELS[s] for s in stats.SCENARIOS], showmeans=True)
        for patch, scenario in zip(plot["boxes"], stats.SCENARIOS):
            patch.set_facecolor(COLORS[scenario]); patch.set_alpha(0.78)
        ax.set_title(f"{event}")
        ax.set_ylabel("latência lógica (ms)")
        ax.set_yscale("log")
        ax.grid(axis="y", alpha=0.25)
        ax.tick_params(axis="x", rotation=18)
    fig.suptitle("Distribuição de latência por evento (escala logarítmica)", fontsize=14, weight="bold")
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def blocking_rate(rows: List[dict], destination: Path) -> None:
    grouped: Dict[str, List[dict]] = defaultdict(list)
    for row in rows:
        if row["event"] == "E-D":
            grouped[row["scenario"]].append(row)
    rates = [sum(bool(row["blocked"]) for row in grouped[s]) / len(grouped[s]) for s in stats.SCENARIOS]
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    bars = ax.bar([LABELS[s] for s in stats.SCENARIOS], rates, color=[COLORS[s] for s in stats.SCENARIOS])
    ax.set_ylim(0, 1.08); ax.set_ylabel("taxa de bloqueio")
    ax.set_title("E-D — tentativa sem credencial/token válido")
    ax.grid(axis="y", alpha=0.25)
    for bar, rate in zip(bars, rates): ax.text(bar.get_x() + bar.get_width()/2, rate + 0.025, f"{rate:.0%}", ha="center", weight="bold")
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def reaction_window(rows: List[dict], destination: Path) -> None:
    data = defaultdict(list)
    for row in rows:
        if row["event"] == "E-C":
            data[row["scenario"]].append(float(row.get("end_to_end_reaction_ms", row["latency_ms"])))
    values = [data[s] for s in stats.SCENARIOS]
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    plot = ax.boxplot(values, patch_artist=True, tick_labels=[LABELS[s] for s in stats.SCENARIOS])
    for patch, scenario in zip(plot["boxes"], stats.SCENARIOS): patch.set_facecolor(COLORS[scenario]); patch.set_alpha(0.78)
    ax.set_yscale("log"); ax.set_ylabel("ms (detecção + enforcement quando disponível)")
    ax.set_title("E-C — reação ponta a ponta; D2 inclui janela temporal configurada")
    ax.grid(axis="y", alpha=0.25); ax.tick_params(axis="x", rotation=18)
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def run(all_runs: bool = False, output_dir: Path = FIGURES_DIR) -> List[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = stats.load_rows(all_runs)
    outputs = [
        output_dir / "arquitetura_vlan_tradicional.png", output_dir / "arquitetura_dot1x_peap.png",
        output_dir / "arquitetura_colorless_tese.png", output_dir / "boxplots_comparativos.png",
        output_dir / "taxa_bloqueio_e_d.png", output_dir / "reacao_e_c_ponta_a_ponta.png",
    ]
    architecture_vlan(outputs[0]); architecture_dot1x(outputs[1]); architecture_colorless(outputs[2])
    boxplots(rows, outputs[3]); blocking_rate(rows, outputs[4]); reaction_window(rows, outputs[5])
    # Cada laboratório também recebe sua própria figura de arquitetura, para
    # que seus READMEs permaneçam autoexplicativos fora da raiz do repositório.
    for scenario, source in zip(stats.SCENARIOS, outputs[:3]):
        target = stats.RESULT_DIRS[scenario].parent / "figuras" / "arquitetura.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description="Gera figuras da comparação")
    parser.add_argument("--all-runs", action="store_true"); parser.add_argument("--output-dir", type=Path, default=FIGURES_DIR)
    args = parser.parse_args()
    for path in run(args.all_runs, args.output_dir): print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
