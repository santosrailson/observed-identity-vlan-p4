#!/usr/bin/env python3
"""Gera diagramas de arquitetura e gráficos comparativos PNG."""
from __future__ import annotations

import argparse
import os
import shutil
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Evita tentativa de escrita em ~/.matplotlib quando executado em sandbox.
os.environ.setdefault("MPLCONFIGDIR", "/private/tmp/sdn-p4-matplotlib")
os.environ.setdefault("MPLBACKEND", "Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Rectangle

import stats


ROOT = Path(__file__).resolve().parents[1]
FIGURES_DIR = ROOT / "comparacao" / "figuras"
COLORS = {"vlan_tradicional": "#e76f51", "dot1x_peap": "#457b9d", "colorless_tese": "#2a9d8f"}
LABELS = {"vlan_tradicional": "VLAN tradicional", "dot1x_peap": "802.1X / PEAP", "colorless_tese": "Colorless / tese"}

PALETTE = {
    "canvas": "#F7F9FC",
    "ink": "#162B3A",
    "muted": "#607483",
    "line": "#B8C7D1",
    "panel": "#EEF3F7",
    "white": "#FFFFFF",
    "teal": "#147D8A",
    "blue": "#3168B3",
    "orange": "#D97724",
    "red": "#C74B4B",
    "green": "#3C8D68",
    "teal_tint": "#DFF2F3",
    "blue_tint": "#E3EEFA",
    "orange_tint": "#FFF0E2",
    "red_tint": "#FCE8E8",
    "green_tint": "#E5F4EC",
}


def _canvas(kicker: str, title: str, subtitle: str):
    """Cria uma base editorial comum para as três arquiteturas."""
    fig = plt.figure(figsize=(15.5, 8.7), facecolor=PALETTE["canvas"])
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.add_patch(Rectangle((0, 0.846), 1, 0.154, facecolor=PALETTE["white"], edgecolor="none", zorder=0))
    ax.text(0.045, 0.966, kicker.upper(), color=PALETTE["teal"], fontsize=9, weight="bold", va="top")
    ax.text(0.045, 0.925, title, color=PALETTE["ink"], fontsize=21, weight="bold", va="top")
    ax.text(0.045, 0.878, subtitle, color=PALETTE["muted"], fontsize=10.5, va="top")
    ax.add_patch(Rectangle((0.045, 0.845), 0.91, 0.0023, facecolor="#D8E2E9", edgecolor="none"))
    return fig, ax


def _panel(ax, x: float, y: float, width: float, height: float, label: str, detail: str = "") -> None:
    ax.add_patch(
        FancyBboxPatch(
            (x, y), width, height, boxstyle="round,pad=0.008,rounding_size=0.018",
            linewidth=0.8, edgecolor="#D8E2E9", facecolor=PALETTE["panel"], zorder=0,
        )
    )
    ax.text(x + 0.017, y + height - 0.026, label.upper(), fontsize=8.3, weight="bold", color=PALETTE["muted"], va="top")
    if detail:
        ax.text(x + width - 0.017, y + height - 0.026, detail, fontsize=7.8, color=PALETTE["muted"], ha="right", va="top")


def _card(
    ax,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    body: str,
    *,
    accent: str,
    icon: str,
    footer: str = "",
) -> None:
    """Cartão de componente com sombra, ícone e hierarquia tipográfica."""
    ax.add_patch(
        FancyBboxPatch(
            (x + 0.006, y - 0.008), width, height, boxstyle="round,pad=0.008,rounding_size=0.016",
            linewidth=0, facecolor="#A9B8C4", alpha=0.18, zorder=1,
        )
    )
    ax.add_patch(
        FancyBboxPatch(
            (x, y), width, height, boxstyle="round,pad=0.008,rounding_size=0.016",
            linewidth=0.95, edgecolor="#D4E0E8", facecolor=PALETTE["white"], zorder=2,
        )
    )
    ax.add_patch(Rectangle((x, y), 0.012, height, facecolor=accent, edgecolor="none", zorder=3))
    icon_center = (x + 0.048, y + height - 0.052)
    ax.add_patch(Circle(icon_center, 0.022, facecolor=accent, edgecolor="none", zorder=4))
    ax.text(*icon_center, icon, color="white", fontsize=7.3, weight="bold", ha="center", va="center", zorder=5)
    text_x = x + 0.082
    ax.text(text_x, y + height - 0.034, title, color=PALETTE["ink"], fontsize=10.3, weight="bold", va="top", zorder=5)
    ax.text(text_x, y + height - 0.082, body, color=PALETTE["muted"], fontsize=8.6, va="top", linespacing=1.32, zorder=5)
    if footer:
        ax.text(text_x, y + 0.022, footer, color=accent, fontsize=7.7, weight="bold", va="bottom", zorder=5)


def _host(ax, x: float, y: float, name: str, vlan: str, *, color: str) -> None:
    width, height = 0.125, 0.112
    ax.add_patch(
        FancyBboxPatch(
            (x + 0.004, y - 0.006), width, height, boxstyle="round,pad=0.007,rounding_size=0.014",
            linewidth=0, facecolor="#A9B8C4", alpha=0.14, zorder=1,
        )
    )
    ax.add_patch(
        FancyBboxPatch(
            (x, y), width, height, boxstyle="round,pad=0.007,rounding_size=0.014",
            linewidth=0.9, edgecolor="#D4E0E8", facecolor=PALETTE["white"], zorder=2,
        )
    )
    ax.add_patch(Circle((x + 0.027, y + 0.073), 0.016, facecolor=color, edgecolor="none", zorder=3))
    ax.text(x + 0.05, y + 0.075, name, color=PALETTE["ink"], fontsize=9.2, weight="bold", va="center", zorder=4)
    ax.text(x + 0.027, y + 0.034, vlan, color=color, fontsize=8.1, weight="bold", va="center", zorder=4)


def _arrow(
    ax,
    start: Tuple[float, float],
    end: Tuple[float, float],
    label: str = "",
    *,
    color: Optional[str] = None,
    control: bool = False,
    label_xy: Optional[Tuple[float, float]] = None,
    rad: float = 0.0,
) -> None:
    color = color or PALETTE["ink"]
    patch = FancyArrowPatch(
        start,
        end,
        arrowstyle="-|>",
        mutation_scale=13,
        linewidth=1.55,
        linestyle=(0, (4, 3)) if control else "solid",
        color=color,
        connectionstyle=f"arc3,rad={rad}",
        zorder=6,
    )
    ax.add_patch(patch)
    if label:
        lx, ly = label_xy or ((start[0] + end[0]) / 2, (start[1] + end[1]) / 2 + 0.024)
        ax.text(
            lx, ly, label, ha="center", va="center", fontsize=7.8, color=color, weight="bold", zorder=7,
            bbox={"boxstyle": "round,pad=0.20", "facecolor": PALETTE["canvas"], "edgecolor": "none", "alpha": 0.97},
        )


def _link(ax, start: Tuple[float, float], end: Tuple[float, float], *, color: str = "#9EB2BF") -> None:
    ax.plot([start[0], end[0]], [start[1], end[1]], color=color, linewidth=1.35, solid_capstyle="round", zorder=1)


def _footer(ax, title: str, text: str, *, tone: str = "orange") -> None:
    tones = {
        "orange": (PALETTE["orange_tint"], PALETTE["orange"]),
        "red": (PALETTE["red_tint"], PALETTE["red"]),
        "teal": (PALETTE["teal_tint"], PALETTE["teal"]),
    }
    fill, accent = tones[tone]
    x, y, width, height = 0.045, 0.055, 0.91, 0.090
    ax.add_patch(
        FancyBboxPatch(
            (x, y), width, height, boxstyle="round,pad=0.008,rounding_size=0.014",
            linewidth=0, facecolor=fill, zorder=0,
        )
    )
    ax.add_patch(Rectangle((x, y), 0.010, height, facecolor=accent, edgecolor="none", zorder=1))
    ax.text(x + 0.028, y + height - 0.026, title, color=accent, fontsize=8.6, weight="bold", va="top")
    ax.text(x + 0.028, y + 0.025, text, color=PALETTE["ink"], fontsize=9.1, va="bottom")


def _save(fig, destination: Path) -> None:
    fig.savefig(destination, dpi=180, facecolor=fig.get_facecolor())
    plt.close(fig)


def architecture_vlan(destination: Path) -> None:
    fig, ax = _canvas(
        "Arquitetura comparativa · cenário 1",
        "VLAN estática por porta",
        "Controle dependente da localização física · dois switches BMv2 · trunk IEEE 802.1Q",
    )
    _panel(ax, 0.275, 0.225, 0.680, 0.565, "Plano de dados", "VLAN definida manualmente por porta")
    _card(ax, 0.055, 0.585, 0.178, 0.154, "Operador de rede", "CLI manual\nconfigura porta e ACL", accent=PALETTE["orange"], icon="CLI", footer="operações humanas")
    _card(ax, 0.346, 0.585, 0.235, 0.154, "s1 · BMv2", "port → VLAN\nACL e FDB estáticas", accent=PALETTE["teal"], icon="P4", footer="portas access")
    _card(ax, 0.680, 0.585, 0.235, 0.154, "s2 · BMv2", "port → VLAN\nACL e FDB estáticas", accent=PALETTE["teal"], icon="P4", footer="portas access")
    _arrow(ax, (0.233, 0.660), (0.346, 0.660), "configuração manual", color=PALETTE["orange"], control=True, label_xy=(0.286, 0.698))
    _arrow(ax, (0.581, 0.660), (0.680, 0.660), "TRUNK · 802.1Q", color=PALETTE["blue"], label_xy=(0.631, 0.702))
    _host(ax, 0.342, 0.337, "h1", "VLAN 10", color=PALETTE["blue"])
    _host(ax, 0.474, 0.337, "h2", "VLAN 20", color=PALETTE["orange"])
    _host(ax, 0.676, 0.337, "h3", "VLAN 10", color=PALETTE["blue"])
    _host(ax, 0.808, 0.337, "h4", "VLAN 20", color=PALETTE["orange"])
    _link(ax, (0.404, 0.449), (0.412, 0.585))
    _link(ax, (0.536, 0.449), (0.517, 0.585))
    _link(ax, (0.738, 0.449), (0.745, 0.585))
    _link(ax, (0.870, 0.449), (0.850, 0.585))
    ax.text(0.304, 0.285, "VLAN 10", color=PALETTE["blue"], fontsize=7.8, weight="bold")
    ax.text(0.399, 0.285, "VLAN 20", color=PALETTE["orange"], fontsize=7.8, weight="bold")
    ax.text(0.514, 0.285, "troca de porta = reconfiguração", color=PALETTE["muted"], fontsize=7.8)
    _footer(
        ax,
        "E-D · Limitação demonstrada",
        "Um dispositivo desconhecido herda a VLAN da porta física; a política não acompanha a identidade do equipamento.",
        tone="orange",
    )
    _save(fig, destination)


def architecture_dot1x(destination: Path) -> None:
    fig, ax = _canvas(
        "Arquitetura comparativa · cenário 2",
        "802.1X / PEAP com VLAN dinâmica",
        "NAC semântico com default deny, RADIUS e Change of Authorization (CoA)",
    )
    _panel(ax, 0.045, 0.405, 0.910, 0.360, "Caminho de autenticação", "enforcement P4 + decisão de acesso")
    _card(ax, 0.075, 0.530, 0.172, 0.145, "Supplicant", "EAPOL\nidentidade do usuário", accent=PALETTE["blue"], icon="EAP", footer="dispositivo de acesso")
    _card(ax, 0.300, 0.530, 0.202, 0.145, "Switch · BMv2", "default deny\nexceção somente EAPOL", accent=PALETTE["teal"], icon="P4", footer="session_policy")
    _card(ax, 0.555, 0.530, 0.202, 0.145, "Authenticator", "PEAP/MSCHAPv2\nmodelo de estados", accent=PALETTE["teal"], icon="AAA", footer="decisão de sessão")
    _card(ax, 0.810, 0.530, 0.145, 0.145, "RADIUS", "users.db\ncredenciais", accent=PALETTE["orange"], icon="DB", footer="VLAN dinâmica")
    _arrow(ax, (0.247, 0.603), (0.300, 0.603), "EAPOL · 0x888E", color=PALETTE["blue"], label_xy=(0.274, 0.642))
    _arrow(ax, (0.502, 0.603), (0.555, 0.603), "relay / evento", color=PALETTE["teal"], label_xy=(0.529, 0.642))
    _arrow(ax, (0.757, 0.632), (0.810, 0.632), "Access-Request", color=PALETTE["orange"], label_xy=(0.784, 0.692))
    _arrow(ax, (0.810, 0.568), (0.757, 0.568), "Accept · VLAN", color=PALETTE["green"], label_xy=(0.784, 0.522))
    _arrow(ax, (0.612, 0.530), (0.455, 0.530), "instala session_policy", color=PALETTE["teal"], control=True, label_xy=(0.535, 0.488))
    _card(ax, 0.405, 0.270, 0.236, 0.118, "Monitor de segurança", "port scan detectado\nsolicita isolamento", accent=PALETTE["red"], icon="!")
    _arrow(ax, (0.641, 0.329), (0.656, 0.530), "CoA autenticado · VLAN 999", color=PALETTE["red"], control=True, label_xy=(0.732, 0.420), rad=0.12)
    ax.text(0.060, 0.333, "A porta permanece bloqueada até o\nAccess-Accept instalar a sessão.", color=PALETTE["muted"], fontsize=8.5, linespacing=1.35)
    _panel(ax, 0.045, 0.160, 0.910, 0.075, "Máquina de estados", "movimento de porta exige nova autenticação")
    states = [
        (0.075, 0.180, 0.145, "UNAUTHORIZED", PALETTE["red_tint"], PALETTE["red"]),
        (0.248, 0.180, 0.110, "IDENTITY", PALETTE["blue_tint"], PALETTE["blue"]),
        (0.386, 0.180, 0.100, "PEAP", PALETTE["teal_tint"], PALETTE["teal"]),
        (0.514, 0.180, 0.138, "AUTHORIZED", PALETTE["green_tint"], PALETTE["green"]),
        (0.680, 0.180, 0.225, "QUARANTINED · VLAN 999", PALETTE["red_tint"], PALETTE["red"]),
    ]
    for x, _, width, label, fill, color in states:
        ax.add_patch(FancyBboxPatch((x, 0.166), width, 0.027, boxstyle="round,pad=0.006,rounding_size=0.012", linewidth=0, facecolor=fill, zorder=2))
        ax.text(x + width / 2, 0.1795, label, ha="center", va="center", fontsize=7.4, color=color, weight="bold", zorder=3)
    for left, right in zip(states, states[1:]):
        _arrow(ax, (left[0] + left[2], 0.1795), (right[0], 0.1795), color=PALETTE["line"])
    _footer(
        ax,
        "Escopo do laboratório",
        "A máquina de estados e os atributos RADIUS são modelados de forma determinística; não é uma pilha TLS/PEAP interoperável.",
        tone="teal",
    )
    _save(fig, destination)


def architecture_colorless(destination: Path) -> None:
    fig, ax = _canvas(
        "Arquitetura comparativa · cenário 3",
        "Portas Colorless definidas por identidade",
        "Identidade independente da porta · HMAC/epoch · RF destilado em P4 · quarentena D2 no plano de dados",
    )
    _panel(ax, 0.045, 0.405, 0.910, 0.360, "Pipeline P4 · plano de dados", "o caminho de decisão acompanha a identidade")
    _card(ax, 0.075, 0.518, 0.176, 0.146, "Dispositivo", "porta física variável\nidentidade no pacote", accent=PALETTE["blue"], icon="DEV", footer="mobilidade E-B")
    _card(ax, 0.316, 0.518, 0.180, 0.146, "Estágio A", "token HMAC\n+ epoch anti-replay", accent=PALETTE["teal"], icon="A", footer="classificação de identidade")
    _card(ax, 0.555, 0.518, 0.180, 0.146, "Estágio B", "RF · 13 sinais\nárvore de decisão P4", accent=PALETTE["blue"], icon="B", footer="perfil temporal")
    _card(ax, 0.794, 0.518, 0.160, 0.146, "Estágio C / D2", "limiar local\nquarentena → VLAN 999", accent=PALETTE["red"], icon="D2", footer="enforcement autônomo")
    _arrow(ax, (0.251, 0.591), (0.316, 0.591), "identity shim", color=PALETTE["blue"], label_xy=(0.284, 0.642))
    _arrow(ax, (0.496, 0.591), (0.555, 0.591), "identidade + telemetria", color=PALETTE["teal"], label_xy=(0.526, 0.642))
    _arrow(ax, (0.735, 0.591), (0.794, 0.591), "classe / limiares", color=PALETTE["red"], label_xy=(0.764, 0.642))
    _card(ax, 0.345, 0.255, 0.320, 0.125, "Plano de controle", "registro de dispositivos\npolítica e thresholds", accent=PALETTE["orange"], icon="CP")
    _arrow(ax, (0.455, 0.380), (0.406, 0.518), "emite token", color=PALETTE["orange"], control=True, label_xy=(0.380, 0.434), rad=-0.08)
    _arrow(ax, (0.568, 0.380), (0.645, 0.518), "instala DT / thresholds", color=PALETTE["orange"], control=True, label_xy=(0.638, 0.434), rad=0.08)
    ax.text(0.075, 0.458, "Mudança de porta\nnão exige reconfiguração.", color=PALETTE["muted"], fontsize=8.4, linespacing=1.35)
    _footer(
        ax,
        "E-C · Quarentena no plano de dados",
        "Após a janela temporal configurada, D2 aplica o limiar localmente e move a identidade para a VLAN 999 sem round-trip ao controlador.",
        tone="red",
    )
    _save(fig, destination)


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
