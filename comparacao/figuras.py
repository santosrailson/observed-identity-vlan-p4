#!/usr/bin/env python3
"""Gera diagramas de arquitetura e gráficos comparativos PNG."""
from __future__ import annotations

import argparse
import os
import shutil
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
from typing import Dict, List, Optional, Tuple

# Evita tentativa de escrita em ~/.matplotlib quando executado em sandbox.
os.environ.setdefault("MPLCONFIGDIR", "/private/tmp/sdn-p4-matplotlib")
os.environ.setdefault("MPLBACKEND", "Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import to_rgb
from matplotlib.patches import Circle, Ellipse, FancyArrowPatch, FancyBboxPatch, Rectangle

import stats


ROOT = Path(__file__).resolve().parents[1]
FIGURES_DIR = ROOT / "comparacao" / "figuras"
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
    """Cria uma base editorial comum para as arquiteturas do laboratório."""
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


def _draw_icon(ax, cx: float, cy: float, kind: str, color: str, size: float = 0.032) -> None:
    """Desenha pictogramas vetoriais simples, sem depender de fontes externas."""

    edge = color
    fill = (*to_rgb(color), 0.14)
    if kind == "pc":
        ax.add_patch(Rectangle((cx - size * 0.90, cy - size * 0.42), size * 1.80, size * 0.86, facecolor=fill, edgecolor=edge, linewidth=1.1, zorder=4))
        ax.plot([cx, cx], [cy - size * 0.42, cy - size * 0.72], color=edge, linewidth=1.0, zorder=4)
        ax.plot([cx - size * 0.45, cx + size * 0.45], [cy - size * 0.72, cy - size * 0.72], color=edge, linewidth=1.0, zorder=4)
    elif kind == "switch":
        ax.add_patch(FancyBboxPatch((cx - size * 1.15, cy - size * 0.40), size * 2.30, size * 0.80, boxstyle="round,pad=0.002,rounding_size=0.006", facecolor=fill, edgecolor=edge, linewidth=1.1, zorder=4))
        for index in range(4):
            port_x = cx - size * 0.82 + index * size * 0.48
            ax.add_patch(Circle((port_x, cy), size * 0.085, facecolor=edge, edgecolor="none", zorder=5))
        ax.plot([cx - size * 0.78, cx + size * 0.78], [cy - size * 0.22, cy - size * 0.22], color=edge, linewidth=0.8, zorder=5)
    elif kind in {"server", "radius", "controller"}:
        for offset in (-0.48, 0.0, 0.48):
            ax.add_patch(FancyBboxPatch((cx - size * 0.92, cy + offset * size * 0.45 - size * 0.16), size * 1.84, size * 0.30, boxstyle="round,pad=0.002,rounding_size=0.004", facecolor=fill, edgecolor=edge, linewidth=0.9, zorder=4))
            ax.add_patch(Circle((cx - size * 0.68, cy + offset * size * 0.45), size * 0.045, facecolor=edge, edgecolor="none", zorder=5))
            ax.plot([cx - size * 0.40, cx + size * 0.70], [cy + offset * size * 0.45, cy + offset * size * 0.45], color=edge, linewidth=0.65, zorder=5)
        if kind == "controller":
            ax.plot([cx - size * 1.34, cx - size * 0.98], [cy, cy], color=edge, linewidth=0.9, zorder=4)
            ax.plot([cx + size * 0.98, cx + size * 1.34], [cy, cy], color=edge, linewidth=0.9, zorder=4)
    elif kind == "device":
        ax.add_patch(FancyBboxPatch((cx - size * 0.58, cy - size * 0.88), size * 1.16, size * 1.76, boxstyle="round,pad=0.003,rounding_size=0.012", facecolor=fill, edgecolor=edge, linewidth=1.1, zorder=4))
        ax.plot([cx - size * 0.28, cx + size * 0.28], [cy + size * 0.60, cy + size * 0.60], color=edge, linewidth=0.75, zorder=5)
        ax.add_patch(Circle((cx, cy - size * 0.62), size * 0.09, facecolor=edge, edgecolor="none", zorder=5))
    elif kind == "iot":
        ax.add_patch(Circle((cx, cy - size * 0.05), size * 0.62, facecolor=fill, edgecolor=edge, linewidth=1.1, zorder=4))
        ax.add_patch(Circle((cx, cy - size * 0.05), size * 0.16, facecolor=edge, edgecolor="none", zorder=5))
        ax.plot([cx, cx], [cy + size * 0.57, cy + size * 0.95], color=edge, linewidth=1.0, zorder=4)
        ax.add_patch(Circle((cx, cy + size * 1.04), size * 0.08, facecolor=edge, edgecolor="none", zorder=5))
    elif kind == "printer":
        ax.add_patch(FancyBboxPatch((cx - size * 0.85, cy - size * 0.45), size * 1.70, size * 0.85, boxstyle="round,pad=0.002,rounding_size=0.006", facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
        ax.add_patch(Rectangle((cx - size * 0.55, cy + size * 0.30), size * 1.10, size * 0.55, facecolor=PALETTE["white"], edgecolor=edge, linewidth=0.9, zorder=5))
        ax.plot([cx - size * 0.42, cx + size * 0.42], [cy - size * 0.14, cy - size * 0.14], color=edge, linewidth=0.7, zorder=5)
    elif kind == "operator":
        ax.add_patch(Circle((cx, cy + size * 0.45), size * 0.30, facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
        ax.add_patch(FancyBboxPatch((cx - size * 0.65, cy - size * 0.68), size * 1.30, size * 0.65, boxstyle="round,pad=0.004,rounding_size=0.012", facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
    elif kind == "monitor":
        ax.add_patch(Ellipse((cx, cy), size * 1.30, size * 0.78, facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
        ax.add_patch(Circle((cx, cy), size * 0.20, facecolor=edge, edgecolor="none", zorder=5))
    elif kind == "compiler":
        ax.add_patch(FancyBboxPatch((cx - size * 0.78, cy - size * 0.78), size * 1.56, size * 1.56, boxstyle="round,pad=0.003,rounding_size=0.008", facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
        ax.plot([cx - size * 0.40, cx - size * 0.15, cx - size * 0.40], [cy + size * 0.28, cy, cy - size * 0.28], color=edge, linewidth=1.0, zorder=5)
        ax.plot([cx + size * 0.15, cx + size * 0.40], [cy + size * 0.28, cy + size * 0.28], color=edge, linewidth=1.0, zorder=5)
    elif kind == "table":
        ax.add_patch(FancyBboxPatch((cx - size * 0.92, cy - size * 0.70), size * 1.84, size * 1.40, boxstyle="round,pad=0.003,rounding_size=0.006", facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
        ax.plot([cx - size * 0.92, cx + size * 0.92], [cy + size * 0.18, cy + size * 0.18], color=edge, linewidth=0.8, zorder=5)
        ax.plot([cx - size * 0.30, cx - size * 0.30], [cy - size * 0.70, cy + size * 0.70], color=edge, linewidth=0.8, zorder=5)
        ax.plot([cx + size * 0.30, cx + size * 0.30], [cy - size * 0.70, cy + size * 0.70], color=edge, linewidth=0.8, zorder=5)
    elif kind == "probe":
        ax.add_patch(Rectangle((cx - size * 0.85, cy - size * 0.42), size * 1.70, size * 0.84, facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))
        ax.arrow(cx - size * 0.42, cy, size * 0.84, 0, width=size * 0.025, head_width=size * 0.25, head_length=size * 0.22, color=edge, length_includes_head=True, zorder=5)
    else:
        ax.add_patch(Circle((cx, cy), size * 0.62, facecolor=fill, edgecolor=edge, linewidth=1.0, zorder=4))


def _real_node(
    ax,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    body: str,
    *,
    accent: str,
    kind: str,
    footer: str = "",
) -> None:
    """Cartão de topologia com pictograma operacional."""

    ax.add_patch(FancyBboxPatch((x + 0.005, y - 0.007), width, height, boxstyle="round,pad=0.007,rounding_size=0.014", linewidth=0, facecolor="#A9B8C4", alpha=0.18, zorder=1))
    ax.add_patch(FancyBboxPatch((x, y), width, height, boxstyle="round,pad=0.007,rounding_size=0.014", linewidth=0.9, edgecolor="#D4E0E8", facecolor=PALETTE["white"], zorder=2))
    ax.add_patch(Rectangle((x, y), 0.010, height, facecolor=accent, edgecolor="none", zorder=3))
    _draw_icon(ax, x + 0.047, y + height * 0.54, kind, accent, size=min(0.030, height * 0.23))
    text_x = x + 0.082
    ax.text(text_x, y + height - 0.026, title, color=PALETTE["ink"], fontsize=8.9, weight="bold", va="top", zorder=5)
    ax.text(text_x, y + height - 0.064, body, color=PALETTE["muted"], fontsize=7.25, va="top", linespacing=1.22, zorder=5)
    if footer:
        ax.text(text_x, y + 0.016, footer, color=accent, fontsize=6.9, weight="bold", va="bottom", zorder=5)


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
    _panel(ax, 0.045, 0.245, 0.910, 0.545, "Topologia de acesso", "porta física → VLAN configurada")
    _real_node(ax, 0.070, 0.625, 0.190, 0.120, "Operador", "CLI / ACL\nconfiguração manual", accent=PALETTE["orange"], kind="operator", footer="plano de gestão")
    _real_node(ax, 0.300, 0.610, 0.245, 0.140, "s1 · switch P4", "portas access\nVLAN por porta", accent=PALETTE["teal"], kind="switch", footer="BMv2 · static_vlan.p4")
    _real_node(ax, 0.640, 0.610, 0.245, 0.140, "s2 · switch P4", "portas access\nVLAN por porta", accent=PALETTE["teal"], kind="switch", footer="BMv2 · static_vlan.p4")
    _arrow(ax, (0.260, 0.690), (0.300, 0.690), "porta → VLAN", color=PALETTE["orange"], control=True, label_xy=(0.281, 0.737))
    _arrow(ax, (0.260, 0.665), (0.640, 0.690), color=PALETTE["orange"], control=True, rad=-0.10)
    _arrow(ax, (0.545, 0.680), (0.640, 0.680), "TRUNK · 802.1Q", color=PALETTE["blue"], label_xy=(0.592, 0.730))
    _real_node(ax, 0.070, 0.350, 0.190, 0.120, "PC-01", "p1 · access\nVLAN 10", accent=PALETTE["blue"], kind="pc")
    _real_node(ax, 0.285, 0.350, 0.190, 0.120, "IoT-02", "p2 · access\nVLAN 20", accent=PALETTE["orange"], kind="iot")
    _real_node(ax, 0.500, 0.350, 0.190, 0.120, "PC-03", "p3 · access\nVLAN 10", accent=PALETTE["blue"], kind="pc")
    _real_node(ax, 0.715, 0.350, 0.190, 0.120, "Printer-04", "p4 · access\nVLAN 20", accent=PALETTE["orange"], kind="printer")
    _link(ax, (0.260, 0.410), (0.350, 0.610), color=PALETTE["blue"])
    _link(ax, (0.475, 0.410), (0.445, 0.610), color=PALETTE["orange"])
    _link(ax, (0.690, 0.410), (0.690, 0.610), color=PALETTE["blue"])
    _link(ax, (0.905, 0.410), (0.820, 0.610), color=PALETTE["orange"])
    ax.text(0.250, 0.315, "VLAN 10 · usuários", color=PALETTE["blue"], fontsize=7.8, weight="bold")
    ax.text(0.475, 0.315, "VLAN 20 · IoT / impressão", color=PALETTE["orange"], fontsize=7.8, weight="bold")
    ax.text(0.690, 0.315, "troca de porta = reconfiguração", color=PALETTE["muted"], fontsize=7.8, ha="center")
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
    _panel(ax, 0.045, 0.270, 0.910, 0.520, "Topologia NAC", "enforcement P4 + decisão de acesso")
    _real_node(ax, 0.070, 0.600, 0.190, 0.120, "Supplicant", "EAPOL\nidentidade do usuário", accent=PALETTE["blue"], kind="pc", footer="dispositivo de acesso")
    _real_node(ax, 0.305, 0.600, 0.210, 0.120, "s1 · switch P4", "default deny\nexceção EAPOL", accent=PALETTE["teal"], kind="switch", footer="session_policy")
    _real_node(ax, 0.565, 0.600, 0.190, 0.120, "Authenticator", "PEAP / TLS / MAB\nmáquina de estados", accent=PALETTE["teal"], kind="controller", footer="decisão de sessão")
    _real_node(ax, 0.790, 0.600, 0.165, 0.120, "RADIUS", "users.db\nVLAN attrs", accent=PALETTE["orange"], kind="radius", footer="AAA")
    _arrow(ax, (0.260, 0.660), (0.305, 0.660), "EAPOL", color=PALETTE["blue"], label_xy=(0.283, 0.705))
    _arrow(ax, (0.515, 0.660), (0.565, 0.660), "relay", color=PALETTE["teal"], label_xy=(0.540, 0.705))
    _arrow(ax, (0.755, 0.690), (0.790, 0.690), "Request", color=PALETTE["orange"], label_xy=(0.772, 0.737))
    _arrow(ax, (0.790, 0.630), (0.755, 0.630), "Accept · VLAN", color=PALETTE["green"], label_xy=(0.772, 0.585))
    _arrow(ax, (0.660, 0.600), (0.430, 0.600), "instala política", color=PALETTE["teal"], control=True, label_xy=(0.545, 0.555))
    _real_node(ax, 0.395, 0.400, 0.245, 0.130, "Monitor de segurança", "port scan detectado\nsolicita isolamento", accent=PALETTE["red"], kind="monitor")
    _arrow(ax, (0.640, 0.465), (0.680, 0.600), "CoA · VLAN 999", color=PALETTE["red"], control=True, label_xy=(0.735, 0.535), rad=0.12)
    ax.text(0.070, 0.465, "A porta permanece bloqueada até o\nAccess-Accept instalar a sessão.", color=PALETTE["muted"], fontsize=8.5, linespacing=1.35)
    _panel(ax, 0.045, 0.190, 0.910, 0.065, "Máquina de estados", "movimento de porta exige nova autenticação")
    states = [
        (0.075, 0.207, 0.145, "UNAUTHORIZED", PALETTE["red_tint"], PALETTE["red"]),
        (0.248, 0.207, 0.110, "IDENTITY", PALETTE["blue_tint"], PALETTE["blue"]),
        (0.386, 0.207, 0.100, "PEAP", PALETTE["teal_tint"], PALETTE["teal"]),
        (0.514, 0.207, 0.138, "AUTHORIZED", PALETTE["green_tint"], PALETTE["green"]),
        (0.680, 0.207, 0.225, "QUARANTINED · VLAN 999", PALETTE["red_tint"], PALETTE["red"]),
    ]
    for x, _, width, label, fill, color in states:
        ax.add_patch(FancyBboxPatch((x, 0.196), width, 0.027, boxstyle="round,pad=0.006,rounding_size=0.012", linewidth=0, facecolor=fill, zorder=2))
        ax.text(x + width / 2, 0.2095, label, ha="center", va="center", fontsize=7.4, color=color, weight="bold", zorder=3)
    for left, right in zip(states, states[1:]):
        _arrow(ax, (left[0] + left[2], 0.2095), (right[0], 0.2095), color=PALETTE["line"])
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
        "Segmentação de VLANs por identidade criptográfica",
        "Plano de dados P4 · challenge-response · sessão ligada à porta no caminho rápido",
    )
    _panel(ax, 0.045, 0.255, 0.910, 0.535, "Topologia orientada à identidade", "controle separado do encaminhamento")
    _real_node(ax, 0.070, 0.630, 0.190, 0.115, "Compilador", "colorless_v1.p4\nJSON + P4Info", accent=PALETTE["orange"], kind="compiler", footer="p4c")
    _real_node(ax, 0.320, 0.600, 0.230, 0.145, "Controlador", "HMAC / P4Runtime\nupsert de sessão", accent=PALETTE["blue"], kind="controller", footer="Kd fora do switch")
    _real_node(ax, 0.620, 0.565, 0.270, 0.165, "s1 · simple_switch_grpc", "session_policy\nforward · default drop", accent=PALETTE["teal"], kind="switch", footer="C3Ingress · portas 1/2")
    _arrow(ax, (0.260, 0.685), (0.320, 0.685), "compile", color=PALETTE["orange"], label_xy=(0.290, 0.730))
    _arrow(ax, (0.550, 0.670), (0.620, 0.670), "P4Runtime", color=PALETTE["blue"], control=True, label_xy=(0.585, 0.720))
    _real_node(ax, 0.070, 0.350, 0.205, 0.115, "PC-01", "p4h1 · porta 1\nVLAN 10", accent=PALETTE["blue"], kind="pc")
    _real_node(ax, 0.730, 0.350, 0.205, 0.115, "Servidor", "p4h2 · porta 2\nVLAN 10", accent=PALETTE["green"], kind="server")
    _link(ax, (0.275, 0.407), (0.620, 0.600), color=PALETTE["blue"])
    _link(ax, (0.890, 0.600), (0.730, 0.407), color=PALETTE["green"])
    _arrow(ax, (0.275, 0.407), (0.620, 0.600), "identity header", color=PALETTE["blue"], label_xy=(0.430, 0.500))
    _arrow(ax, (0.890, 0.600), (0.730, 0.407), "forward", color=PALETTE["green"], label_xy=(0.820, 0.505))
    _arrow(ax, (0.435, 0.600), (0.170, 0.465), "challenge + HMAC", color=PALETTE["orange"], control=True, label_xy=(0.290, 0.555), rad=0.10)
    _real_node(ax, 0.340, 0.270, 0.355, 0.120, "Contrato de lookup", "(porta, device_id, session_id)\n→ VLAN / forward", accent=PALETTE["red"], kind="table", footer="match exato no fast path")
    ax.text(0.070, 0.285, "E-B\nreattach", color=PALETTE["muted"], fontsize=8.2, weight="bold", linespacing=1.3)
    ax.text(0.070, 0.485, "A identidade pode\ntrocar de porta.", color=PALETTE["muted"], fontsize=8.2, linespacing=1.3)
    _footer(
        ax,
        "E-D · Replay comparável",
        "C3-v0 aceita o mesmo token em outra porta; C3-v1 consome o desafio e exige sessão ligada à porta.",
        tone="teal",
    )
    _save(fig, destination)


def architecture_real_backend(destination: Path) -> None:
    fig, ax = _canvas(
        "Backend executável · C3-v1",
        "p4c + simple_switch_grpc + P4Runtime",
        "Pipeline funcional em BMv2 · duas veths · controle e dataplane medidos separadamente",
    )
    _panel(ax, 0.045, 0.405, 0.910, 0.360, "Caminho real de execução", "artefatos compilados → pipeline → tabela → tráfego")
    _card(
        ax, 0.060, 0.535, 0.178, 0.148, "Compilador", "colorless_v1.p4\nJSON + P4Info",
        accent=PALETTE["orange"], icon="P4C", footer="p4c",
    )
    _card(
        ax, 0.282, 0.535, 0.192, 0.148, "Switch BMv2", "simple_switch_grpc\n--no-p4 · gRPC 9559",
        accent=PALETTE["teal"], icon="SW", footer="portas 1 e 2",
    )
    _card(
        ax, 0.518, 0.535, 0.192, 0.148, "Controlador", "SetForwarding...\nWrite / Read",
        accent=PALETTE["blue"], icon="RT", footer="p4runtime-shell",
    )
    _card(
        ax, 0.754, 0.535, 0.186, 0.148, "Sonda", "AF_PACKET\nvalid / drop / porta",
        accent=PALETTE["red"], icon="RX", footer="duas veths",
    )
    _arrow(ax, (0.238, 0.609), (0.282, 0.609), "JSON + P4Info", color=PALETTE["orange"], label_xy=(0.260, 0.666))
    _arrow(ax, (0.474, 0.609), (0.518, 0.609), "pipeline", color=PALETTE["teal"], label_xy=(0.496, 0.666))
    _arrow(ax, (0.710, 0.609), (0.754, 0.609), "tráfego", color=PALETTE["red"], label_xy=(0.732, 0.666))
    _card(
        ax, 0.205, 0.245, 0.590, 0.150, "Contrato P4 C3-v1",
        "C3Ingress.session_policy\n(ingress_port, device_id, session_id) → forward · default drop",
        accent=PALETTE["red"], icon="KEY", footer="Kd permanece fora do data plane",
    )
    _arrow(ax, (0.614, 0.405), (0.614, 0.395), "upsert", color=PALETTE["blue"], control=True, label_xy=(0.666, 0.404))
    ax.text(
        0.060, 0.445,
        "A entrada exata liga a sessão à porta de ingresso;\na sonda verifica encaminhamento e descarte.",
        color=PALETTE["muted"], fontsize=8.4, linespacing=1.35,
    )
    _footer(
        ax,
        "Evidência publicada",
        "p4runtime_controller_*.json e packet_probe_*.json registram hashes, quantis e taxas; o resultado funcional não é benchmark de ASIC.",
        tone="teal",
    )
    _save(fig, destination)


def boxplots(rows: List[dict], destination: Path) -> None:
    groups = {
        "C2 · autenticação": ("E2", "E3", "E4", "E5"),
        "C3 · reattach": ("E6", "E7", "E8", "E12"),
        "segurança": ("E9", "E10", "E11"),
    }
    by_experiment: Dict[str, List[float]] = defaultdict(list)
    for row in rows:
        if row.get("metric_ms") is not None:
            by_experiment[row["experiment"]].append(float(row["metric_ms"]))
    fig, axes = plt.subplots(1, 3, figsize=(15, 5.3), constrained_layout=True)
    for ax, (title, experiments) in zip(axes, groups.items()):
        available = [(experiment, by_experiment[experiment]) for experiment in experiments if by_experiment[experiment]]
        values = [items for _, items in available]
        labels = [experiment for experiment, _ in available]
        if values:
            plot = ax.boxplot(values, patch_artist=True, tick_labels=labels, showmeans=True)
            for patch in plot["boxes"]:
                patch.set_facecolor(PALETTE["teal_tint"]); patch.set_edgecolor(PALETTE["teal"]); patch.set_alpha(0.9)
        ax.set_title(title)
        ax.set_ylabel("métrica registrada (ms)")
        ax.set_yscale("log")
        ax.grid(axis="y", alpha=0.25)
        ax.tick_params(axis="x", rotation=18)
    fig.suptitle("Distribuições por célula — unidade estatística: bloco", fontsize=14, weight="bold")
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def blocking_rate(rows: List[dict], destination: Path) -> None:
    experiments = ("E1", "E9", "E10", "E11")
    grouped: Dict[str, List[dict]] = defaultdict(list)
    for row in rows:
        if row.get("experiment") in experiments:
            grouped[row["experiment"]].append(row)
    rates = [sum(bool(row["blocked"]) for row in grouped[experiment]) / len(grouped[experiment]) if grouped[experiment] else 0.0 for experiment in experiments]
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    bars = ax.bar(list(experiments), rates, color=[PALETTE["orange"], PALETTE["orange"], PALETTE["red"], PALETTE["green"]])
    ax.set_ylim(0, 1.08); ax.set_ylabel("taxa de bloqueio")
    ax.set_title("Corretude e segurança — bloqueio observado")
    ax.grid(axis="y", alpha=0.25)
    for bar, rate in zip(bars, rates): ax.text(bar.get_x() + bar.get_width()/2, rate + 0.025, f"{rate:.0%}", ha="center", weight="bold")
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def reaction_window(rows: List[dict], destination: Path) -> None:
    experiments = ("E2", "E3", "E4", "E5", "E6", "E7", "E8", "E12")
    data = defaultdict(list)
    for row in rows:
        if row.get("experiment") in experiments and row.get("metric_ms") is not None:
            data[row["experiment"]].append(float(row["metric_ms"]))
    available = [(experiment, data[experiment]) for experiment in experiments if data[experiment]]
    values = [items for _, items in available]
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    plot = ax.boxplot(values, patch_artist=True, tick_labels=[experiment for experiment, _ in available])
    for patch in plot["boxes"]: patch.set_facecolor(PALETTE["blue_tint"]); patch.set_alpha(0.85)
    ax.set_yscale("log"); ax.set_ylabel("métrica registrada (ms)")
    ax.set_title("Tempo por fluxo — sem janela D2 misturada")
    ax.grid(axis="y", alpha=0.25); ax.tick_params(axis="x", rotation=18)
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def _metric_values(rows: List[dict], experiments: Tuple[str, ...]) -> Dict[str, List[float]]:
    values: Dict[str, List[float]] = defaultdict(list)
    for row in rows:
        if row.get("experiment") in experiments and row.get("metric_ms") is not None:
            values[row["experiment"]].append(float(row["metric_ms"]))
    return values


def ecdf(rows: List[dict], destination: Path) -> None:
    values = _metric_values(rows, ("E2", "E4", "E6", "E7"))
    fig, ax = plt.subplots(figsize=(8.5, 5.0))
    for experiment, items in values.items():
        ordered = sorted(items)
        ax.step(ordered, [(index + 1) / len(ordered) for index in range(len(ordered))], where="post", label=experiment)
    ax.set_xscale("log"); ax.set_ylim(0, 1.02); ax.set_xlabel("métrica (ms)"); ax.set_ylabel("F(x)")
    ax.set_title("ECDF — fluxos automáticos planejados")
    ax.grid(alpha=0.25); ax.legend()
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def percentile_by_class(rows: List[dict], destination: Path) -> None:
    selected = ("E2", "E4", "E6", "E7")
    grouped: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    for row in rows:
        if row.get("experiment") in selected and row.get("metric_ms") is not None:
            grouped[(str(row.get("device_class", "unknown")), row["experiment"])].append(float(row["metric_ms"]))
    labels, medians, p95s = [], [], []
    for key, items in sorted(grouped.items()):
        labels.append(f"{key[0]} / {key[1]}")
        medians.append(stats.percentile(items, 50)); p95s.append(stats.percentile(items, 95))
    fig, ax = plt.subplots(figsize=(10.5, 5.0))
    positions = list(range(len(labels)))
    ax.bar(positions, medians, color=PALETTE["teal"], label="P50")
    ax.scatter(positions, p95s, color=PALETTE["orange"], marker="D", label="P95", zorder=3)
    ax.set_yscale("log"); ax.set_xticks(positions, labels, rotation=22, ha="right")
    ax.set_ylabel("ms"); ax.set_title("P50/P95 por classe e mecanismo"); ax.grid(axis="y", alpha=0.25); ax.legend()
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def block_drift(rows: List[dict], destination: Path) -> None:
    selected = ("E2", "E4", "E6", "E12")
    grouped: Dict[str, Dict[int, List[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row.get("experiment") in selected and row.get("metric_ms") is not None:
            grouped[row["experiment"]][int(row["block_id"])].append(float(row["metric_ms"]))
    fig, ax = plt.subplots(figsize=(9.5, 5.0))
    for experiment, blocks in grouped.items():
        ordered = sorted(blocks.items())
        ax.plot([block for block, _ in ordered], [median(items) for _, items in ordered], marker="o", label=experiment)
    ax.set_xlabel("bloco"); ax.set_ylabel("mediana da métrica (ms)"); ax.set_yscale("log")
    ax.set_title("Série por bloco — verificação de drift"); ax.grid(alpha=0.25); ax.legend()
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def success_rates(rows: List[dict], destination: Path) -> None:
    experiments = sorted({str(row["experiment"]) for row in rows})
    rates = [sum(bool(row["success"]) for row in rows if row["experiment"] == experiment) / max(1, sum(row["experiment"] == experiment for row in rows)) for experiment in experiments]
    fig, ax = plt.subplots(figsize=(10.0, 4.8))
    bars = ax.bar(experiments, rates, color=PALETTE["green"])
    ax.set_ylim(0, 1.08); ax.set_ylabel("taxa de sucesso"); ax.set_title("Taxa de sucesso por célula")
    ax.grid(axis="y", alpha=0.25)
    for bar, rate in zip(bars, rates): ax.text(bar.get_x() + bar.get_width() / 2, rate + 0.025, f"{rate:.0%}", ha="center", fontsize=8)
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def control_overhead(rows: List[dict], destination: Path) -> None:
    experiments = sorted({str(row["experiment"]) for row in rows})
    messages = [mean([float(row.get("auth_messages", 0)) for row in rows if row["experiment"] == experiment]) for experiment in experiments]
    bytes_sent = [mean([float(row.get("control_bytes", 0)) for row in rows if row["experiment"] == experiment]) for experiment in experiments]
    fig, left = plt.subplots(figsize=(10.0, 4.8)); right = left.twinx()
    positions = list(range(len(experiments))); width = 0.38
    left.bar([pos - width / 2 for pos in positions], messages, width, label="mensagens", color=PALETTE["blue"])
    right.bar([pos + width / 2 for pos in positions], bytes_sent, width, label="bytes", color=PALETTE["orange"], alpha=0.82)
    left.set_xticks(positions, experiments, rotation=20); left.set_ylabel("mensagens"); right.set_ylabel("bytes")
    left.set_title("Overhead de controle por célula"); left.grid(axis="y", alpha=0.2)
    fig.tight_layout(); fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def c1_correctness(rows: List[dict], destination: Path) -> None:
    experiments = ("E1", "E1b")
    rates = [sum(bool(row["segment_correct"]) for row in rows if row["experiment"] == experiment) / max(1, sum(row["experiment"] == experiment for row in rows)) for experiment in experiments]
    fig, ax = plt.subplots(figsize=(7.0, 4.5))
    bars = ax.bar(experiments, rates, color=[PALETTE["orange"], PALETTE["green"]])
    ax.set_ylim(0, 1.08); ax.set_ylabel("segment_correct"); ax.set_title("C1 — corretude após mudança de porta"); ax.grid(axis="y", alpha=0.25)
    for bar, rate in zip(bars, rates): ax.text(bar.get_x() + bar.get_width() / 2, rate + 0.025, f"{rate:.0%}", ha="center", weight="bold")
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def far_frr(rows: List[dict], destination: Path) -> None:
    experiments = ("E9", "E10", "E11")
    far = [sum(bool(row.get("false_acceptance")) for row in rows if row["experiment"] == experiment) / max(1, sum(row["experiment"] == experiment for row in rows)) for experiment in experiments]
    blocked = [sum(bool(row.get("blocked")) for row in rows if row["experiment"] == experiment) / max(1, sum(row["experiment"] == experiment for row in rows)) for experiment in experiments]
    fig, ax = plt.subplots(figsize=(8.0, 4.8)); positions = list(range(len(experiments))); width = 0.36
    ax.bar([pos - width / 2 for pos in positions], far, width, label="falsa aceitação", color=PALETTE["red"])
    ax.bar([pos + width / 2 for pos in positions], blocked, width, label="bloqueado", color=PALETTE["green"])
    ax.set_xticks(positions, experiments); ax.set_ylim(0, 1.08); ax.set_ylabel("taxa"); ax.set_title("A3/A7/A11 — FAR e bloqueio"); ax.grid(axis="y", alpha=0.25); ax.legend()
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def packet_loss(rows: List[dict], destination: Path) -> None:
    experiments = sorted({str(row["experiment"]) for row in rows})
    loss = [mean([float(row.get("packets_lost", 0)) for row in rows if row["experiment"] == experiment]) for experiment in experiments]
    retransmissions = [mean([float(row.get("retransmissions", 0)) for row in rows if row["experiment"] == experiment]) for experiment in experiments]
    fig, ax = plt.subplots(figsize=(10.0, 4.8)); positions = list(range(len(experiments))); width = 0.38
    ax.bar([pos - width / 2 for pos in positions], loss, width, label="pacotes perdidos", color=PALETTE["red"])
    ax.bar([pos + width / 2 for pos in positions], retransmissions, width, label="retransmissões", color=PALETTE["orange"])
    ax.set_xticks(positions, experiments, rotation=20); ax.set_ylabel("média por registro"); ax.set_title("Perdas e retransmissões registradas"); ax.grid(axis="y", alpha=0.25); ax.legend()
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def load_sensitivity(rows: List[dict], destination: Path) -> None:
    values = _metric_values(rows, ("E6", "E12"))
    labels = [experiment for experiment in ("E6", "E12") if values[experiment]]
    medians = [median(values[experiment]) for experiment in labels]
    fig, ax = plt.subplots(figsize=(7.0, 4.5))
    ax.bar(labels, medians, color=[PALETTE["teal"], PALETTE["orange"]][:len(labels)])
    ax.set_yscale("log"); ax.set_ylabel("mediana T_segment_ok (ms)"); ax.set_title("Sensibilidade: nominal vs. carga/miss-flood"); ax.grid(axis="y", alpha=0.25)
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def run(all_runs: bool = False, output_dir: Path = FIGURES_DIR, input_paths=None) -> List[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = stats.load_rows(all_runs, input_paths)
    outputs = [
        output_dir / "arquitetura_vlan_tradicional.png", output_dir / "arquitetura_dot1x_peap.png",
        output_dir / "arquitetura_colorless_tese.png", output_dir / "boxplots_comparativos.png",
        output_dir / "taxa_bloqueio_e_d.png", output_dir / "reacao_e_c_ponta_a_ponta.png",
        output_dir / "backend_real_p4runtime.png",
    ]
    architecture_vlan(outputs[0]); architecture_dot1x(outputs[1]); architecture_colorless(outputs[2]); architecture_real_backend(outputs[6])
    boxplots(rows, outputs[3]); blocking_rate(rows, outputs[4]); reaction_window(rows, outputs[5])
    results_figures = ROOT / "results" / "figures"
    results_figures.mkdir(parents=True, exist_ok=True)
    generated = [
        (ecdf, results_figures / "RQ1_E6vsE4_ecdf.pdf"),
        (boxplots, results_figures / "RQ1_E2E8_boxplot.pdf"),
        (percentile_by_class, results_figures / "RQ1_classes_p50_p95.pdf"),
        (block_drift, results_figures / "RQ1_blocks_drift.pdf"),
        (success_rates, results_figures / "RQ1_success_rate.pdf"),
        (control_overhead, results_figures / "RQ1_control_overhead.pdf"),
        (c1_correctness, results_figures / "RQ2_E1_correctness.pdf"),
        (far_frr, results_figures / "RQ3_A3A11_far_frr.pdf"),
        (packet_loss, results_figures / "RQ3_packet_loss.pdf"),
        (load_sensitivity, results_figures / "RQ1_load_sensitivity.pdf"),
    ]
    for builder, target in generated:
        builder(rows, target)
    outputs.extend(target for _, target in generated)
    # Cada laboratório também recebe sua própria figura de arquitetura, para
    # que seus READMEs permaneçam autoexplicativos fora da raiz do repositório.
    architecture_targets = {
        "C1": ROOT / "cenario1_vlan_tradicional" / "figuras" / "arquitetura.png",
        "C2": ROOT / "cenario2_dot1x_peap" / "figuras" / "arquitetura.png",
        "C3-v1": ROOT / "cenario3_colorless_tese" / "figuras" / "arquitetura.png",
    }
    for scenario, source in zip(architecture_targets, outputs[:3]):
        target = architecture_targets[scenario]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    real_backend_target = ROOT / "cenario3_colorless_tese" / "figuras" / "backend_real_p4runtime.png"
    real_backend_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(outputs[6], real_backend_target)
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description="Gera figuras da comparação")
    parser.add_argument("--all-runs", action="store_true")
    parser.add_argument("--input", action="append", type=Path, help="JSONL; pode ser repetido")
    parser.add_argument("--output-dir", type=Path, default=FIGURES_DIR)
    args = parser.parse_args()
    for path in run(args.all_runs, args.output_dir, args.input): print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
