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
from matplotlib import image as mpimg
from matplotlib.colors import to_rgb
from matplotlib.patches import Circle, Ellipse, FancyArrowPatch, FancyBboxPatch, Rectangle

import stats


ROOT = Path(__file__).resolve().parents[1]
FIGURES_DIR = ROOT / "comparacao" / "figuras"
ASSETS_DIR = ROOT / "comparacao" / "assets" / "flaticon"
ARCHITECTURE_ASSETS_DIR = ROOT / "comparacao" / "assets" / "arquiteturas"
FLATICON_ASSETS = {
    "laptop": ASSETS_DIR / "laptop_aranagraphics.png",
    "server": ASSETS_DIR / "server_aranagraphics.png",
}
_FLATICON_IMAGE_CACHE: Dict[str, object] = {}
CANONICAL_ARCHITECTURES = {
    "c1": ARCHITECTURE_ASSETS_DIR / "c1_vlan_estatica.png",
    "c2": ARCHITECTURE_ASSETS_DIR / "c2_8021x_peap.png",
    "c3": ARCHITECTURE_ASSETS_DIR / "c3_identidade_criptografica.png",
}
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


def _draw_flaticon_icon(ax, cx: float, cy: float, asset: str, size: float) -> bool:
    """Renderiza um ícone creditado, com fallback para o pictograma próprio."""

    path = FLATICON_ASSETS.get(asset)
    if path is None or not path.is_file():
        return False
    image = _FLATICON_IMAGE_CACHE.get(asset)
    if image is None:
        image = mpimg.imread(path)
        _FLATICON_IMAGE_CACHE[asset] = image
    ax.imshow(
        image,
        extent=(cx - size, cx + size, cy - size, cy + size),
        origin="upper",
        interpolation="lanczos",
        aspect="auto",
        zorder=4.4,
    )
    return True


def _copy_canonical_architecture(scenario: str, destination: Path) -> bool:
    """Usa a arte aprovada para o README, preservando o desenho vetorial como fallback."""

    source = CANONICAL_ARCHITECTURES[scenario]
    if not source.is_file():
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    return True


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
    elif kind == "lock":
        ax.add_patch(FancyBboxPatch((cx - size * 0.62, cy - size * 0.48), size * 1.24, size * 1.04, boxstyle="round,pad=0.003,rounding_size=0.008", facecolor=fill, edgecolor=edge, linewidth=1.1, zorder=4))
        ax.add_patch(Ellipse((cx, cy + size * 0.48), size * 0.92, size * 1.10, fill=False, edgecolor=edge, linewidth=1.1, zorder=4))
        ax.add_patch(Circle((cx, cy + size * 0.04), size * 0.10, facecolor=edge, edgecolor="none", zorder=5))
        ax.plot([cx, cx], [cy + size * 0.03, cy - size * 0.23], color=edge, linewidth=0.9, zorder=5)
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
    asset: Optional[str] = None,
    footer: str = "",
) -> None:
    """Cartão de topologia com pictograma operacional."""

    ax.add_patch(FancyBboxPatch((x + 0.005, y - 0.007), width, height, boxstyle="round,pad=0.007,rounding_size=0.014", linewidth=0, facecolor="#A9B8C4", alpha=0.18, zorder=1))
    ax.add_patch(FancyBboxPatch((x, y), width, height, boxstyle="round,pad=0.007,rounding_size=0.014", linewidth=0.9, edgecolor="#D4E0E8", facecolor=PALETTE["white"], zorder=2))
    ax.add_patch(Rectangle((x, y), 0.010, height, facecolor=accent, edgecolor="none", zorder=3))
    icon_size = min(0.031, height * 0.25)
    if not asset or not _draw_flaticon_icon(ax, x + 0.047, y + height * 0.54, asset, icon_size):
        _draw_icon(ax, x + 0.047, y + height * 0.54, kind, accent, size=min(0.030, height * 0.23))
    text_x = x + 0.082
    ax.text(text_x, y + height - 0.026, title, color=PALETTE["ink"], fontsize=8.9, weight="bold", va="top", zorder=5)
    ax.text(text_x, y + height - 0.064, body, color=PALETTE["muted"], fontsize=7.25, va="top", linespacing=1.22, zorder=5)
    if footer:
        ax.text(text_x, y + 0.016, footer, color=accent, fontsize=6.9, weight="bold", va="bottom", zorder=5)


def _hardware_switch(
    ax,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    subtitle: str,
    *,
    accent: str,
    port_colors: List[str],
    footer: str = "",
) -> None:
    """Representa um switch de acesso como equipamento, não apenas como cartão."""

    ax.add_patch(FancyBboxPatch((x + 0.006, y - 0.008), width, height, boxstyle="round,pad=0.008,rounding_size=0.016", linewidth=0, facecolor="#A9B8C4", alpha=0.18, zorder=1))
    ax.add_patch(FancyBboxPatch((x, y), width, height, boxstyle="round,pad=0.008,rounding_size=0.016", linewidth=0.95, edgecolor="#D4E0E8", facecolor=PALETTE["white"], zorder=2))
    ax.add_patch(Rectangle((x, y), 0.011, height, facecolor=accent, edgecolor="none", zorder=3))
    ax.text(x + 0.028, y + height - 0.028, title, color=PALETTE["ink"], fontsize=9.5, weight="bold", va="top", zorder=5)
    ax.text(x + 0.028, y + height - 0.060, subtitle, color=PALETTE["muted"], fontsize=7.25, va="top", zorder=5)

    chassis_x, chassis_y = x + 0.028, y + 0.043
    chassis_w, chassis_h = width - 0.056, min(0.055, height * 0.34)
    ax.add_patch(FancyBboxPatch((chassis_x, chassis_y), chassis_w, chassis_h, boxstyle="round,pad=0.002,rounding_size=0.006", linewidth=0.8, edgecolor="#102432", facecolor="#1B3040", zorder=4))
    ax.text(chassis_x + 0.013, chassis_y + chassis_h / 2, "P4", color="#DFF2F3", fontsize=6.7, weight="bold", va="center", zorder=6)
    ax.add_patch(Circle((chassis_x + 0.048, chassis_y + chassis_h / 2), chassis_h * 0.10, facecolor="#55D187", edgecolor="none", zorder=6))
    ax.add_patch(Circle((chassis_x + 0.062, chassis_y + chassis_h / 2), chassis_h * 0.10, facecolor="#56A8E8", edgecolor="none", zorder=6))

    count = max(1, len(port_colors))
    ports_x = chassis_x + 0.084
    ports_w = chassis_w - 0.100
    port_w = min(0.017, (ports_w - (count - 1) * 0.007) / count)
    gap = (ports_w - count * port_w) / max(1, count - 1)
    for index, color in enumerate(port_colors):
        port_x = ports_x + index * (port_w + gap)
        ax.add_patch(FancyBboxPatch((port_x, chassis_y + chassis_h * 0.26), port_w, chassis_h * 0.48, boxstyle="round,pad=0.001,rounding_size=0.002", linewidth=0.45, edgecolor="#6F8796", facecolor="#0D1E2A", zorder=5))
        ax.add_patch(Rectangle((port_x + port_w * 0.22, chassis_y + chassis_h * 0.42), port_w * 0.56, chassis_h * 0.17, facecolor=color, edgecolor="none", zorder=6))
        ax.text(port_x + port_w / 2, chassis_y - 0.008, str(index + 1), color=PALETTE["muted"], fontsize=5.8, ha="center", va="top", zorder=6)
    if footer:
        ax.text(x + 0.028, y + 0.016, footer, color=accent, fontsize=6.9, weight="bold", va="bottom", zorder=5)


def _badge(ax, x: float, y: float, text: str, *, color: str, width: Optional[float] = None) -> None:
    """Etiqueta compacta para tornar o critério de segmentação imediatamente visível."""

    width = width or max(0.078, 0.014 + len(text) * 0.0061)
    fill = (*to_rgb(color), 0.13)
    ax.add_patch(FancyBboxPatch((x, y), width, 0.030, boxstyle="round,pad=0.004,rounding_size=0.012", linewidth=0, facecolor=fill, zorder=5))
    ax.text(x + width / 2, y + 0.015, text, color=color, fontsize=7.3, weight="bold", ha="center", va="center", zorder=6)


def _criterion(ax, x: float, y: float, criterion: str, value: str, *, color: str) -> None:
    """Faixa de leitura rápida compartilhada entre os três cenários."""

    ax.text(x, y + 0.015, "CRITÉRIO DE SEGMENTAÇÃO", color=PALETTE["muted"], fontsize=6.9, weight="bold", va="center", zorder=6)
    _badge(ax, x + 0.155, y, criterion, color=color)
    ax.text(x + 0.155 + max(0.078, 0.014 + len(criterion) * 0.0061) + 0.014, y + 0.015, value, color=PALETTE["ink"], fontsize=7.5, va="center", zorder=6)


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


def _visual_credit(ax) -> None:
    """Mantém a atribuição visível nas imagens compartilhadas fora do README."""

    ax.text(
        0.955,
        0.023,
        "Ícones de laptop e servidor criados por Aranagraphics — Flaticon",
        color=PALETTE["muted"],
        fontsize=5.7,
        ha="right",
        va="center",
        zorder=10,
    )


def _save(fig, destination: Path) -> None:
    fig.savefig(destination, dpi=180, facecolor=fig.get_facecolor())
    plt.close(fig)


def architecture_vlan(destination: Path) -> None:
    if _copy_canonical_architecture("c1", destination):
        return
    fig, ax = _canvas(
        "Arquitetura comparativa · cenário 1",
        "VLAN estática por porta",
        "A política é aplicada pela interface física · acesso IEEE 802.1Q · alteração manual quando o endpoint se move",
    )
    _panel(ax, 0.045, 0.190, 0.910, 0.600, "Topologia física de acesso", "as cores dos cabos e portas representam a VLAN efetiva")
    _criterion(ax, 0.070, 0.700, "PORTA FÍSICA", "p1 → VLAN 10  ·  p2 → VLAN 20", color=PALETTE["orange"])

    _real_node(ax, 0.070, 0.535, 0.185, 0.130, "Operador de rede", "CLI / ACL\nPVID por interface", accent=PALETTE["orange"], kind="operator", footer="plano de gestão")
    _hardware_switch(ax, 0.310, 0.510, 0.285, 0.170, "S1 · switch de acesso", "PVID fixo por porta", accent=PALETTE["teal"], port_colors=[PALETTE["blue"], PALETTE["orange"], PALETTE["blue"], PALETTE["orange"]], footer="1/3: VLAN 10 · 2/4: VLAN 20")
    _hardware_switch(ax, 0.650, 0.510, 0.285, 0.170, "S2 · switch de acesso", "PVID fixo por porta", accent=PALETTE["teal"], port_colors=[PALETTE["blue"], PALETTE["orange"], PALETTE["blue"], PALETTE["orange"]], footer="1/3: VLAN 10 · 2/4: VLAN 20")
    _arrow(ax, (0.255, 0.602), (0.310, 0.602), "configura PVID", color=PALETTE["orange"], control=True, label_xy=(0.283, 0.655))
    _arrow(ax, (0.595, 0.572), (0.650, 0.572), "TRUNK 802.1Q", color=PALETTE["blue"], label_xy=(0.622, 0.622))

    _real_node(ax, 0.070, 0.330, 0.180, 0.120, "PC-01", "Gi0/1 · access\nVLAN 10", accent=PALETTE["blue"], kind="pc", asset="laptop")
    _real_node(ax, 0.275, 0.330, 0.180, 0.120, "IoT-02", "Gi0/2 · access\nVLAN 20", accent=PALETTE["orange"], kind="iot")
    _real_node(ax, 0.550, 0.330, 0.180, 0.120, "PC-03", "Gi0/1 · access\nVLAN 10", accent=PALETTE["blue"], kind="pc", asset="laptop")
    _real_node(ax, 0.755, 0.330, 0.180, 0.120, "Printer-04", "Gi0/2 · access\nVLAN 20", accent=PALETTE["orange"], kind="printer")
    _link(ax, (0.250, 0.390), (0.430, 0.553), color=PALETTE["blue"])
    _link(ax, (0.455, 0.390), (0.476, 0.553), color=PALETTE["orange"])
    _link(ax, (0.730, 0.390), (0.770, 0.553), color=PALETTE["blue"])
    _link(ax, (0.935, 0.390), (0.816, 0.553), color=PALETTE["orange"])
    _badge(ax, 0.070, 0.245, "PC-01 em Gi0/2 → VLAN 20", color=PALETTE["red"], width=0.195)
    ax.text(0.280, 0.260, "movimento físico exige alteração manual da porta", color=PALETTE["muted"], fontsize=7.8, va="center")
    _footer(
        ax,
        "E-D · Limitação demonstrada",
        "A rede identifica a porta, não o equipamento: mover PC-01 para uma interface de VLAN 20 muda o segmento até haver reconfiguração.",
        tone="orange",
    )
    _visual_credit(ax)
    _save(fig, destination)


def architecture_dot1x(destination: Path) -> None:
    if _copy_canonical_architecture("c2", destination):
        return
    fig, ax = _canvas(
        "Arquitetura comparativa · cenário 2",
        "802.1X / PEAP com VLAN dinâmica",
        "A porta começa bloqueada; o RADIUS devolve a VLAN após autenticação e pode aplicar isolamento por CoA",
    )
    _panel(ax, 0.045, 0.190, 0.910, 0.600, "Topologia NAC", "controle 802.1X separado do tráfego liberado")
    _criterion(ax, 0.070, 0.700, "SESSÃO 802.1X", "Access-Accept → VLAN dinâmica", color=PALETTE["green"])

    _real_node(ax, 0.070, 0.515, 0.185, 0.130, "Supplicant", "PEAP / TLS / MAB\nEAPOL 0x888E", accent=PALETTE["blue"], kind="pc", asset="laptop", footer="identidade do usuário")
    _hardware_switch(ax, 0.315, 0.490, 0.285, 0.180, "S1 · switch de acesso", "authenticator + default deny", accent=PALETTE["teal"], port_colors=[PALETTE["red"], PALETTE["green"], PALETTE["line"], PALETTE["line"]], footer="EAPOL permitido · dados só após sessão")
    _real_node(ax, 0.740, 0.515, 0.190, 0.130, "RADIUS / IdP", "users.db\nVLAN e atributos", accent=PALETTE["orange"], kind="radius", asset="server", footer="AAA")
    _arrow(ax, (0.255, 0.580), (0.315, 0.580), "1 · EAPOL", color=PALETTE["blue"], label_xy=(0.285, 0.630))
    _arrow(ax, (0.600, 0.612), (0.740, 0.612), "2 · Access-Request", color=PALETTE["orange"], label_xy=(0.670, 0.664))
    _arrow(ax, (0.740, 0.552), (0.600, 0.552), "3 · Accept + VLAN 10", color=PALETTE["green"], label_xy=(0.670, 0.505))

    _real_node(ax, 0.390, 0.305, 0.215, 0.120, "NAC / SIEM", "ameaça detectada\nsolicita isolamento", accent=PALETTE["red"], kind="monitor", footer="CoA autenticado")
    _real_node(ax, 0.740, 0.305, 0.190, 0.120, "Recursos VLAN 10", "servidor protegido\ntráfego permitido", accent=PALETTE["green"], kind="server", asset="server", footer="segmento dinâmico")
    _arrow(ax, (0.600, 0.500), (0.740, 0.390), "4 · dados liberados", color=PALETTE["green"], label_xy=(0.670, 0.456))
    _arrow(ax, (0.500, 0.425), (0.450, 0.490), "CoA · VLAN 999", color=PALETTE["red"], control=True, label_xy=(0.360, 0.470), rad=0.15)
    _badge(ax, 0.070, 0.360, "sem sessão: default deny", color=PALETTE["red"], width=0.170)
    _badge(ax, 0.070, 0.315, "com sessão: VLAN 10", color=PALETTE["green"], width=0.165)
    ax.text(0.070, 0.275, "A mudança de porta reinicia o EAPOL;\na VLAN vem da nova sessão, não do PVID.", color=PALETTE["muted"], fontsize=7.75, linespacing=1.35)
    _badge(ax, 0.300, 0.225, "1 EAPOL", color=PALETTE["blue"], width=0.090)
    _badge(ax, 0.405, 0.225, "2 RADIUS", color=PALETTE["orange"], width=0.100)
    _badge(ax, 0.520, 0.225, "3 VLAN dinâmica", color=PALETTE["green"], width=0.135)
    _badge(ax, 0.670, 0.225, "4 CoA / isolamento", color=PALETTE["red"], width=0.155)
    _footer(
        ax,
        "Escopo do laboratório",
        "A máquina de estados e os atributos RADIUS são modelados de forma determinística; não é uma pilha TLS/PEAP interoperável.",
        tone="teal",
    )
    _visual_credit(ax)
    _save(fig, destination)


def architecture_colorless(destination: Path) -> None:
    # A arte canônica histórica descrevia somente C3-v1. C3 agora inclui a
    # variante zero-touch, portanto esta composição é gerada diretamente para
    # que README e fonte mantenham o mesmo contrato visual.
    fig, ax = _canvas(
        "Arquitetura comparativa · cenário 3",
        "Segmentação de VLANs por identidade no plano de dados P4",
        "C3-agentless classifica no servidor sem configurar o endpoint; C3-v1 preserva a referência com prova criptográfica",
    )
    _panel(ax, 0.045, 0.165, 0.910, 0.625, "Topologia orientada à identidade", "decisão centralizada; P4 aplica leases e segmentação 802.1Q")
    _criterion(ax, 0.070, 0.700, "C3-AGENTLESS", "sinais observados → fingerprint_tag HMAC + inventário SQLite", color=PALETTE["teal"])
    _panel(ax, 0.065, 0.505, 0.870, 0.180, "Plano de controle", "SQLite: perfis aprovados, histórico seletivo, contenção e P4Runtime")
    _panel(ax, 0.065, 0.215, 0.870, 0.240, "Plano de dados")

    _real_node(ax, 0.085, 0.525, 0.200, 0.125, "Sinais observados", "MAC + DHCP\nOUI/fabricante + tráfego", accent=PALETTE["orange"], kind="monitor", footer="sem agente no endpoint")
    _real_node(ax, 0.365, 0.520, 0.245, 0.130, "Controlador / SQLite", "classifica confiança\nperfil + tag HMAC só no servidor", accent=PALETTE["teal"], kind="controller", footer="C3-agentless · aprovação única")
    _real_node(ax, 0.710, 0.525, 0.205, 0.125, "Controle C3-v1", "nonce + HMAC\nKd no cliente/adaptador", accent=PALETTE["blue"], kind="lock", footer="referência criptográfica")
    _arrow(ax, (0.285, 0.587), (0.365, 0.587), "telemetria", color=PALETTE["orange"], label_xy=(0.325, 0.637))
    _arrow(ax, (0.710, 0.555), (0.610, 0.555), "modo v1", color=PALETTE["blue"], control=True, label_xy=(0.660, 0.522), rad=0.06)

    _real_node(ax, 0.085, 0.295, 0.205, 0.120, "Notebook / IoT", "sem device_id\nsem Kd · sem agente", accent=PALETTE["teal"], kind="pc", asset="laptop", footer="p1 · access · Ethernet normal")
    _hardware_switch(ax, 0.385, 0.270, 0.300, 0.165, "S1 · plano de dados P4", "lease → VLAN · FDB por VLAN", accent=PALETTE["teal"], port_colors=[PALETTE["teal"], PALETTE["green"], PALETTE["blue"], PALETTE["line"]], footer="p1/p2 access · p3 trunk · default drop")
    _real_node(ax, 0.755, 0.335, 0.160, 0.100, "Recurso local", "VLAN 10", accent=PALETTE["green"], kind="server", asset="server", footer="p2 · access · sem tag")
    _real_node(ax, 0.755, 0.215, 0.160, 0.110, "Agregação", "VLAN 10 / 20", accent=PALETTE["blue"], kind="switch", footer="p3 · trunk · 802.1Q")
    _arrow(ax, (0.290, 0.355), (0.385, 0.355), "p1 · access\nsem tag", color=PALETTE["teal"], label_xy=(0.337, 0.404))
    _arrow(ax, (0.685, 0.380), (0.755, 0.380), "p2 · sem tag", color=PALETTE["green"], label_xy=(0.720, 0.430))
    _arrow(ax, (0.685, 0.305), (0.755, 0.268), "p3 · 802.1Q", color=PALETTE["blue"], label_xy=(0.710, 0.330))
    _arrow(ax, (0.488, 0.520), (0.535, 0.430), "P4Runtime\nupsert / delete", color=PALETTE["teal"], control=True, label_xy=(0.600, 0.490), rad=0.08)
    _badge(ax, 0.085, 0.175, "access tagueado → drop", color=PALETTE["red"], width=0.175)
    _badge(ax, 0.275, 0.175, "outra VLAN / unknown unicast → drop", color=PALETTE["red"], width=0.255)
    ax.text(0.555, 0.190, "clone sequencial ainda é risco residual; C3-v1 é o controle criptográfico.", color=PALETTE["muted"], fontsize=7.15, va="center")
    _footer(
        ax,
        "E13–E17 · disponibilidade, VLAN e contenção explícita",
        "Tag/MAC simultâneo remove leases, relata portas e conexão mais antiga; o P4 isola FDB/broadcast pela VLAN. Não há prova de posse de segredo.",
        tone="teal",
    )
    _visual_credit(ax)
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
        "C3 · reattach": ("E6", "E7", "E8", "E13", "E14", "E12"),
        "segurança": ("E9", "E10", "E11", "E15", "E16", "E17"),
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
    experiments = ("E1", "E9", "E10", "E11", "E15", "E16", "E17")
    grouped: Dict[str, List[dict]] = defaultdict(list)
    for row in rows:
        if row.get("experiment") in experiments:
            grouped[row["experiment"]].append(row)
    rates = [sum(bool(row["blocked"]) for row in grouped[experiment]) / len(grouped[experiment]) if grouped[experiment] else 0.0 for experiment in experiments]
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    bars = ax.bar(
        list(experiments),
        rates,
        color=[PALETTE["orange"], PALETTE["orange"], PALETTE["red"], PALETTE["green"], PALETTE["green"], PALETTE["green"], PALETTE["red"]],
    )
    ax.set_ylim(0, 1.08); ax.set_ylabel("taxa de bloqueio")
    ax.set_title("Corretude e segurança — bloqueio observado")
    ax.grid(axis="y", alpha=0.25)
    for bar, rate in zip(bars, rates): ax.text(bar.get_x() + bar.get_width()/2, rate + 0.025, f"{rate:.0%}", ha="center", weight="bold")
    fig.savefig(destination, dpi=180, bbox_inches="tight"); plt.close(fig)


def reaction_window(rows: List[dict], destination: Path) -> None:
    experiments = ("E2", "E3", "E4", "E5", "E6", "E7", "E8", "E13", "E14", "E12")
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
    values = _metric_values(rows, ("E2", "E4", "E6", "E7", "E13", "E14"))
    fig, ax = plt.subplots(figsize=(8.5, 5.0))
    for experiment, items in values.items():
        ordered = sorted(items)
        ax.step(ordered, [(index + 1) / len(ordered) for index in range(len(ordered))], where="post", label=experiment)
    ax.set_xscale("log"); ax.set_ylim(0, 1.02); ax.set_xlabel("métrica (ms)"); ax.set_ylabel("F(x)")
    ax.set_title("ECDF — fluxos automáticos planejados")
    ax.grid(alpha=0.25); ax.legend()
    fig.savefig(destination, bbox_inches="tight"); plt.close(fig)


def percentile_by_class(rows: List[dict], destination: Path) -> None:
    selected = ("E2", "E4", "E6", "E7", "E13", "E14")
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
    selected = ("E2", "E4", "E6", "E13", "E12")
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
    experiments = ("E9", "E10", "E11", "E15", "E16", "E17")
    far = [sum(bool(row.get("false_acceptance")) for row in rows if row["experiment"] == experiment) / max(1, sum(row["experiment"] == experiment for row in rows)) for experiment in experiments]
    blocked = [sum(bool(row.get("blocked")) for row in rows if row["experiment"] == experiment) / max(1, sum(row["experiment"] == experiment for row in rows)) for experiment in experiments]
    fig, ax = plt.subplots(figsize=(8.0, 4.8)); positions = list(range(len(experiments))); width = 0.36
    ax.bar([pos - width / 2 for pos in positions], far, width, label="falsa aceitação", color=PALETTE["red"])
    ax.bar([pos + width / 2 for pos in positions], blocked, width, label="bloqueado", color=PALETTE["green"])
    ax.set_xticks(positions, experiments); ax.set_ylim(0, 1.08); ax.set_ylabel("taxa"); ax.set_title("Segurança — falsa aceitação e bloqueio"); ax.grid(axis="y", alpha=0.25); ax.legend()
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
