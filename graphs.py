"""
graphs.py
=========
All 6 result graphs rendered via Matplotlib.
Embedded into the Tkinter GUI using FigureCanvasTkAgg.

Graph inventory:
  ① Attack success rate by algorithm (bar)
  ② Average attack time vs key size (log-scale line)
  ③ Confidentiality rate by algorithm (horizontal bar)
  ④ Key-generation latency vs key size (line)
  ⑤ Before vs After fix — direct comparison (grouped bar)
  ⑥ Security vs Speed scatter (trade-off quadrant)
"""

import tkinter as tk
import matplotlib
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from simulator import (
    ALGO_ORDER, ALGO_DISPLAY, ALGO_COLOR,
    BIT_SIZES,
    attack_success_rate, avg_metric, confidentiality_rate,
)

matplotlib.rcParams["font.family"] = "monospace"


# ──────────────────────────────────────────────────────────────
#  THEME
# ──────────────────────────────────────────────────────────────

BG      = "#0a0a0f"
PANEL   = "#111118"
BORDER  = "#1e1e2e"
FG      = "#e2e8f0"
DIM     = "#64748b"
ACCENT  = "#6366f1"

def _style_ax(ax, title: str, xlabel: str = "", ylabel: str = ""):
    ax.set_facecolor(PANEL)
    ax.set_title(title, color=FG,  fontsize=10, fontweight="bold", pad=10)
    ax.set_xlabel(xlabel, color=DIM, fontsize=8)
    ax.set_ylabel(ylabel, color=DIM, fontsize=8)
    ax.tick_params(colors=DIM, labelsize=7.5)
    for spine in ax.spines.values():
        spine.set_edgecolor(BORDER)
    ax.grid(axis="y", color=BORDER, linewidth=0.6, alpha=0.8)
    ax.set_axisbelow(True)


# ──────────────────────────────────────────────────────────────
#  BUILD ALL GRAPHS
# ──────────────────────────────────────────────────────────────

def build_graphs(results: list[dict], parent: tk.Widget) -> None:
    """
    Clear `parent` frame and render all 6 graphs inside it.

    Args:
        results : simulation result list from simulator.run_simulation()
        parent  : Tkinter frame to embed the canvas into
    """
    for w in parent.winfo_children():
        w.destroy()

    fig = plt.figure(figsize=(18, 11), facecolor=BG)
    fig.subplots_adjust(
        left=0.06, right=0.97, top=0.91, bottom=0.08,
        hspace=0.48, wspace=0.35
    )

    axes = [
        fig.add_subplot(2, 3, i + 1) for i in range(6)
    ]

    _graph_attack_success(axes[0], results)
    _graph_attack_time_vs_bits(axes[1], results)
    _graph_confidentiality(axes[2], results)
    _graph_keygen_latency(axes[3], results)
    _graph_before_after(axes[4], results)
    _graph_security_vs_speed(axes[5], results)

    fig.suptitle(
        "RSA Security Analysis  ·  Weak Fermat vs Robust Primality Tests",
        color=FG, fontsize=12, fontweight="bold", y=0.97,
    )

    canvas = FigureCanvasTkAgg(fig, master=parent)
    canvas.draw()
    canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)


# ──────────────────────────────────────────────────────────────
#  GRAPH 1 — Attack success rate
# ──────────────────────────────────────────────────────────────

def _graph_attack_success(ax, results):
    _style_ax(ax, "① Attack Success Rate", ylabel="Success (%)")

    labels = [ALGO_DISPLAY[k] for k in ALGO_ORDER]
    rates  = [attack_success_rate(results, k) for k in ALGO_ORDER]
    colors = [ALGO_COLOR[k] for k in ALGO_ORDER]
    xs     = range(len(labels))

    bars = ax.bar(xs, rates, color=colors, width=0.55,
                  edgecolor=BORDER, linewidth=0.8)

    for bar, rate in zip(bars, rates):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1.5,
            f"{rate:.0f}%",
            ha="center", va="bottom",
            color=FG, fontsize=8, fontweight="bold",
        )

    ax.set_xticks(list(xs))
    ax.set_xticklabels(
        [l.replace(" ", "\n") for l in labels],
        color=DIM, fontsize=7.5
    )
    ax.set_ylim(0, 118)
    ax.axhline(90, color="#f59e0b", lw=0.8, ls="--", alpha=0.7,
               label="90% danger threshold")
    ax.legend(fontsize=7, facecolor=PANEL, edgecolor=BORDER,
              labelcolor=DIM, loc="upper right")


# ──────────────────────────────────────────────────────────────
#  GRAPH 2 — Attack time vs key size
# ──────────────────────────────────────────────────────────────

def _graph_attack_time_vs_bits(ax, results):
    _style_ax(ax, "② Avg Attack Time vs Key Size",
              xlabel="Key Bits", ylabel="Attack Time (ms, log)")

    for algo_key in ALGO_ORDER:
        ys = [avg_metric(results, algo_key, b, "attack_ms") for b in BIT_SIZES]
        ax.plot(
            BIT_SIZES, ys,
            marker="o", markersize=5, linewidth=1.8,
            color=ALGO_COLOR[algo_key],
            label=ALGO_DISPLAY[algo_key],
        )

    ax.set_yscale("symlog", linthresh=0.5)
    ax.set_xticks(BIT_SIZES)
    ax.legend(fontsize=7, facecolor=PANEL, edgecolor=BORDER, labelcolor=DIM)
    ax.grid(axis="both", color=BORDER, linewidth=0.5, alpha=0.7)


# ──────────────────────────────────────────────────────────────
#  GRAPH 3 — Confidentiality rate
# ──────────────────────────────────────────────────────────────

def _graph_confidentiality(ax, results):
    _style_ax(ax, "③ Confidentiality Rate", xlabel="Messages Kept Secret (%)")

    labels = [ALGO_DISPLAY[k] for k in ALGO_ORDER]
    rates  = [confidentiality_rate(results, k) for k in ALGO_ORDER]
    colors = [ALGO_COLOR[k] for k in ALGO_ORDER]
    ys     = range(len(labels))

    bars = ax.barh(ys, rates, color=colors, height=0.5,
                   edgecolor=BORDER, linewidth=0.8)

    for bar, rate in zip(bars, rates):
        ax.text(
            min(rate + 1, 103),
            bar.get_y() + bar.get_height() / 2,
            f"{rate:.0f}%",
            ha="left", va="center",
            color=FG, fontsize=8, fontweight="bold",
        )

    ax.set_yticks(list(ys))
    ax.set_yticklabels(labels, color=DIM, fontsize=7.5)
    ax.set_xlim(0, 120)
    ax.axvline(100, color="#10b981", lw=0.9, ls="--", alpha=0.7)
    ax.grid(axis="x", color=BORDER, linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)


# ──────────────────────────────────────────────────────────────
#  GRAPH 4 — KeyGen latency vs key size
# ──────────────────────────────────────────────────────────────

def _graph_keygen_latency(ax, results):
    _style_ax(ax, "④ KeyGen Latency vs Key Size",
              xlabel="Key Bits", ylabel="KeyGen Time (ms)")

    for algo_key in ALGO_ORDER:
        ys = [avg_metric(results, algo_key, b, "keygen_ms") for b in BIT_SIZES]
        ax.plot(
            BIT_SIZES, ys,
            marker="s", markersize=5, linewidth=1.8,
            color=ALGO_COLOR[algo_key],
            label=ALGO_DISPLAY[algo_key],
        )

    ax.set_xticks(BIT_SIZES)
    ax.legend(fontsize=7, facecolor=PANEL, edgecolor=BORDER, labelcolor=DIM)
    ax.grid(axis="both", color=BORDER, linewidth=0.5, alpha=0.7)


# ──────────────────────────────────────────────────────────────
#  GRAPH 5 — Before vs After (grouped bar)
# ──────────────────────────────────────────────────────────────

def _graph_before_after(ax, results):
    _style_ax(ax, "⑤ Before vs After Fix", ylabel="Attack Success (%)")

    import numpy as np

    bit_groups  = BIT_SIZES
    n_groups    = len(bit_groups)
    n_algos     = len(ALGO_ORDER)
    bar_w       = 0.18
    x           = np.arange(n_groups)

    for i, algo_key in enumerate(ALGO_ORDER):
        ys = []
        for b in bit_groups:
            subset  = [r for r in results if r["algo_key"] == algo_key and r["bits"] == b]
            broken  = sum(1 for r in subset if r["attack_success"])
            ys.append(broken / len(subset) * 100 if subset else 0)

        offset = (i - n_algos / 2 + 0.5) * bar_w
        bars = ax.bar(
            x + offset, ys,
            width=bar_w,
            color=ALGO_COLOR[algo_key],
            edgecolor=BORDER, linewidth=0.5,
            label=ALGO_DISPLAY[algo_key],
        )

    ax.set_xticks(list(x))
    ax.set_xticklabels([f"{b}b" for b in bit_groups], color=DIM, fontsize=8)
    ax.set_ylim(0, 118)
    ax.legend(fontsize=6.5, facecolor=PANEL, edgecolor=BORDER, labelcolor=DIM,
              loc="upper right", ncol=2)
    ax.set_xlabel("Key Size (bits)", color=DIM, fontsize=8)


# ──────────────────────────────────────────────────────────────
#  GRAPH 6 — Security vs Speed scatter
# ──────────────────────────────────────────────────────────────

def _graph_security_vs_speed(ax, results):
    _style_ax(ax, "⑥ Security vs Speed Trade-off",
              xlabel="Avg KeyGen Time (ms)", ylabel="Security Rate (%)")

    for algo_key in ALGO_ORDER:
        subset    = [r for r in results if r["algo_key"] == algo_key]
        if not subset:
            continue
        avg_kg    = sum(r["keygen_ms"] for r in subset) / len(subset)
        sec_rate  = confidentiality_rate(results, algo_key)

        ax.scatter(
            avg_kg, sec_rate,
            s=160, color=ALGO_COLOR[algo_key],
            edgecolors=FG, linewidths=0.8,
            zorder=5, label=ALGO_DISPLAY[algo_key],
        )
        ax.annotate(
            ALGO_DISPLAY[algo_key],
            (avg_kg, sec_rate),
            textcoords="offset points", xytext=(8, 4),
            fontsize=7, color=ALGO_COLOR[algo_key],
        )

    # Quadrant guide lines
    ax.axhline(90, color="#f59e0b", lw=0.7, ls="--", alpha=0.6, label="90% secure")
    ax.set_ylim(-5, 115)
    ax.grid(color=BORDER, linewidth=0.5, alpha=0.7)
    ax.legend(fontsize=6.5, facecolor=PANEL, edgecolor=BORDER, labelcolor=DIM)
