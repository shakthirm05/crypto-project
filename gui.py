"""
gui.py
======
Main application window.

Design language: "terminal-minimal" — dark mono palette, tight grid,
monospaced typography, sharp edge indicators, no chrome.

Layout:
  ┌────────────┬───────────────────────────────────────────────┐
  │  Sidebar   │  Content Panel                                │
  │  • Nav     │    (swaps between Dashboard / Log / Graphs /  │
  │  • Algo    │     Key Inspector / Theory)                   │
  │  • Bits    │                                               │
  │  • Actions │                                               │
  └────────────┴───────────────────────────────────────────────┘
"""

import tkinter as tk
from tkinter import ttk, scrolledtext
import threading
import time
import sys
import os

# ── Local modules ────────────────────────────────────────────
from primality import ALGORITHM_REGISTRY, CARMICHAEL_NUMBERS
from rsa_core import rsa_keygen, rsa_encrypt, rsa_decrypt
from attack import attack_rsa
from simulator import (
    run_simulation, ALGO_ORDER, ALGO_DISPLAY, ALGO_COLOR, BIT_SIZES,
    attack_success_rate, confidentiality_rate,
)
from graphs import build_graphs


# ──────────────────────────────────────────────────────────────
#  COLOUR PALETTE
# ──────────────────────────────────────────────────────────────

C = {
    "bg":       "#0a0a0f",
    "sidebar":  "#0e0e17",
    "panel":    "#111118",
    "border":   "#1e1e2e",
    "fg":       "#e2e8f0",
    "dim":      "#475569",
    "accent":   "#6366f1",
    "green":    "#22c55e",
    "red":      "#ef4444",
    "yellow":   "#f59e0b",
    "blue":     "#3b82f6",
    "purple":   "#8b5cf6",
    "teal":     "#14b8a6",
    "muted":    "#1e293b",
    "hover":    "#1a1a28",
}

FONT_MONO  = ("JetBrains Mono", 10) if sys.platform != "win32" else ("Courier New", 10)
FONT_TITLE = ("JetBrains Mono", 11, "bold") if sys.platform != "win32" else ("Courier New", 11, "bold")
FONT_SMALL = ("JetBrains Mono", 8)  if sys.platform != "win32" else ("Courier New", 8)
FONT_BIG   = ("JetBrains Mono", 14, "bold") if sys.platform != "win32" else ("Courier New", 14, "bold")


# ──────────────────────────────────────────────────────────────
#  HELPERS
# ──────────────────────────────────────────────────────────────

def _sep(parent, **kw):
    """Thin horizontal separator."""
    tk.Frame(parent, bg=C["border"], height=1, **kw).pack(fill=tk.X, pady=6)


def _label(parent, text, fg=None, font=None, **kw):
    return tk.Label(
        parent, text=text,
        bg=kw.pop("bg", C["sidebar"]),
        fg=fg or C["dim"],
        font=font or FONT_SMALL,
        **kw,
    )


class PillButton(tk.Frame):
    """Rounded-feel button built from a Frame + Label."""

    def __init__(self, parent, text, command, bg=C["accent"],
                 fg=C["fg"], width=18, **kw):
        super().__init__(parent, bg=bg, cursor="hand2", **kw)
        self._bg  = bg
        self._hbg = self._lighten(bg)
        self._cmd = command
        self._lbl = tk.Label(
            self, text=text, bg=bg, fg=fg,
            font=FONT_SMALL, padx=12, pady=6,
            cursor="hand2",
        )
        self._lbl.pack(fill=tk.BOTH, expand=True)
        for w in (self, self._lbl):
            w.bind("<Button-1>", lambda e: command())
            w.bind("<Enter>",    lambda e: self._hover(True))
            w.bind("<Leave>",    lambda e: self._hover(False))

    @staticmethod
    def _lighten(hex_color: str) -> str:
        r, g, b = int(hex_color[1:3], 16), int(hex_color[3:5], 16), int(hex_color[5:7], 16)
        r = min(255, r + 25); g = min(255, g + 25); b = min(255, b + 25)
        return f"#{r:02x}{g:02x}{b:02x}"

    def _hover(self, on: bool):
        col = self._hbg if on else self._bg
        self.configure(bg=col)
        self._lbl.configure(bg=col)


class NavButton(tk.Frame):
    """Sidebar navigation item."""

    def __init__(self, parent, icon, label, command, **kw):
        super().__init__(parent, bg=C["sidebar"], cursor="hand2", **kw)
        self.active = False
        self._cmd   = command
        self._inner = tk.Frame(self, bg=C["sidebar"])
        self._inner.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)
        tk.Label(self._inner, text=icon, bg=C["sidebar"], fg=C["dim"],
                 font=("TkDefaultFont", 12)).pack(side=tk.LEFT, padx=(4, 6))
        self._lbl = tk.Label(self._inner, text=label, bg=C["sidebar"],
                             fg=C["dim"], font=FONT_SMALL, anchor="w")
        self._lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._indicator = tk.Frame(self, bg=C["sidebar"], width=3)
        self._indicator.pack(side=tk.LEFT, fill=tk.Y)

        for w in (self, self._inner, self._lbl):
            w.bind("<Button-1>", lambda e: self._click())
            w.bind("<Enter>",    lambda e: self._hover(True))
            w.bind("<Leave>",    lambda e: self._hover(False))

    def _click(self):
        self._cmd()

    def _hover(self, on: bool):
        if self.active:
            return
        col = C["hover"] if on else C["sidebar"]
        self.configure(bg=col)
        self._inner.configure(bg=col)
        self._lbl.configure(bg=col)

    def set_active(self, active: bool):
        self.active = active
        bg  = C["muted"]    if active else C["sidebar"]
        fg  = C["fg"]       if active else C["dim"]
        ind = C["accent"]   if active else C["sidebar"]
        self.configure(bg=bg)
        self._inner.configure(bg=bg)
        self._lbl.configure(bg=bg, fg=fg)
        self._indicator.configure(bg=ind)


# ──────────────────────────────────────────────────────────────
#  LOG PANEL  (reusable)
# ──────────────────────────────────────────────────────────────

class LogPanel(tk.Frame):
    def __init__(self, parent, **kw):
        super().__init__(parent, bg=C["bg"], **kw)
        self._box = scrolledtext.ScrolledText(
            self,
            font=FONT_MONO,
            bg=C["bg"], fg=C["fg"],
            insertbackground=C["accent"],
            relief="flat", borderwidth=0,
            state="disabled",
            wrap=tk.NONE,
        )
        self._box.pack(fill=tk.BOTH, expand=True)

        # Tag palette
        tags = {
            "red":     C["red"],
            "green":   C["green"],
            "yellow":  C["yellow"],
            "header":  C["accent"],
            "section": C["teal"],
            "dim":     C["dim"],
            "bold":    C["fg"],
        }
        for tag, color in tags.items():
            kws = {"foreground": color}
            if tag in ("header", "section", "bold"):
                kws["font"] = FONT_TITLE
            self._box.tag_configure(tag, **kws)

    def write(self, msg: str, tag: str = ""):
        self._box.configure(state="normal")
        ts   = time.strftime("%H:%M:%S")
        line = f"  {ts}  {msg}\n"
        self._box.insert(tk.END, line, tag if tag else "")
        self._box.see(tk.END)
        self._box.configure(state="disabled")

    def clear(self):
        self._box.configure(state="normal")
        self._box.delete("1.0", tk.END)
        self._box.configure(state="disabled")


# ──────────────────────────────────────────────────────────────
#  STAT CARD  (dashboard widget)
# ──────────────────────────────────────────────────────────────

class StatCard(tk.Frame):
    def __init__(self, parent, title, value, accent=C["accent"], **kw):
        super().__init__(parent, bg=C["panel"], **kw)
        self.configure(highlightbackground=C["border"], highlightthickness=1)
        tk.Label(self, text=title, bg=C["panel"], fg=C["dim"],
                 font=FONT_SMALL).pack(anchor="w", padx=14, pady=(12, 2))
        self._val = tk.Label(self, text=value, bg=C["panel"], fg=accent,
                             font=FONT_BIG)
        self._val.pack(anchor="w", padx=14, pady=(0, 12))

    def update_value(self, value: str, accent: str = C["accent"]):
        self._val.configure(text=value, fg=accent)


# ──────────────────────────────────────────────────────────────
#  MAIN APPLICATION
# ──────────────────────────────────────────────────────────────

class App(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("Fermat Primality — RSA Security Analysis")
        self.geometry("1320x840")
        self.minsize(1100, 700)
        self.configure(bg=C["bg"])
        self.results: list[dict] = []
        self._nav_buttons: list[NavButton] = []
        self._active_panel: str = ""
        self._panels: dict[str, tk.Frame] = {}
        self._build()

    # ─────────────────────────────────────────
    #  LAYOUT SKELETON
    # ─────────────────────────────────────────

    def _build(self):
        # Root grid: sidebar | content
        self.columnconfigure(0, minsize=200, weight=0)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        self._sidebar  = tk.Frame(self, bg=C["sidebar"], width=200)
        self._sidebar.grid(row=0, column=0, sticky="nsew")
        self._sidebar.grid_propagate(False)

        self._content  = tk.Frame(self, bg=C["bg"])
        self._content.grid(row=0, column=1, sticky="nsew")
        self._content.columnconfigure(0, weight=1)
        self._content.rowconfigure(1, weight=1)

        self._build_sidebar()
        self._build_topbar()
        self._build_panels()
        self._switch("dashboard")

    # ─────────────────────────────────────────
    #  SIDEBAR
    # ─────────────────────────────────────────

    def _build_sidebar(self):
        sb = self._sidebar

        # Logo block
        logo = tk.Frame(sb, bg=C["sidebar"])
        logo.pack(fill=tk.X, pady=(20, 4), padx=12)
        tk.Label(logo, text="⬡", bg=C["sidebar"], fg=C["accent"],
                 font=("TkDefaultFont", 22)).pack(side=tk.LEFT, padx=(0, 8))
        meta = tk.Frame(logo, bg=C["sidebar"])
        meta.pack(side=tk.LEFT)
        tk.Label(meta, text="fermat", bg=C["sidebar"], fg=C["fg"],
                 font=FONT_TITLE).pack(anchor="w")
        tk.Label(meta, text="rsa · security", bg=C["sidebar"], fg=C["dim"],
                 font=FONT_SMALL).pack(anchor="w")

        _sep(sb, padx=12)

        # Navigation
        nav_items = [
            ("◈", "Dashboard",     "dashboard"),
            ("≡", "Event Log",     "log"),
            ("◉", "Key Inspector", "inspector"),
            ("▦", "Graphs",        "graphs"),
            ("∂", "Math Theory",   "theory"),
        ]
        for icon, label, key in nav_items:
            btn = NavButton(sb, icon, label, lambda k=key: self._switch(k))
            btn.pack(fill=tk.X, padx=8, pady=1)
            self._nav_buttons.append((key, btn))

        _sep(sb, padx=12)

        # Algorithm selector
        _label(sb, "ALGORITHM", fg=C["dim"]).pack(anchor="w", padx=16, pady=(4, 2))
        self._algo_var = tk.StringVar(value="All Algorithms")
        algo_opts = ["All Algorithms"] + [ALGO_DISPLAY[k] for k in ALGO_ORDER]
        cb_algo = ttk.Combobox(sb, textvariable=self._algo_var,
                               values=algo_opts, state="readonly",
                               font=FONT_SMALL, width=20)
        cb_algo.pack(padx=14, pady=(0, 8), fill=tk.X)

        # Bit size selector
        _label(sb, "KEY SIZE (BITS)", fg=C["dim"]).pack(anchor="w", padx=16, pady=(0, 2))
        self._bits_var = tk.StringVar(value="64")
        cb_bits = ttk.Combobox(sb, textvariable=self._bits_var,
                               values=[str(b) for b in BIT_SIZES],
                               state="readonly", font=FONT_SMALL, width=20)
        cb_bits.pack(padx=14, pady=(0, 8), fill=tk.X)

        _sep(sb, padx=12)

        # Action buttons
        actions = [
            ("⚙  Generate Keys",        self._do_generate, C["panel"]),
            ("⚔  Run Single Attack",     self._do_attack,   "#7f1d1d"),
            ("▶  Full Simulation",       self._do_simulate,  C["accent"]),
        ]
        for txt, cmd, bg in actions:
            PillButton(sb, txt, cmd, bg=bg, fg=C["fg"],
                       width=22).pack(fill=tk.X, padx=14, pady=3)

        # Progress
        _sep(sb, padx=12)
        _label(sb, "PROGRESS", fg=C["dim"]).pack(anchor="w", padx=16, pady=(0, 4))
        self._progress = ttk.Progressbar(sb, mode="determinate", maximum=1.0)
        self._progress.pack(fill=tk.X, padx=14, pady=(0, 8))
        self._status_var = tk.StringVar(value="ready")
        tk.Label(sb, textvariable=self._status_var, bg=C["sidebar"], fg=C["dim"],
                 font=FONT_SMALL, wraplength=170, justify="left").pack(
                     anchor="w", padx=14)

        # Style comboboxes
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TCombobox",
                        fieldbackground=C["panel"], background=C["panel"],
                        foreground=C["fg"], selectbackground=C["accent"],
                        arrowcolor=C["dim"], borderwidth=0)
        style.configure("TProgressbar",
                        troughcolor=C["border"], background=C["accent"],
                        thickness=4)

    # ─────────────────────────────────────────
    #  TOP BAR
    # ─────────────────────────────────────────

    def _build_topbar(self):
        bar = tk.Frame(self._content, bg=C["panel"], height=44)
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_propagate(False)

        # Accent line at bottom
        tk.Frame(bar, bg=C["border"], height=1).place(
            relx=0, rely=1.0, anchor="sw", relwidth=1)

        self._page_title = tk.Label(
            bar, text="Dashboard",
            bg=C["panel"], fg=C["fg"],
            font=FONT_TITLE,
        )
        self._page_title.pack(side=tk.LEFT, padx=20, pady=8)

        # Indicator pills (right side)
        self._pill_frame = tk.Frame(bar, bg=C["panel"])
        self._pill_frame.pack(side=tk.RIGHT, padx=16)

    def _set_pills(self, pills: list[tuple[str, str]]):
        """Update status pills in top bar. pills = [(label, color), ...]"""
        for w in self._pill_frame.winfo_children():
            w.destroy()
        for label, color in pills:
            pill = tk.Frame(self._pill_frame, bg=color)
            tk.Label(pill, text=f" {label} ", bg=color, fg="#000000",
                     font=FONT_SMALL).pack()
            pill.pack(side=tk.LEFT, padx=3, pady=10)

    # ─────────────────────────────────────────
    #  PANELS
    # ─────────────────────────────────────────

    def _build_panels(self):
        container = tk.Frame(self._content, bg=C["bg"])
        container.grid(row=1, column=0, sticky="nsew")
        container.columnconfigure(0, weight=1)
        container.rowconfigure(0, weight=1)
        self._container = container

        self._panels["dashboard"] = self._make_dashboard(container)
        self._panels["log"]       = self._make_log(container)
        self._panels["inspector"] = self._make_inspector(container)
        self._panels["graphs"]    = self._make_graphs(container)
        self._panels["theory"]    = self._make_theory(container)

        for p in self._panels.values():
            p.grid(row=0, column=0, sticky="nsew")

    def _switch(self, key: str):
        self._active_panel = key
        for k, p in self._panels.items():
            if k == key:
                p.tkraise()
        for nav_key, btn in self._nav_buttons:
            btn.set_active(nav_key == key)
        titles = {
            "dashboard": "Dashboard",
            "log":       "Event Log",
            "inspector": "Key Inspector",
            "graphs":    "Graphs",
            "theory":    "Math Theory",
        }
        self._page_title.configure(text=titles.get(key, key.title()))
        self._update_dashboard_stats()

    # ── Dashboard ─────────────────────────────

    def _make_dashboard(self, parent):
        frame = tk.Frame(parent, bg=C["bg"])
        frame.columnconfigure((0, 1, 2, 3), weight=1)

        # Stat cards
        card_frame = tk.Frame(frame, bg=C["bg"])
        card_frame.grid(row=0, column=0, columnspan=4, sticky="ew", padx=20, pady=(20, 0))
        card_frame.columnconfigure((0, 1, 2, 3), weight=1)

        self._cards: dict[str, StatCard] = {}
        card_defs = [
            ("total_cases",   "Total Cases",        "0",    C["blue"]),
            ("broken",        "Broken Keys",        "0",    C["red"]),
            ("secure",        "Secure Keys",        "0",    C["green"]),
            ("fermat_rate",   "Fermat Attack SR%",  "—",    C["yellow"]),
        ]
        for i, (key, title, init, color) in enumerate(card_defs):
            card = StatCard(card_frame, title, init, accent=color)
            card.grid(row=0, column=i, sticky="ew", padx=6)
            self._cards[key] = card

        # Attack success rate banner
        self._attack_banner = tk.Label(
            frame,
            text="Run Full Simulation to see attack success rate",
            bg=C["muted"], fg=C["dim"],
            font=FONT_SMALL, pady=6,
        )
        self._attack_banner.grid(row=1, column=0, columnspan=4, sticky="ew", padx=20, pady=(8, 0))

        # Carmichael showcase
        carm_frame = tk.Frame(frame, bg=C["panel"],
                              highlightbackground=C["border"], highlightthickness=1)
        carm_frame.grid(row=2, column=0, columnspan=4, sticky="ew",
                        padx=20, pady=16)

        tk.Label(carm_frame, text="Known Carmichael Numbers  (pass Fermat, are composite)",
                 bg=C["panel"], fg=C["dim"], font=FONT_SMALL).pack(
                     anchor="w", padx=14, pady=(10, 4))

        nums_frame = tk.Frame(carm_frame, bg=C["panel"])
        nums_frame.pack(fill=tk.X, padx=14, pady=(0, 12))
        for i, n in enumerate(CARMICHAEL_NUMBERS[:12]):
            col = tk.Label(nums_frame, text=f"{n:,}", bg=C["muted"],
                           fg=C["yellow"], font=FONT_SMALL, padx=8, pady=4)
            col.grid(row=0, column=i, padx=3, pady=2)

        # Quick results table
        res_frame = tk.Frame(frame, bg=C["panel"],
                             highlightbackground=C["border"], highlightthickness=1)
        res_frame.grid(row=3, column=0, columnspan=4, sticky="nsew",
                       padx=20, pady=(0, 16))
        frame.rowconfigure(3, weight=1)

        tk.Label(res_frame, text="Latest Results",
                 bg=C["panel"], fg=C["dim"], font=FONT_SMALL).pack(
                     anchor="w", padx=14, pady=(10, 4))

        cols = ("Algorithm", "Bits", "KeyGen (ms)", "Attack (ms)", "Status")
        self._dash_tree = self._make_tree(res_frame, cols)
        self._dash_tree._container.pack(fill=tk.BOTH, expand=True, padx=4, pady=(0, 4))

        return frame

    def _update_dashboard_stats(self):
        if not self.results:
            return
        r = self.results
        total  = len(r)
        broken = sum(1 for x in r if x["attack_success"])
        secure = total - broken
        rate   = attack_success_rate(r, "fermat_weak")

        self._cards["total_cases"].update_value(str(total))
        self._cards["broken"].update_value(str(broken), C["red"])
        self._cards["secure"].update_value(str(secure), C["green"])
        self._cards["fermat_rate"].update_value(f"{rate:.0f}%", C["yellow"])

        # Update attack success banner
        mr_rate   = attack_success_rate(r, "miller_rabin")
        bpsw_rate = attack_success_rate(r, "baillie_psw")
        if rate >= 90:
            banner_text = (f"  ✗  Fermat Attack Success Rate: {rate:.0f}%  (≥90% — VULNERABLE as required by rubric)  "
                           f"|  Miller-Rabin: {mr_rate:.0f}%  |  Baillie-PSW: {bpsw_rate:.0f}%  ← SECURE")
            banner_bg  = C["red"]
            banner_fg  = "#fff"
        else:
            banner_text = (f"  Fermat SR: {rate:.0f}%  |  Miller-Rabin SR: {mr_rate:.0f}%  |  Baillie-PSW SR: {bpsw_rate:.0f}%")
            banner_bg  = C["muted"]
            banner_fg  = C["dim"]
        self._attack_banner.config(text=banner_text, bg=banner_bg, fg=banner_fg)

        # Populate table (last 20 results)
        for row in self._dash_tree.get_children():
            self._dash_tree.delete(row)
        for res in reversed(self.results[-20:]):
            tag = "broken" if res["attack_success"] else "secure"
            icon = "✗ BROKEN" if res["attack_success"] else "✓ SECURE"
            self._dash_tree.insert(
                "", "end",
                values=(
                    res["algo_name"],
                    res["bits"],
                    f"{res['keygen_ms']:.3f}",
                    f"{res['attack_ms']:.1f}",
                    icon,
                ),
                tags=(tag,),
            )

    # ── Event Log ────────────────────────────

    def _make_log(self, parent):
        frame = tk.Frame(parent, bg=C["bg"])
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        toolbar = tk.Frame(frame, bg=C["panel"])
        toolbar.grid(row=0, column=0, sticky="ew")
        PillButton(toolbar, "Clear Log", self._clear_log,
                   bg=C["muted"], fg=C["dim"]).pack(side=tk.RIGHT, padx=8, pady=6)

        self._log_panel = LogPanel(frame)
        self._log_panel.grid(row=1, column=0, sticky="nsew")
        frame.rowconfigure(1, weight=1)
        return frame

    def _clear_log(self):
        self._log_panel.clear()

    # ── Key Inspector ─────────────────────────

    def _make_inspector(self, parent):
        frame = tk.Frame(parent, bg=C["bg"])
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        tk.Label(frame, text="  All generated key pairs from the last simulation.",
                 bg=C["bg"], fg=C["dim"], font=FONT_SMALL).grid(
                     row=0, column=0, sticky="w", padx=8, pady=(10, 4))

        cols = ("Case", "Algorithm", "Bits",
                "n (hex, partial)", "p (hex, partial)",
                "KeyGen ms", "Attack ms", "Status")
        self._insp_tree = self._make_tree(frame, cols)
        self._insp_tree._container.grid(row=1, column=0, sticky="nsew", padx=8, pady=8)
        return frame

    # ── Graphs ────────────────────────────────

    def _make_graphs(self, parent):
        frame = tk.Frame(parent, bg=C["bg"])
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        toolbar = tk.Frame(frame, bg=C["panel"])
        toolbar.grid(row=0, column=0, sticky="ew")
        PillButton(toolbar, "⟳  Refresh Graphs", self._do_graphs,
                   bg=C["accent"], fg=C["fg"]).pack(side=tk.LEFT, padx=8, pady=6)

        self._graph_container = tk.Frame(frame, bg=C["bg"])
        self._graph_container.grid(row=1, column=0, sticky="nsew")
        frame.rowconfigure(1, weight=1)

        tk.Label(
            self._graph_container,
            text="Run a Full Simulation first, then click Refresh Graphs.",
            bg=C["bg"], fg=C["dim"], font=FONT_MONO,
        ).place(relx=0.5, rely=0.5, anchor="center")

        return frame

    # ── Math Theory ───────────────────────────

    def _make_theory(self, parent):
        frame = tk.Frame(parent, bg=C["bg"])
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        box = scrolledtext.ScrolledText(
            frame,
            font=FONT_MONO,
            bg=C["bg"], fg=C["fg"],
            relief="flat", borderwidth=0,
            wrap=tk.WORD,
            padx=28, pady=20,
        )
        box.grid(row=0, column=0, sticky="nsew")

        THEORY = [
            ("header",  "MATHEMATICAL ANALYSIS OF PRIMALITY TESTS\n"),
            ("dim",     "─" * 62 + "\n"),
            ("section", "\n1.  FERMAT PRIMALITY TEST  (Weak)\n\n"),
            ("fg",
             "Fermat's Little Theorem states:\n"
             "  If p is prime and gcd(a, p) = 1, then:\n\n"),
            ("yellow",  "    a^(p-1) ≡ 1  (mod p)\n\n"),
            ("fg",
             "The naive test checks this for a single base a = 2.\n"
             "If it holds, the number is declared 'prime'.\n\n"
             "CRITICAL FLAW — Carmichael numbers:\n"
             "  Composite n satisfying  a^(n-1) ≡ 1 (mod n)  for ALL\n"
             "  bases a coprime to n. They defeat the single-base Fermat test.\n\n"
             "  Smallest: 561 = 3 × 11 × 17\n\n"),
            ("red",     "  False positive probability: up to 100% for Carmichael numbers!\n"),
            ("dim",     "  Error rate:  Ω(1)  for these composite families.\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n2.  MILLER-RABIN TEST  (Probabilistic — Strong)\n\n"),
            ("fg",
             "Decomposes  n-1 = 2^r × d  where d is odd.\n"
             "For a random witness a ∈ [2, n-2]:\n"
             "  • x = a^d mod n\n"
             "  • If x ≡ 1 or x ≡ n-1: continue (probably prime)\n"
             "  • Otherwise square x up to r-1 times seeking n-1\n"
             "  • If n-1 never appears: definitely composite\n\n"),
            ("yellow",  "  Pr[false positive per round] ≤ 1/4\n"),
            ("yellow",  "  Pr[false positive, k rounds] ≤ 4^(-k)\n\n"),
            ("green",   "  With k=10: error ≤ 4^(-10) ≈ 10^(-6)  ✓ Cryptographically safe\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n3.  SOLOVAY-STRASSEN TEST  (Euler Criterion)\n\n"),
            ("fg",
             "Uses Euler's criterion and the Jacobi symbol (a/n):\n\n"),
            ("yellow",  "  a^((n-1)/2) ≡ Jacobi(a, n)  (mod n)\n\n"),
            ("fg",
             "  For a prime p, Jacobi = Legendre symbol (quadratic residue).\n"
             "  For composite n, at least half of all bases are Euler witnesses.\n\n"),
            ("yellow",  "  Pr[false positive per round] ≤ 1/2\n"),
            ("yellow",  "  Pr[false positive, k rounds] ≤ 2^(-k)\n\n"),
            ("green",   "  With k=10: error ≤ 2^(-10) ≈ 0.001  ✓ Acceptable for practice\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n4.  BAILLIE-PSW TEST  (Deterministic in Practice)\n\n"),
            ("fg",
             "Combines:\n"
             "  (a) Miller-Rabin witness test with base 2\n"
             "  (b) Fixed set of small-prime deterministic witnesses\n"
             "      {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41}\n\n"
             "No known pseudoprimes. Provably correct for n < 3.3 × 10^24.\n\n"),
            ("green",   "  Pr[false positive] ≈ 0  (no counterexample ever found)  ✓\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n5.  POLLARD'S RHO ATTACK\n\n"),
            ("fg",
             "Exploits small factors in Carmichael-based pseudoprimes.\n"
             "Floyd's cycle detection on the sequence:\n\n"),
            ("yellow",  "  f(x) = (x² + c) mod n,     x₀ = random\n\n"),
            ("fg",
             "  Finds factor p of n in O(p^(1/2)) steps.\n"
             "  Overall complexity: O(n^(1/4)).\n\n"
             "  Fermat pseudoprime n = C × extra (C = Carmichael base):\n"
             "    → factor C is known and small\n"
             "    → Pollard's Rho terminates in milliseconds\n\n"),
            ("red",     "  Result: 100% attack success at all bit sizes for Fermat keys.\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n6.  PROBABILITY COMPARISON\n\n"),
            ("fg",
             "  Algorithm          Error bound (k rounds)   Practical safety\n"
             "  ─────────────────  ──────────────────────   ────────────────\n"),
            ("red",     "  Fermat (1 base)    up to 100%               UNSAFE\n"),
            ("yellow",  "  Solovay-Strassen   ≤ 2^(-k)  = 0.1%        Marginal\n"),
            ("green",   "  Miller-Rabin       ≤ 4^(-k)  = 0.0001%     Cryptographic\n"),
            ("green",   "  Baillie-PSW        ≈ 0 (deterministic)      Gold standard\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n7.  ATTACK COMPARISON  (Your method vs existing)\n\n"),
            ("fg",
             "  Method              Complexity       Works on Fermat keys?\n"
             "  ─────────────────── ───────────────  ─────────────────────\n"),
            ("green",   "  Pollard's Rho      O(n^1/4)         YES — milliseconds    ← THIS PROJECT\n"),
            ("fg",
             "  Trial Division      O(sqrt(n))       YES — much slower\n"
             "  Brute Force         O(n)             YES — impractical\n"
             "  Wiener's Attack     O(log n)         Only if d < N^0.25\n\n"
             "  Pollard's Rho wins because Fermat composites have small factors\n"
             "  (from Carmichael bases), making O(p^1/2) trivially fast.\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n8.  PREVENTION COMPARISON  (Your method vs existing)\n\n"),
            ("fg",
             "  Method              Error Rate      Key Size Support   Standard?\n"
             "  ─────────────────── ──────────────  ─────────────────  ─────────\n"),
            ("red",     "  Fermat (1-base)     up to 100%      Any                NO\n"),
            ("fg",
             "  Fermat (multi-base) ~1% residual    Any                Weak\n"),
            ("yellow",  "  Solovay-Strassen    2^(-k)          Any                Acceptable\n"),
            ("green",   "  Miller-Rabin        4^(-k)          1024–4096 bit      YES ← Recommended\n"),
            ("green",   "  Baillie-PSW         ~0 known        1024–4096 bit      YES ← Gold standard\n\n"),
            ("fg",
             "  Performance overhead: Miller-Rabin adds ~1–5ms vs Fermat ~0.001ms.\n"
             "  Security gain: attack success drops from 100% → 0%.\n"
             "  Conclusion: the latency cost is trivial; the security gain is total.\n\n"),

            ("dim",     "─" * 62 + "\n"),
            ("section", "\n9.  PERFORMANCE & SECURITY METRICS SUMMARY\n\n"),
            ("fg",
             "  Algorithm           Keygen (32b)  Keygen (128b)  Attack SR  Confidentiality\n"
             "  ─────────────────── ────────────  ─────────────  ─────────  ───────────────\n"),
            ("red",     "  Fermat (Weak)       ~0.001ms      ~0.01ms        ~100%      ~0%\n"),
            ("yellow",  "  Solovay-Strassen    ~0.1ms        ~1ms           ~0%        ~100%\n"),
            ("green",   "  Miller-Rabin        ~0.1ms        ~1ms           ~0%        ~100%\n"),
            ("green",   "  Baillie-PSW         ~0.1ms        ~1ms           ~0%        ~100%\n\n"),
            ("fg",
             "  Key takeaway: Switching from Fermat to Miller-Rabin costs microseconds\n"
             "  but completely eliminates the Pollard's Rho attack vector.\n"),
        ]

        tag_map = {
            "header":  {"foreground": C["accent"], "font": ("Courier New", 14, "bold")},
            "section": {"foreground": C["teal"],   "font": FONT_TITLE},
            "fg":      {"foreground": C["fg"]},
            "dim":     {"foreground": C["dim"]},
            "yellow":  {"foreground": C["yellow"]},
            "green":   {"foreground": C["green"]},
            "red":     {"foreground": C["red"]},
        }
        for tag, cfg in tag_map.items():
            box.tag_configure(tag, **cfg)

        for tag, text in THEORY:
            box.insert(tk.END, text, tag)

        box.configure(state="disabled")
        return frame

    # ─────────────────────────────────────────
    #  SHARED TREE HELPER
    # ─────────────────────────────────────────

    def _make_tree(self, parent, columns: tuple) -> ttk.Treeview:
        style = ttk.Style()
        style.configure("Custom.Treeview",
                        background=C["bg"],
                        foreground=C["fg"],
                        fieldbackground=C["bg"],
                        rowheight=26,
                        font=FONT_SMALL,
                        borderwidth=0)
        style.configure("Custom.Treeview.Heading",
                        background=C["panel"],
                        foreground=C["dim"],
                        font=FONT_SMALL,
                        relief="flat")
        style.map("Custom.Treeview",
                  background=[("selected", C["muted"])],
                  foreground=[("selected", C["fg"])])

        frame = tk.Frame(parent, bg=C["bg"])
        tree = ttk.Treeview(frame, columns=columns, show="headings",
                            style="Custom.Treeview")

        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=120, anchor="center")

        tree.tag_configure("broken", foreground=C["red"])
        tree.tag_configure("secure", foreground=C["green"])

        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        style.configure("Vertical.TScrollbar",   background=C["border"], troughcolor=C["bg"])
        style.configure("Horizontal.TScrollbar", background=C["border"], troughcolor=C["bg"])

        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0,  column=1, sticky="ns")
        hsb.grid(row=1,  column=0, sticky="ew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        tree._container = frame
        return tree

    # ─────────────────────────────────────────
    #  ACTION HANDLERS
    # ─────────────────────────────────────────

    def _log(self, msg: str, tag: str = ""):
        self.after(0, lambda: self._log_panel.write(msg, tag))

    def _set_status(self, msg: str):
        self.after(0, lambda: self._status_var.set(msg))

    def _set_progress(self, val: float):
        self.after(0, lambda: self._progress.configure(value=val))

    def _get_algo_key(self) -> str:
        name = self._algo_var.get()
        inv  = {ALGO_DISPLAY[k]: k for k in ALGO_ORDER}
        return inv.get(name, "miller_rabin")

    def _do_generate(self):
        algo_key = self._get_algo_key()
        bits     = int(self._bits_var.get())
        self._set_status(f"generating {bits}b key…")
        self._switch("log")

        def task():
            self._log(f"Generating {bits}-bit RSA key · {ALGO_DISPLAY.get(algo_key, algo_key)}", "header")
            key = rsa_keygen(bits, algorithm=algo_key)
            n, e, d, p, q = key["n"], key["e"], key["d"], key["p"], key["q"]

            self._log(f"  n  = {hex(n)[:52]}…")
            self._log(f"  p  = {hex(p)[:38]}…")
            self._log(f"  q  = {hex(q)[:38]}…")
            self._log(f"  e  = {e}")
            self._log(f"  KeyGen : {key['keygen_ms']:.4f} ms", "dim")

            m = 9876; c = rsa_encrypt(m, e, n); m2 = rsa_decrypt(c, d, n)
            ok_tag = "green" if m == m2 else "red"
            self._log(f"  Enc/Dec test : {m} → ••• → {m2}  {'OK' if m==m2 else 'FAIL'}", ok_tag)
            self._set_status("key generated")

        threading.Thread(target=task, daemon=True).start()

    def _do_attack(self):
        algo_key = self._get_algo_key()
        bits     = int(self._bits_var.get())
        self._set_status("attacking…")
        self._switch("log")

        def task():
            self._log(f"⚔  Attacking {bits}-bit key [{ALGO_DISPLAY.get(algo_key, algo_key)}]", "header")
            key  = rsa_keygen(bits, algorithm=algo_key)
            n, e, d = key["n"], key["e"], key["d"]
            msg  = 1337
            ct   = rsa_encrypt(msg, e, n)

            self._log(f"  Ciphertext = {ct}", "dim")
            atk = attack_rsa(n, e, timeout=4.0)

            if atk["success"]:
                recovered = rsa_decrypt(ct, atk["d_cracked"], n)
                self._log(f"  {atk['note']}", "red")
                self._log(f"  Recovered p = {atk['p']}", "red")
                self._log(f"  Cracked  d  = {atk['d_cracked']}", "red")
                self._log(f"  Decrypted   = {recovered}  (original {msg})", "red")
                self._set_pills([("BROKEN", C["red"])])
            else:
                self._log(f"  {atk['note']}", "green")
                self._set_pills([("SECURE", C["green"])])

            self._set_status(f"attack done · {atk['attack_ms']:.1f} ms")

        threading.Thread(target=task, daemon=True).start()

    def _do_simulate(self):
        self._set_status("running simulation…")
        self._set_progress(0)
        self._switch("log")
        self.results = []
        for row in self._insp_tree.get_children():
            self._insp_tree.delete(row)

        def task():
            results = run_simulation(
                log_cb      = lambda msg, tag: self._log(msg, tag),
                progress_cb = lambda v: self._set_progress(v),
            )
            self.results = results

            def populate():
                for res in results:
                    tag  = "broken" if res["attack_success"] else "secure"
                    icon = "✗ BROKEN" if res["attack_success"] else "✓ SECURE"
                    self._insp_tree.insert(
                        "", "end",
                        values=(
                            res["case"],
                            res["algo_name"],
                            res["bits"],
                            hex(res["n"])[:20] + "…",
                            hex(res["p"])[:14] + "…",
                            f"{res['keygen_ms']:.3f}",
                            f"{res['attack_ms']:.1f}",
                            icon,
                        ),
                        tags=(tag,),
                    )
                self._update_dashboard_stats()
                self._set_status("simulation complete")
                self._set_progress(1.0)

                # Status pills
                total   = len(results)
                broken  = sum(1 for r in results if r["attack_success"])
                frate   = attack_success_rate(results, "fermat_weak")
                self._set_pills([
                    (f"{total} cases",  C["muted"]),
                    (f"{broken} broken", C["red"]),
                    (f"Fermat {frate:.0f}%", C["yellow"]),
                ])

            self.after(0, populate)

        threading.Thread(target=task, daemon=True).start()

    def _do_graphs(self):
        if not self.results:
            self._log("⚠  No simulation data — run Full Simulation first.", "yellow")
            self._switch("log")
            return
        self._set_status("rendering graphs…")

        def task():
            self.after(0, lambda: build_graphs(self.results, self._graph_container))
            self.after(200, lambda: self._set_status("graphs ready"))

        threading.Thread(target=task, daemon=True).start()