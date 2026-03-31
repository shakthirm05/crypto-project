"""
main.py
=======
Entry point for the Fermat RSA Security Analysis tool.

Run with:
    python main.py

Requirements:
    Python 3.11+
    matplotlib  (pip install matplotlib)

Project structure:
    main.py        — entry point (this file)
    primality.py   — Fermat, Miller-Rabin, Solovay-Strassen, Baillie-PSW
    rsa_core.py    — RSA key generation, encrypt, decrypt (from scratch)
    attack.py      — Pollard's Rho factorization attack
    simulator.py   — full simulation engine (96 test cases)
    graphs.py      — 6 Matplotlib result graphs
    gui.py         — Tkinter GUI (sidebar + 5 panels)
"""

import os
import sys

# ── Ensure all modules are importable from this directory ────
sys.path.insert(0, os.path.dirname(__file__))


def _check_dependencies():
    missing = []
    for pkg in ("matplotlib",):
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        print("Missing packages:", ", ".join(missing))
        print("Install with:  pip install", " ".join(missing))
        sys.exit(1)


def main():
    _check_dependencies()
    from gui import App
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
