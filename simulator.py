"""
simulator.py
============
Simulation engine: runs test cases across all algorithms and bit sizes,
collecting timing, attack success, and security metrics.

Produces structured result records consumed by the GUI and graph modules.
"""

import time
import json
from typing import Callable

from primality import ALGORITHM_REGISTRY
from rsa_core import rsa_keygen, rsa_encrypt, rsa_decrypt
from attack import attack_rsa


# ──────────────────────────────────────────────────────────────
#  SIMULATION PARAMETERS
# ──────────────────────────────────────────────────────────────

BIT_SIZES       = [32, 64, 96, 128]
CASES_PER_CELL  = 6          # cases per (algorithm × bit-size) cell
ATTACK_TIMEOUT  = 1.5        # seconds per attack attempt
TEST_MESSAGE    = 42         # plaintext used for enc/dec verification

# Ordered algorithm keys for consistent display
ALGO_ORDER = [
    "fermat_weak",
    "miller_rabin",
    "solovay_strassen",
    "baillie_psw",
]

ALGO_DISPLAY = {
    "fermat_weak":       "Fermat (Weak)",
    "miller_rabin":      "Miller-Rabin",
    "solovay_strassen":  "Solovay-Strassen",
    "baillie_psw":       "Baillie-PSW",
}

ALGO_COLOR = {
    "fermat_weak":       "#ef4444",
    "miller_rabin":      "#3b82f6",
    "solovay_strassen":  "#10b981",
    "baillie_psw":       "#8b5cf6",
}


# ──────────────────────────────────────────────────────────────
#  SINGLE TEST CASE
# ──────────────────────────────────────────────────────────────

def run_case(case_id: int, bits: int, algo_key: str) -> dict:
    """
    Execute one test case:
      1. Generate RSA keypair
      2. Encrypt a test message
      3. Run Pollard's Rho attack
      4. Attempt decryption with cracked key

    Returns a result dict with all metrics.
    """
    # Key generation
    key = rsa_keygen(bits, algorithm=algo_key)
    n, e, d, p, q = key["n"], key["e"], key["d"], key["p"], key["q"]

    # Encrypt test message
    ciphertext = rsa_encrypt(TEST_MESSAGE, e, n)

    # Attack
    atk = attack_rsa(n, e, timeout=ATTACK_TIMEOUT)

    # Decryption check
    decrypted_by_attacker = None
    if atk["success"] and atk["d_cracked"]:
        try:
            decrypted_by_attacker = rsa_decrypt(ciphertext, atk["d_cracked"], n)
        except Exception:
            decrypted_by_attacker = None

    confidential = not atk["success"]

    return {
        "case":         case_id,
        "algo_key":     algo_key,
        "algo_name":    ALGO_DISPLAY[algo_key],
        "bits":         bits,
        "n":            n,
        "p":            p,
        "q":            q,
        "e":            e,
        "keygen_ms":    key["keygen_ms"],
        "attack_ms":    atk["attack_ms"],
        "attack_success": atk["success"],
        "attack_note":  atk["note"],
        "confidential": confidential,
        "decrypted_by_attacker": decrypted_by_attacker,
        "message":      TEST_MESSAGE,
        "ciphertext":   ciphertext,
    }


# ──────────────────────────────────────────────────────────────
#  FULL SIMULATION
# ──────────────────────────────────────────────────────────────

def run_simulation(
    log_cb:      Callable[[str, str], None] | None = None,
    progress_cb: Callable[[float], None]   | None  = None,
) -> list[dict]:
    """
    Run all test cases: 4 algorithms × 4 bit-sizes × 6 cases = 96 total.

    Args:
        log_cb      : optional callback(message, color_tag) for live logging
        progress_cb : optional callback(fraction 0..1) for progress bar

    Returns:
        List of result dicts (one per test case)
    """

    def log(msg: str, tag: str = ""):
        if log_cb:
            log_cb(msg, tag)

    total_cases = len(ALGO_ORDER) * len(BIT_SIZES) * CASES_PER_CELL
    results: list[dict] = []
    case_id = 1

    log("━" * 68, "dim")
    log("  FERMAT PRIMALITY TEST — RSA SECURITY SIMULATION", "header")
    log(f"  {total_cases} test cases  ·  {len(ALGO_ORDER)} algorithms  ·  {len(BIT_SIZES)} key sizes", "dim")
    log("━" * 68, "dim")

    for bits in BIT_SIZES:
        log(f"\n  ▸ {bits}-bit keys", "section")
        log(f"  {'#':<4}  {'Algorithm':<22}  {'KeyGen':>8}  {'Attack':>9}  Status", "dim")
        log("  " + "─" * 56, "dim")

        for _ in range(CASES_PER_CELL):
            for algo_key in ALGO_ORDER:
                result = run_case(case_id, bits, algo_key)
                results.append(result)

                status = "BROKEN" if result["attack_success"] else "SECURE"
                tag    = "red" if result["attack_success"] else "green"
                icon   = "✗" if result["attack_success"] else "✓"

                log(
                    f"  {case_id:<4}  {result['algo_name']:<22}  "
                    f"{result['keygen_ms']:>7.3f}ms  "
                    f"{result['attack_ms']:>8.1f}ms  "
                    f"{icon} {status}",
                    tag,
                )

                if progress_cb:
                    progress_cb(case_id / total_cases)

                case_id += 1

    # ── Summary ──
    log("\n" + "━" * 68, "dim")
    log("  SUMMARY", "header")
    log("━" * 68, "dim")

    for algo_key in ALGO_ORDER:
        subset  = [r for r in results if r["algo_key"] == algo_key]
        broken  = sum(1 for r in subset if r["attack_success"])
        total   = len(subset)
        pct     = broken / total * 100 if total else 0
        tag     = "red" if pct > 50 else "green"
        bar     = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
        log(f"  {ALGO_DISPLAY[algo_key]:<22}  {bar}  {broken:>2}/{total}  ({pct:.0f}%)", tag)

    log("\n  Simulation complete. Open the Graphs tab to visualise results.", "dim")

    # Persist results (n omitted — too large for JSON on big keys)
    _save_results(results)
    return results


def _save_results(results: list[dict]) -> None:
    """Persist simulation results to JSON (n/p/q as hex strings)."""
    serialisable = []
    for r in results:
        row = dict(r)
        for key in ("n", "p", "q", "ciphertext", "decrypted_by_attacker"):
            if isinstance(row.get(key), int):
                row[key] = hex(row[key])
        serialisable.append(row)
    try:
        with open("simulation_logs.json", "w") as f:
            json.dump(serialisable, f, indent=2)
    except OSError:
        pass


# ──────────────────────────────────────────────────────────────
#  QUICK STATS HELPERS  (used by graphs module)
# ──────────────────────────────────────────────────────────────

def attack_success_rate(results: list[dict], algo_key: str) -> float:
    subset = [r for r in results if r["algo_key"] == algo_key]
    if not subset:
        return 0.0
    return sum(1 for r in subset if r["attack_success"]) / len(subset) * 100


def avg_metric(results: list[dict], algo_key: str, bits: int, field: str) -> float:
    subset = [r for r in results if r["algo_key"] == algo_key and r["bits"] == bits]
    if not subset:
        return 0.0
    return sum(r[field] for r in subset) / len(subset)


def confidentiality_rate(results: list[dict], algo_key: str) -> float:
    subset = [r for r in results if r["algo_key"] == algo_key]
    if not subset:
        return 0.0
    return sum(1 for r in subset if r["confidential"]) / len(subset) * 100
