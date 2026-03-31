"""
attack.py
=========
Pollard's Rho factorization attack on RSA moduli.

This attack exploits the structural weakness of RSA keys generated with
Fermat pseudoprimes: the modulus n = p*q has small factor p (from the
Carmichael base), which Pollard's Rho finds in O(p^(1/2)) steps.

Algorithm overview:
  • Floyd's cycle detection on the sequence x_{n+1} = f(x_n) mod n
  • f(x) = x² + c mod n
  • Detects when gcd(|x - y|, n) reveals a non-trivial factor
  • Time complexity: O(n^(1/4)) overall, O(p^(1/2)) for factor p
"""

import math
import random
import time


# ──────────────────────────────────────────────────────────────
#  POLLARD'S RHO — CORE FACTORIZATION
# ──────────────────────────────────────────────────────────────

def pollards_rho(n: int, timeout: float = 2.0) -> int | None:
    """
    Pollard's Rho integer factorization algorithm.

    Uses Floyd's cycle detection with polynomial f(x) = x² + c mod n.
    Tries multiple random starting values to handle cycles.

    Args:
        n       : composite integer to factor
        timeout : maximum seconds before giving up

    Returns:
        A non-trivial factor of n, or None if timeout exceeded
    """
    if n % 2 == 0:
        return 2

    start = time.perf_counter()

    for attempt in range(12):   # Multiple c values to escape failed cycles
        if time.perf_counter() - start > timeout:
            return None

        x = random.randint(2, n - 1)
        y = x
        c = random.randint(1, n - 1)
        d = 1

        def f(val):
            return (val * val + c) % n

        while d == 1:
            if time.perf_counter() - start > timeout:
                return None
            x = f(x)
            y = f(f(y))
            d = math.gcd(abs(x - y), n)

        if 1 < d < n:
            return d
        # d == n means cycle without factor — try new c

    return None


# ──────────────────────────────────────────────────────────────
#  FULL RSA ATTACK
# ──────────────────────────────────────────────────────────────

def attack_rsa(n: int, e: int, timeout: float = 2.0) -> dict:
    """
    Attempt to break RSA by factoring the modulus n.

    Steps:
      1. Factor n = p * q using Pollard's Rho
      2. Compute φ(n) = (p-1)(q-1)
      3. Recover private key d = e^-1 mod φ(n)

    Args:
        n       : RSA modulus (public)
        e       : RSA public exponent (public)
        timeout : seconds allocated to factorization

    Returns:
        dict with keys:
          success    : bool — whether the attack succeeded
          p, q       : recovered factors (or None)
          d_cracked  : recovered private exponent (or None)
          attack_ms  : time taken in milliseconds
          note       : human-readable outcome string
    """
    t0 = time.perf_counter()
    factor = pollards_rho(n, timeout=timeout)
    attack_ms = (time.perf_counter() - t0) * 1000

    if factor is None or not (1 < factor < n):
        return {
            "success":   False,
            "p":         None,
            "q":         None,
            "d_cracked": None,
            "attack_ms": attack_ms,
            "note":      "Factorization timed out — modulus is secure",
        }

    p = factor
    q = n // p

    if p * q != n:
        return {
            "success":   False,
            "p":         None,
            "q":         None,
            "d_cracked": None,
            "attack_ms": attack_ms,
            "note":      "Factor found but verification failed",
        }

    phi = (p - 1) * (q - 1)
    try:
        d_cracked = pow(e, -1, phi)
    except Exception as err:
        return {
            "success":   False,
            "p":         p,
            "q":         q,
            "d_cracked": None,
            "attack_ms": attack_ms,
            "note":      f"Factors found but key recovery failed: {err}",
        }

    return {
        "success":   True,
        "p":         p,
        "q":         q,
        "d_cracked": d_cracked,
        "attack_ms": attack_ms,
        "note":      f"RSA broken in {attack_ms:.1f} ms — private key recovered",
    }
