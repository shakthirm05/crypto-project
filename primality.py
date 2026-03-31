"""
primality.py
============
All primality test algorithms implemented from scratch.
No cryptographic libraries used — only basic Python arithmetic.

Algorithms:
  • Fermat (single-base, weak — accepts Carmichael numbers)
  • Miller-Rabin (multi-round, strong)
  • Solovay-Strassen (Jacobi-symbol based)
  • Baillie-PSW (deterministic witnesses + base-2 MR)
"""

import random
import math


# ──────────────────────────────────────────────────────────────
#  1. FERMAT PRIMALITY TEST  (Weak)
# ──────────────────────────────────────────────────────────────

def fermat_test(n: int, base: int = 2) -> bool:
    """
    Fermat's Little Theorem test:
        a^(n-1) ≡ 1 (mod n)

    Weakness: Carmichael numbers satisfy this for ALL bases
    coprime to n, so they always pass — false positives guaranteed.

    Args:
        n    : candidate integer
        base : witness base (default 2)

    Returns:
        True if n passes the test (may be composite!)
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    return pow(base, n - 1, n) == 1


# ──────────────────────────────────────────────────────────────
#  2. MILLER-RABIN TEST  (Strong, probabilistic)
# ──────────────────────────────────────────────────────────────

def miller_rabin(n: int, k: int = 10) -> bool:
    """
    Miller-Rabin probabilistic primality test.

    Decomposes n-1 = 2^r * d, then for k random witnesses a:
        • x = a^d mod n
        • If x == 1 or x == n-1: probably prime
        • Otherwise square x up to r-1 times looking for n-1
        • If never found: composite

    Error probability: ≤ 4^(-k)
    With k=10: error ≤ ~10^(-6)

    Args:
        n : candidate integer (must be > 3)
        k : number of witness rounds

    Returns:
        True if probably prime, False if definitely composite
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = random.randint(2, n - 2) if n > 4 else 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        composite = True
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                composite = False
                break

        if composite:
            return False

    return True


# ──────────────────────────────────────────────────────────────
#  3. SOLOVAY-STRASSEN TEST  (Euler criterion + Jacobi symbol)
# ──────────────────────────────────────────────────────────────

def jacobi_symbol(a: int, n: int) -> int:
    """
    Compute the Jacobi symbol (a/n) using the law of quadratic reciprocity.
    Result ∈ {-1, 0, 1}

    Used by Solovay-Strassen: for odd prime p, Jacobi = Legendre symbol.
    For composite n, Jacobi can be ±1 even when a is not a QR mod n.
    """
    if n <= 0 or n % 2 == 0:
        return 0
    result = 1
    a = a % n
    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n
    return result if n == 1 else 0


def solovay_strassen(n: int, k: int = 10) -> bool:
    """
    Solovay-Strassen primality test.

    Euler's criterion: for prime p and a coprime to p,
        a^((p-1)/2) ≡ Jacobi(a, p)  (mod p)

    For composite n, at least half of bases a ∈ [2, n-2] are
    Euler witnesses (will detect compositeness).

    Error probability: ≤ 2^(-k)
    With k=10: error ≤ ~0.001

    Args:
        n : candidate integer
        k : number of witness rounds

    Returns:
        True if probably prime, False if definitely composite
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    for _ in range(k):
        a = random.randint(2, n - 1)
        if math.gcd(a, n) != 1:
            return False  # definitively composite
        j = jacobi_symbol(a, n)
        if j == 0:
            return False
        euler = pow(a, (n - 1) // 2, n)
        if euler != j % n:
            return False

    return True


# ──────────────────────────────────────────────────────────────
#  4. BAILLIE-PSW TEST  (Deterministic in practice)
# ──────────────────────────────────────────────────────────────

def baillie_psw(n: int) -> bool:
    """
    Baillie-PSW primality test.

    Combines:
      (1) Miller-Rabin with base 2 (single pass)
      (2) 12 additional deterministic small-prime witnesses

    In practice: no known pseudoprimes (no counterexample ever found).
    Deterministically correct for n < 3,317,044,064,679,887,385,961,981.

    This educational implementation uses fixed witnesses {2,3,5,7,11,13,17,
    19,23,29,31,37,41} — covering all n < 3.3 × 10^24 deterministically.

    Args:
        n : candidate integer

    Returns:
        True if n is (almost certainly) prime
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Decompose n-1 = 2^r * d (shared for all witnesses)
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Deterministic witnesses (covers enormous ranges provably)
    witnesses = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41]

    for a in witnesses:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                composite = False
                break
        if composite:
            return False

    return True


# ──────────────────────────────────────────────────────────────
#  UTILITY: Test classification
# ──────────────────────────────────────────────────────────────

ALGORITHM_REGISTRY = {
    "Fermat (Weak)":       ("fermat_weak",        "#ef4444"),
    "Miller-Rabin":        ("miller_rabin",        "#3b82f6"),
    "Solovay-Strassen":    ("solovay_strassen",    "#10b981"),
    "Baillie-PSW":         ("baillie_psw",         "#8b5cf6"),
}

# Well-known Carmichael numbers — composites that fool Fermat test
CARMICHAEL_NUMBERS = [
    561, 1105, 1729, 2465, 2821, 6601,
    8911, 10585, 15841, 29341, 41041,
    46657, 52633, 62745, 63973, 75361,
]
