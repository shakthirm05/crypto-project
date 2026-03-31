"""
rsa_core.py
===========
RSA key generation, encryption and decryption — implemented from scratch.

No cryptographic libraries are used.
Key steps:
  1. Generate primes p, q using a chosen primality algorithm
  2. Compute n = p*q,  φ(n) = (p-1)(q-1)
  3. Choose e = 65537 (standard public exponent)
  4. Compute d = e^-1 mod φ(n) via Extended Euclidean Algorithm
  5. Encrypt: c = m^e mod n
  6. Decrypt: m = c^d mod n
"""

import secrets
import time
from primality import (
    fermat_test, miller_rabin, solovay_strassen, baillie_psw,
    CARMICHAEL_NUMBERS,
)


# ──────────────────────────────────────────────────────────────
#  EXTENDED EUCLIDEAN ALGORITHM  (from scratch)
# ──────────────────────────────────────────────────────────────

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Extended Euclidean Algorithm.
    Returns (gcd, x, y) such that a*x + b*y = gcd(a, b).

    Complexity: O(log min(a, b))
    """
    if a == 0:
        return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def mod_inverse(e: int, phi: int) -> int:
    """
    Compute modular inverse of e mod phi using Extended Euclidean.
    Raises ValueError if gcd(e, phi) ≠ 1.
    """
    g, x, _ = extended_gcd(e % phi, phi)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist: gcd({e}, {phi}) = {g}")
    return x % phi


# ──────────────────────────────────────────────────────────────
#  PRIME GENERATION
# ──────────────────────────────────────────────────────────────

def _get_weak_pseudoprime(bits: int) -> int:
    """
    Generate a composite number that passes Fermat's test (base 2).
    Built by multiplying a Carmichael number with a random odd factor,
    producing an RSA 'prime' that is trivially factorable.
    """
    import random
    base = random.choice(CARMICHAEL_NUMBERS)
    if bits <= base.bit_length():
        return base
    needed = bits - base.bit_length()
    if needed < 2:
        return base
    extra = secrets.randbits(needed) | 1
    if extra < 3:
        extra = 3
    return base * extra


def generate_prime(bits: int, algorithm: str = "miller_rabin") -> int:
    """
    Generate a genuine probable prime of the given bit-length
    using the specified primality test.

    Args:
        bits      : desired bit-length of the prime
        algorithm : one of 'miller_rabin', 'solovay_strassen', 'baillie_psw'

    Returns:
        An integer that passes the chosen primality test
    """
    test_fn = {
        "miller_rabin":     miller_rabin,
        "solovay_strassen": solovay_strassen,
        "baillie_psw":      baillie_psw,
    }.get(algorithm, miller_rabin)

    while True:
        # Ensure high bit set (true bit-length) and odd
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if test_fn(p):
            return p


# ──────────────────────────────────────────────────────────────
#  RSA KEY GENERATION
# ──────────────────────────────────────────────────────────────

def rsa_keygen(bits: int, algorithm: str = "miller_rabin") -> dict:
    """
    Generate an RSA key pair.

    For 'fermat_weak': p and q are Carmichael-based composites that
    pass the Fermat test — n is trivially factorable by Pollard's Rho.

    For all other algorithms: p and q are genuine primes.

    Args:
        bits      : total RSA modulus bit-length (e.g. 64, 96, 128)
        algorithm : 'fermat_weak' | 'miller_rabin' | 'solovay_strassen' | 'baillie_psw'

    Returns:
        dict with keys: n, e, d, p, q, bits, algorithm, keygen_ms
    """
    half = bits // 2
    t0 = time.perf_counter()

    if algorithm == "fermat_weak":
        p = _get_weak_pseudoprime(half)
        q = _get_weak_pseudoprime(half)
        while q == p:
            q = _get_weak_pseudoprime(half)
    else:
        p = generate_prime(half, algorithm)
        q = generate_prime(half, algorithm)
        while q == p:
            q = generate_prime(half, algorithm)

    n = p * q
    e = 65537
    phi = (p - 1) * (q - 1)

    try:
        d = mod_inverse(e, phi)
    except (ValueError, Exception):
        # Degenerate case (gcd ≠ 1 for composite p/q): use Python built-in fallback
        try:
            d = pow(e, -1, phi)
        except Exception:
            d = 0  # signals broken key

    keygen_ms = (time.perf_counter() - t0) * 1000

    return {
        "n":          n,
        "e":          e,
        "d":          d,
        "p":          p,
        "q":          q,
        "bits":       bits,
        "algorithm":  algorithm,
        "keygen_ms":  keygen_ms,
    }


# ──────────────────────────────────────────────────────────────
#  ENCRYPT / DECRYPT
# ──────────────────────────────────────────────────────────────

def rsa_encrypt(message: int, e: int, n: int) -> int:
    """RSA encryption: c = m^e mod n"""
    return pow(message, e, n)


def rsa_decrypt(ciphertext: int, d: int, n: int) -> int:
    """RSA decryption: m = c^d mod n"""
    return pow(ciphertext, d, n)
