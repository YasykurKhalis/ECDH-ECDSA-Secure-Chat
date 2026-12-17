"""ECDH (Elliptic Curve Diffie–Hellman).

User1 memilih d_A acak dan mengirim Q_A = d_A·G; User2 memilih d_B dan mengirim
Q_B = d_B·G. Keduanya lalu menghitung titik yang sama:

    S = d_A·Q_B = d_A·d_B·G = d_B·Q_A

Penyadap hanya melihat Q_A dan Q_B. Untuk mendapatkan S ia harus mencari d dari
Q = d·G (masalah logaritma diskret kurva eliptik, ECDLP), yang dianggap sulit
untuk kurva sebesar P-256.
"""

import secrets

from .curve import INFINITY, P256, record_step


def generate_keypair(curve=P256, record=None):
    """Bangkitkan pasangan kunci: d acak di [1, n − 1] dan Q = d·G."""
    d = secrets.randbelow(curve.n - 1) + 1
    Q = curve.multiply(d, curve.G)
    record_step(record, "d (kunci privat, acak di [1, n−1])", d, private=True)
    record_step(record, "Q = d·G (kunci publik)", Q)
    return d, Q


def validate_public_key(Q, curve=P256):
    """Validasi penuh kunci publik dari pihak lain sebelum dipakai.

    Tanpa validasi ini, lawan bisa mengirim titik di luar kurva atau titik
    berorde kecil. Hasil d·Q lalu jatuh ke grup kecil dan membocorkan d mod
    (orde kecil) — dikenal sebagai invalid-curve dan small-subgroup attack.
    """
    if Q is INFINITY:
        raise ValueError("kunci publik tidak boleh titik di tak hingga")
    if not curve.is_on_curve(Q):
        raise ValueError("kunci publik tidak terletak di kurva")
    # Pada kurva berkofaktor 1 (P-256), setiap titik di kurva selain O pasti
    # berorde n, jadi pemeriksaan n·Q = O hanya perlu bila h > 1.
    if curve.h != 1 and curve.multiply(curve.n, Q) is not INFINITY:
        raise ValueError("kunci publik tidak berada di subgrup berorde n")


def shared_secret(d, Q_peer, curve=P256, record=None):
    """Hitung S = d·Q_lawan setelah memvalidasi Q_lawan. Mengembalikan titik S.

    Yang dipakai sebagai rahasia bersama adalah koordinat x dari S.
    """
    if type(d) is not int or not (1 <= d < curve.n):
        raise ValueError("kunci privat harus bilangan bulat di rentang [1, n−1]")
    validate_public_key(Q_peer, curve)
    S = curve.multiply(d, Q_peer)
    if S is INFINITY:
        raise ValueError("rahasia bersama tidak boleh titik di tak hingga")
    record_step(record, "Q lawan (sudah divalidasi)", Q_peer)
    record_step(record, "S = d·Q_lawan", S, private=True)
    record_step(record, "x(S) (rahasia bersama)", S.x, private=True)
    return S
