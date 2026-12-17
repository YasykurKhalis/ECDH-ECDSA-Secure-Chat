"""HKDF-SHA256 (RFC 5869): mengubah rahasia bersama ECDH menjadi kunci AES.

x(S) hasil ECDH adalah koordinat titik, bukan string acak yang seragam,
sehingga tidak langsung dipakai sebagai kunci. HKDF bekerja dalam dua tahap:

1. Extract: PRK = HMAC-SHA256(salt, IKM)
   "Memadatkan" entropi IKM menjadi kunci acak semu sepanjang 32 byte.
2. Expand:  T(i) = HMAC-SHA256(PRK, T(i−1) ‖ info ‖ i),  OKM = T(1) ‖ T(2) ‖ …
   Memperpanjang PRK menjadi L byte kunci. `info` mengikat kunci ke konteksnya;
   di aplikasi ini isinya kedua public key ECDH dan kedua nonce handshake.
"""

import hashlib
import hmac
import math

from .curve import record_step

HASH_LEN = 32  # panjang output SHA-256 dalam byte


def hkdf_extract(salt, ikm):
    """Tahap extract: PRK = HMAC-SHA256(salt, IKM)."""
    if not salt:
        salt = b"\x00" * HASH_LEN  # RFC 5869: salt kosong diganti HashLen byte nol
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    """Tahap expand: OKM = T(1) ‖ T(2) ‖ …, dipotong menjadi `length` byte."""
    if type(length) is not int or length < 0 or length > 255 * HASH_LEN:
        raise ValueError("panjang output HKDF harus di rentang 0 .. 255 × 32 byte")
    okm = b""
    t = b""
    for i in range(1, math.ceil(length / HASH_LEN) + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    return okm[:length]


def hkdf(ikm, salt, info, length, record=None):
    """HKDF lengkap (extract lalu expand). Mengembalikan `length` byte kunci."""
    prk = hkdf_extract(salt, ikm)
    okm = hkdf_expand(prk, info, length)
    record_step(record, "IKM = x(S)", ikm, private=True)
    record_step(record, "salt", salt)
    record_step(record, "info", info)
    record_step(record, "PRK = HMAC-SHA256(salt, IKM)", prk, private=True)
    record_step(record, f"OKM = HKDF-Expand(PRK, info, {length})", okm, private=True)
    return okm
