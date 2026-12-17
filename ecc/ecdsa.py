"""ECDSA (Elliptic Curve Digital Signature Algorithm) dengan SHA-256.

Menandatangani pesan m dengan kunci privat d:
    z = SHA-256(m) sebagai bilangan, dipotong ke panjang bit n
    k = nonce deterministik RFC 6979 (unik untuk setiap pasangan d dan m)
    R = k·G,  r = x(R) mod n
    s = k⁻¹·(z + r·d) mod n

Memverifikasi (r, s) dengan kunci publik Q = d·G:
    w = s⁻¹ mod n,  u1 = z·w mod n,  u2 = r·w mod n
    X = u1·G + u2·Q;  sah jika x(X) mod n == r

Mengapa benar: X = w·z·G + w·r·d·G = w·(z + r·d)·G = k·G = R, karena
w = s⁻¹ = k·(z + r·d)⁻¹.
"""

import hashlib
import hmac
import itertools

from .curve import INFINITY, P256, inverse_mod, record_step
from .ecdh import validate_public_key


def bits2int(data, qlen):
    """Ubah byte menjadi bilangan, lalu ambil qlen bit paling kiri (RFC 6979 §2.3.2)."""
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - qlen
    return value >> excess if excess > 0 else value


def hash_message(message, curve=P256):
    """z = SHA-256(pesan) sebagai bilangan, dipotong ke panjang bit n."""
    return bits2int(hashlib.sha256(message).digest(), curve.n.bit_length())


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def rfc6979_nonces(d, message_hash, curve=P256):
    """Hasilkan deret kandidat k menurut RFC 6979 §3.2 (HMAC-SHA256).

    k diturunkan dari kunci privat d dan hash pesan, sehingga:
    - pesan berbeda selalu mendapat k berbeda (k yang sama untuk dua pesan
      membocorkan d, lihat attacks/nonce_reuse.py);
    - keamanan tidak bergantung pada generator acak saat menandatangani.
    Berupa generator karena kandidat k bisa ditolak (jika r = 0 atau s = 0).
    """
    n = curve.n
    if type(d) is not int or not (1 <= d < n):
        raise ValueError("kunci privat harus bilangan bulat di rentang [1, n−1]")
    qlen = n.bit_length()
    rlen = (qlen + 7) // 8
    x = d.to_bytes(rlen, "big")  # int2octets(d)
    h = (bits2int(message_hash, qlen) % n).to_bytes(rlen, "big")  # bits2octets(h1)

    V = b"\x01" * 32
    K = b"\x00" * 32
    K = _hmac(K, V + b"\x00" + x + h)
    V = _hmac(K, V)
    K = _hmac(K, V + b"\x01" + x + h)
    V = _hmac(K, V)
    while True:
        T = b""
        while len(T) < rlen:
            V = _hmac(K, V)
            T += V
        k = bits2int(T, qlen)
        if 1 <= k < n:
            yield k
        K = _hmac(K, V + b"\x00")
        V = _hmac(K, V)


def sign_with_k(d, z, k, curve=P256, record=None):
    """Inti ECDSA: tanda tangan untuk hash z dengan nonce k yang sudah dipilih.

    Mengembalikan None jika r = 0 atau s = 0 (k harus diganti). Dipisah dari
    sign() agar attacks/nonce_reuse.py bisa meniru penanda tangan yang keliru
    memakai k yang sama dua kali. Kode aplikasi selalu memakai sign().
    """
    if type(d) is not int or not (1 <= d < curve.n):
        raise ValueError("kunci privat harus bilangan bulat di rentang [1, n−1]")
    if type(k) is not int or not (1 <= k < curve.n):
        raise ValueError("nonce k harus bilangan bulat di rentang [1, n−1]")
    R = curve.multiply(k, curve.G)
    if R is INFINITY:
        return None
    r = R.x % curve.n
    s = inverse_mod(k, curve.n) * (z + r * d) % curve.n
    if r == 0 or s == 0:
        return None
    record_step(record, "k (nonce RFC 6979)", k, private=True)
    record_step(record, "R = k·G", R)
    record_step(record, "r = x(R) mod n", r)
    record_step(record, "s = k⁻¹·(z + r·d) mod n", s)
    return r, s


def sign(d, message, curve=P256, record=None):
    """Tanda tangani `message` (bytes) dengan kunci privat d. Mengembalikan (r, s)."""
    if type(d) is not int or not (1 <= d < curve.n):
        raise ValueError("kunci privat harus bilangan bulat di rentang [1, n−1]")
    z = hash_message(message, curve)
    record_step(record, "d (kunci privat penanda tangan)", d, private=True)
    record_step(record, "z = SHA-256(pesan) sebagai bilangan", z)
    nonces = rfc6979_nonces(d, hashlib.sha256(message).digest(), curve)
    for k in itertools.islice(nonces, 100):
        signature = sign_with_k(d, z, k, curve, record)
        if signature is not None:
            return signature
    # Di P-256 kandidat pertama hampir pasti sah. Batas ini untuk kurva mainan:
    # di sana r selalu 3 atau 0, sehingga bila z + 3d ≡ 0 (mod 5), s = 0 untuk k mana pun.
    raise ValueError("tidak ada k yang menghasilkan r ≠ 0 dan s ≠ 0")


def verify(Q, message, signature, curve=P256, record=None):
    """Periksa tanda tangan (r, s) atas `message` dengan kunci publik Q.

    Q divalidasi secara defensif (bukan O, di kurva, dan berada di subgrup
    berorde n) agar modul ini tetap aman dipakai terpisah dari protocol.py.
    """
    r, s = signature
    n = curve.n
    record_step(record, "Q (kunci publik penanda tangan)", Q)
    record_step(record, "(r, s) yang diterima", (r, s))
    try:
        validate_public_key(Q, curve)
    except ValueError:
        record_step(record, "Q harus titik sah di subgrup berorde n (bukan O)", False)
        return False
    if type(r) is not int or type(s) is not int or not (1 <= r < n and 1 <= s < n):
        record_step(record, "r dan s harus di rentang [1, n−1]", False)
        return False
    z = hash_message(message, curve)
    w = inverse_mod(s, n)
    u1 = z * w % n
    u2 = r * w % n
    X = curve.add(curve.multiply(u1, curve.G), curve.multiply(u2, Q))
    valid = X is not INFINITY and X.x % n == r
    record_step(record, "z = SHA-256(pesan) sebagai bilangan", z)
    record_step(record, "w = s⁻¹ mod n", w)
    record_step(record, "u1 = z·w mod n", u1)
    record_step(record, "u2 = r·w mod n", u2)
    record_step(record, "X = u1·G + u2·Q", X)
    record_step(record, "r == x(X) mod n ?", valid)
    return valid


def signature_to_bytes(signature, curve=P256):
    """Kodekan (r, s) sebagai r ‖ s dengan panjang tetap (64 byte untuk P-256)."""
    size = (curve.n.bit_length() + 7) // 8
    r, s = signature
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def signature_from_bytes(data, curve=P256):
    """Kebalikan signature_to_bytes."""
    size = (curve.n.bit_length() + 7) // 8
    if len(data) != 2 * size:
        raise ValueError(f"tanda tangan harus {2 * size} byte (r ‖ s)")
    return int.from_bytes(data[:size], "big"), int.from_bytes(data[size:], "big")
