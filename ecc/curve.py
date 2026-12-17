"""Kurva eliptik bentuk Weierstrass pendek:  y² = x³ + a·x + b  (mod p).

Isi modul:
- Point dan INFINITY (titik di tak hingga O, elemen identitas grup)
- inverse_mod: invers modular dengan algoritma Euclid yang diperluas
- Curve: is_on_curve, add (point addition), double (point doubling),
  multiply (perkalian skalar double-and-add), encode_point / decode_point
- P256 (secp256r1) dan TOY (kurva mainan y² = x³ + 2x + 3 mod 97)

Semua rumus berlaku untuk kurva mana pun, jadi kode yang sama dipakai untuk
P-256 maupun kurva mainan yang bisa dihitung dengan tangan.
"""

from dataclasses import dataclass
from typing import NamedTuple


class Point(NamedTuple):
    """Titik affine (x, y) pada kurva."""

    x: int
    y: int


# Titik di tak hingga O. Ia elemen identitas grup: P + O = P dan P + (−P) = O.
# Titik ini tidak punya koordinat (x, y), jadi diwakili dengan None.
INFINITY = None


def record_step(record, label, value, private=False):
    """Tambahkan satu langkah perhitungan ke `record` (sebuah list) jika diberikan.

    Setiap operasi ECC menerima argumen opsional `record` agar nilai antaranya
    bisa ditampilkan di UI dan laporan. `private=True` menandai nilai rahasia
    (d, k, S, kunci sesi) yang disembunyikan UI secara default.
    """
    if record is not None:
        record.append({"label": label, "value": value, "private": private})


def inverse_mod(a, m):
    """Hitung a⁻¹ mod m, yaitu x dengan a·x ≡ 1 (mod m), memakai Euclid diperluas.

    Algoritma Euclid mencari gcd(a, m) lewat pembagian berulang. Versi
    "diperluas" sekaligus melacak koefisien s sehingga setiap sisa r memenuhi
    r ≡ s·a (mod m). Saat sisa terakhir (= gcd) bernilai 1, koefisiennya
    adalah invers a.
    """
    if type(a) is not int or type(m) is not int:
        raise TypeError("a dan m harus bilangan bulat (int)")
    if m <= 1:
        raise ValueError("modulus harus lebih besar dari 1")
    a %= m
    old_r, r = a, m  # sisa pembagian
    old_s, s = 1, 0  # koefisien: old_r ≡ old_s·a dan r ≡ s·a (mod m)
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ZeroDivisionError(f"{a} tidak punya invers modulo {m} (gcd = {old_r})")
    return old_s % m


@dataclass(frozen=True)
class Curve:
    """Parameter domain kurva y² = x³ + a·x + b (mod p).

    G adalah titik basis (generator) berorde n, artinya n·G = O.
    Kofaktor h = (jumlah titik di kurva) / n.
    """

    name: str
    p: int
    a: int
    b: int
    G: Point
    n: int
    h: int

    @property
    def coord_size(self):
        """Panjang satu koordinat dalam byte (32 untuk P-256, 1 untuk kurva mainan)."""
        return (self.p.bit_length() + 7) // 8

    def is_on_curve(self, P):
        """True jika P = O, atau 0 ≤ x, y < p dan y² ≡ x³ + a·x + b (mod p)."""
        if P is INFINITY:
            return True
        if not isinstance(P, tuple) or len(P) != 2:
            return False
        x, y = P
        if type(x) is not int or type(y) is not int:
            return False
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def double(self, P, record=None):
        """Point doubling: 2P = P + P.

        Tarik garis singgung kurva di P, dengan gradien λ = (3x² + a) / (2y).
        Garis itu memotong kurva di satu titik lagi; cerminannya terhadap
        sumbu x adalah 2P.
        """
        if P is INFINITY or P.y == 0:
            return INFINITY  # garis singgung vertikal: hasilnya O
        lam = (3 * P.x * P.x + self.a) * inverse_mod(2 * P.y, self.p) % self.p
        x3 = (lam * lam - 2 * P.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        record_step(record, "λ = (3x² + a) / (2y) mod p", lam)
        record_step(record, "2P = (λ² − 2x, λ(x − x₃) − y)", Point(x3, y3))
        return Point(x3, y3)

    def add(self, P, Q, record=None):
        """Point addition: P + Q.

        Tarik garis melalui P dan Q, dengan gradien λ = (y₂ − y₁) / (x₂ − x₁).
        Garis itu memotong kurva di titik ketiga; cerminannya adalah P + Q.
        """
        if P is INFINITY:
            return Q
        if Q is INFINITY:
            return P
        if P.x == Q.x:
            if (P.y + Q.y) % self.p == 0:
                return INFINITY  # Q = −P: garis vertikal, P + (−P) = O
            return self.double(P, record)  # P = Q: pakai rumus doubling
        lam = (Q.y - P.y) * inverse_mod(Q.x - P.x, self.p) % self.p
        x3 = (lam * lam - P.x - Q.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        record_step(record, "λ = (y₂ − y₁) / (x₂ − x₁) mod p", lam)
        record_step(record, "P + Q = (λ² − x₁ − x₂, λ(x₁ − x₃) − y₁)", Point(x3, y3))
        return Point(x3, y3)

    def multiply(self, k, P, record=None):
        """Perkalian skalar k·P dengan metode double-and-add.

        Bit k dibaca dari kiri ke kanan: untuk setiap bit, R = 2R, lalu jika
        bitnya 1, R = R + P. Cukup ±log₂(k) kali doubling (256 untuk P-256),
        bukan k − 1 kali penjumlahan yang mustahil untuk k sebesar 2²⁵⁶.
        """
        if type(k) is not int or k < 0:
            raise ValueError("skalar harus bilangan bulat ≥ 0")
        R = INFINITY
        for bit in bin(k)[2:]:
            R = self.double(R)
            if bit == "1":
                R = self.add(R, P)
            record_step(record, f"bit {bit}: R = 2R" + (" + P" if bit == "1" else ""), R)
        return R

    def encode_point(self, P):
        """Kodekan titik dalam format uncompressed SEC1: 0x04 ‖ x ‖ y."""
        if P is INFINITY:
            raise ValueError("titik di tak hingga tidak bisa dikodekan")
        size = self.coord_size
        return b"\x04" + P.x.to_bytes(size, "big") + P.y.to_bytes(size, "big")

    def decode_point(self, data):
        """Kebalikan encode_point. Menolak format salah dan titik di luar kurva."""
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("data titik harus berupa bytes")
        size = self.coord_size
        if len(data) != 1 + 2 * size or data[0] != 0x04:
            raise ValueError(f"titik harus {1 + 2 * size} byte berformat 0x04 ‖ x ‖ y")
        P = Point(int.from_bytes(data[1 : 1 + size], "big"), int.from_bytes(data[1 + size :], "big"))
        if P.x >= self.p or P.y >= self.p:
            raise ValueError("koordinat titik harus lebih kecil dari p")
        if not self.is_on_curve(P):
            raise ValueError("titik tidak terletak di kurva")
        return P


# P-256 / secp256r1, parameter dari SEC 2 dan NIST FIPS 186-4.
_P256_p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256 = Curve(
    name="P-256",
    p=_P256_p,
    a=_P256_p - 3,  # a = −3 mod p
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=Point(
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)

# Kurva mainan untuk penjelasan manual di laporan. Kurva ini punya 100 titik
# (termasuk O); G = (3, 6) berorde 5, jadi kofaktornya h = 100 / 5 = 20.
TOY = Curve(name="toy-97", p=97, a=2, b=3, G=Point(3, 6), n=5, h=20)
