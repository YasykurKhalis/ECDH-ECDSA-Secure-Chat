"""Test modul ECC.

1. Kurva mainan y² = x³ + 2x + 3 mod 97 dengan G = (3, 6): setiap angka yang
   diharapkan bisa dicek dengan tangan (perhitungannya ditulis di komentar).
2. P-256: sifat grup, ECDH, ECDSA, dan penolakan titik tidak valid.
3. Vektor uji resmi: HKDF (RFC 5869) dan ECDSA deterministik (RFC 6979).
"""

import hashlib

import pytest

from ecc import ecdh, ecdsa
from ecc.curve import INFINITY, P256, TOY, Point, inverse_mod
from ecc.kdf import hkdf, hkdf_extract

# ---------------------------------------------------------------- kurva mainan


def test_inverse_mod_manual():
    # 12 · 89 = 1068 = 11 · 97 + 1, jadi 12⁻¹ ≡ 89 (mod 97)
    assert inverse_mod(12, 97) == 89
    with pytest.raises(ZeroDivisionError):
        inverse_mod(0, 97)
    with pytest.raises(ZeroDivisionError):
        inverse_mod(2, 4)  # gcd(2, 4) = 2, jadi tidak ada invers


def test_toy_is_on_curve():
    assert TOY.is_on_curve(TOY.G)  # 6² = 36 dan 3³ + 2·3 + 3 = 36
    assert not TOY.is_on_curve(Point(3, 7))  # 7² = 49 ≠ 36
    assert not TOY.is_on_curve(Point(3 + 97, 6))  # koordinat harus < p


def test_toy_point_doubling_manual():
    # λ = (3·3² + 2) / (2·6) = 29 · 12⁻¹ = 29 · 89 = 2581 ≡ 59 (mod 97)
    # x₃ = 59² − 2·3 = 3475 ≡ 80,  y₃ = 59·(3 − 80) − 6 = −4549 ≡ 10 (mod 97)
    record = []
    assert TOY.double(TOY.G, record) == Point(80, 10)
    assert record[0]["value"] == 59


def test_toy_point_addition_and_infinity():
    # G + 2G: λ = (10 − 6) / (80 − 3) = 4 · 77⁻¹ ≡ 4 · 63 = 252 ≡ 58 (mod 97)
    # x₃ = 58² − 3 − 80 = 3281 ≡ 80,  y₃ = 58·(3 − 80) − 6 = −4472 ≡ 87 (mod 97)
    assert TOY.add(TOY.G, Point(80, 10)) == Point(80, 87)
    assert TOY.add(TOY.G, Point(3, 91)) is INFINITY  # G + (−G) = O, karena −6 ≡ 91
    assert TOY.add(INFINITY, TOY.G) == TOY.G  # O adalah elemen identitas


def test_toy_scalar_multiplication():
    # G berorde 5: 5G = O, lalu kelipatannya berulang (6G = G)
    expected = [Point(3, 6), Point(80, 10), Point(80, 87), Point(3, 91), INFINITY, Point(3, 6)]
    assert [TOY.multiply(k, TOY.G) for k in range(1, 7)] == expected

    # 5 = 101₂ → double-and-add: R = O → G → 2G → 2·2G + G = 5G = O
    record = []
    TOY.multiply(5, TOY.G, record)
    assert [(step["label"], step["value"]) for step in record] == [
        ("bit 1: R = 2R + P", Point(3, 6)),
        ("bit 0: R = 2R", Point(80, 10)),
        ("bit 1: R = 2R + P", INFINITY),
    ]


def test_toy_encode_decode():
    assert TOY.encode_point(Point(80, 10)) == bytes([0x04, 80, 10])
    assert TOY.decode_point(bytes([0x04, 80, 10])) == Point(80, 10)
    for bad in (bytes([0x04, 3, 7]), bytes([0x02, 80, 10]), bytes([0x04, 80])):
        with pytest.raises(ValueError):
            TOY.decode_point(bad)


def test_toy_ecdh_manual():
    # Alice: d_A = 2 → Q_A = 2G = (80, 10).  Bob: d_B = 3 → Q_B = 3G = (80, 87).
    # S = 2·Q_B = 3·Q_A = 6G = G = (3, 6), karena 5G = O.
    assert ecdh.shared_secret(2, Point(80, 87), TOY) == TOY.G
    assert ecdh.shared_secret(3, Point(80, 10), TOY) == TOY.G


def test_toy_small_subgroup_point_rejected():
    # (30, 0) terletak di kurva (30³ + 2·30 + 3 = 27063 = 279·97), tetapi
    # berorde 2, sehingga tidak berada di subgrup berorde n = 5.
    assert TOY.is_on_curve(Point(30, 0))
    with pytest.raises(ValueError, match="subgrup"):
        ecdh.validate_public_key(Point(30, 0), TOY)


def test_toy_ecdsa_manual():
    # d = 2, Q = 2G = (80, 10). Dengan z = 3 dan k = 1:
    # R = 1·G = (3, 6), r = 3 mod 5 = 3, s = 1⁻¹·(3 + 3·2) = 9 ≡ 4 (mod 5)
    assert ecdsa.sign_with_k(d=2, z=3, k=1, curve=TOY) == (3, 4)

    # Verifikasi: w = 4⁻¹ mod 5 = 4 (4·4 = 16 ≡ 1), u1 = 3·4 ≡ 2, u2 = 3·4 ≡ 2,
    # X = 2G + 2Q = 2G + 4G = 6G = G = (3, 6), x(X) mod 5 = 3 = r → sah.
    message = b"pesan 14"  # dipilih karena SHA-256-nya menghasilkan z = 3 di kurva ini
    assert ecdsa.hash_message(message, TOY) == 3
    record = []
    assert ecdsa.verify(Point(80, 10), message, (3, 4), TOY, record)
    values = {step["label"]: step["value"] for step in record}
    assert values["w = s⁻¹ mod n"] == 4
    assert values["u1 = z·w mod n"] == 2
    assert values["u2 = r·w mod n"] == 2
    assert values["X = u1·G + u2·Q"] == Point(3, 6)


def test_toy_ecdsa_sign_verify_every_key():
    # Di kurva mainan x(kG) hanya 3 atau 80, jadi r selalu 3 (r = 0 ditolak).
    # Untuk d dengan z + 3d ≡ 0 (mod 5), s = 0 untuk k mana pun: tidak ada
    # tanda tangan sah. Ini keterbatasan kurva sekecil ini, bukan bug.
    message = b"halo"
    z = ecdsa.hash_message(message, TOY)
    for d in range(1, TOY.n):
        Q = TOY.multiply(d, TOY.G)
        if (z + 3 * d) % TOY.n == 0:
            with pytest.raises(ValueError):
                ecdsa.sign(d, message, TOY)
        else:
            assert ecdsa.verify(Q, message, ecdsa.sign(d, message, TOY), TOY)


# ---------------------------------------------------------------- P-256


def test_p256_generator_order():
    assert P256.is_on_curve(P256.G)
    assert P256.multiply(P256.n, P256.G) is INFINITY  # orde G adalah n
    assert P256.multiply(P256.n - 1, P256.G) == Point(P256.G.x, P256.p - P256.G.y)  # (n−1)G = −G


def test_p256_ecdh_agreement():
    d_a, Q_a = ecdh.generate_keypair()
    d_b, Q_b = ecdh.generate_keypair()
    assert ecdh.shared_secret(d_a, Q_b) == ecdh.shared_secret(d_b, Q_a)


def test_p256_ecdsa_sign_verify_and_reject():
    d, Q = ecdh.generate_keypair()
    r, s = ecdsa.sign(d, b"halo bob")
    assert ecdsa.verify(Q, b"halo bob", (r, s))
    assert not ecdsa.verify(Q, b"halo bob!", (r, s))  # pesan diubah
    assert not ecdsa.verify(Q, b"halo bob", (r, s ^ 1))  # tanda tangan diubah 1 bit
    assert not ecdsa.verify(ecdh.generate_keypair()[1], b"halo bob", (r, s))  # kunci lain
    assert not ecdsa.verify(Q, b"halo bob", (0, s))  # r di luar [1, n−1]


def test_p256_rfc6979_is_deterministic():
    d, _ = ecdh.generate_keypair()
    assert ecdsa.sign(d, b"pesan") == ecdsa.sign(d, b"pesan")
    assert ecdsa.sign(d, b"pesan")[0] != ecdsa.sign(d, b"pesan lain")[0]  # k (dan r) berbeda


def test_p256_rejects_invalid_points():
    with pytest.raises(ValueError):
        ecdh.validate_public_key(INFINITY)
    with pytest.raises(ValueError):
        ecdh.validate_public_key(Point(P256.G.x, P256.G.y + 1))

    encoded = bytearray(P256.encode_point(P256.G))
    encoded[-1] ^= 1  # ubah 1 bit koordinat y → titik tidak lagi di kurva
    with pytest.raises(ValueError, match="kurva"):
        P256.decode_point(bytes(encoded))
    with pytest.raises(ValueError, match="lebih kecil dari p"):
        P256.decode_point(b"\x04" + b"\xff" * 64)
    with pytest.raises(ValueError, match="65 byte"):
        P256.decode_point(P256.encode_point(P256.G)[1:])  # tanpa prefix 0x04


def test_signature_bytes_roundtrip():
    assert ecdsa.signature_from_bytes(ecdsa.signature_to_bytes((123, 456))) == (123, 456)
    with pytest.raises(ValueError):
        ecdsa.signature_from_bytes(b"\x00" * 63)


# ---------------------------------------------------------------- vektor uji resmi

RFC6979_KEY = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
RFC6979_PUBLIC = Point(
    0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
    0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299,
)


@pytest.mark.parametrize(
    "message, k, r, s",
    [
        (
            b"sample",
            0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
            0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
            0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
        ),
        (
            b"test",
            0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
            0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
            0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083,
        ),
    ],
)
def test_rfc6979_p256_sha256(message, k, r, s):
    """RFC 6979 lampiran A.2.5: kurva P-256 dengan SHA-256."""
    assert P256.multiply(RFC6979_KEY, P256.G) == RFC6979_PUBLIC
    assert next(ecdsa.rfc6979_nonces(RFC6979_KEY, hashlib.sha256(message).digest())) == k
    assert ecdsa.sign(RFC6979_KEY, message) == (r, s)
    assert ecdsa.verify(RFC6979_PUBLIC, message, (r, s))


def test_hkdf_rfc5869_case1():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    assert hkdf_extract(salt, ikm).hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    assert hkdf(ikm, salt, info, 42).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_hkdf_rfc5869_case3_empty_salt_and_info():
    ikm = bytes.fromhex("0b" * 22)
    assert hkdf_extract(b"", ikm).hex() == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    assert hkdf(ikm, b"", b"", 42).hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    )
