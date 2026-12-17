"""Suite uji keamanan kriptografi independen (standar FIPS 186-4/5, SP 800-56A,
SEC 1, RFC 6979, RFC 5869, serta kasus tepi ala Wycheproof).

Menguji modul ecc/ secara berdiri sendiri (tanpa lapisan chat/protocol.py)
untuk memastikan validasi defensif, sifat aljabar grup, batas parameter, dan
interoperabilitas dengan OpenSSL (cryptography).
"""

import hashlib
import secrets

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ecc import ecdh, ecdsa
from ecc.curve import INFINITY, P256, TOY, Point, inverse_mod
from ecc.kdf import HASH_LEN, hkdf, hkdf_expand, hkdf_extract


# ---------------------------------------------------------------- ECDSA: validasi Q & pemalsuan universal


def test_ecdsa_verify_blocks_universal_forgery_with_infinity_p256():
    """Regresi: Q = INFINITY tidak boleh meloloskan tanda tangan palsu untuk pesan apa pun.

    Jika verify() tidak memvalidasi Q, penyerang memilih k sembarang, r = x(k·G) mod n,
    s = z·k⁻¹ mod n sehingga X = u1·G + u2·O = k·G dan x(X) mod n == r untuk pesan apa pun.
    """
    message = b"Transfer 1 miliar ke penyerang"
    z = ecdsa.hash_message(message, P256)
    k = 123456789
    R = P256.multiply(k, P256.G)
    r = R.x % P256.n
    s = z * inverse_mod(k, P256.n) % P256.n

    record = []
    assert ecdsa.verify(INFINITY, message, (r, s), P256, record=record) is False
    assert any(step["value"] is False for step in record)


def test_ecdsa_verify_blocks_universal_forgery_with_infinity_toy():
    """Skenario pemalsuan universal Q = INFINITY juga harus gagal di kurva mainan."""
    message = b"pesan 14"
    z = ecdsa.hash_message(message, TOY)
    k = 1
    R = TOY.multiply(k, TOY.G)
    r = R.x % TOY.n
    s = z * inverse_mod(k, TOY.n) % TOY.n
    assert ecdsa.verify(INFINITY, message, (r, s), TOY) is False


@pytest.mark.parametrize(
    "bad_Q",
    [
        INFINITY,
        Point(P256.G.x, (P256.G.y + 1) % P256.p),  # di luar kurva
        Point(-1, P256.G.y),  # koordinat negatif
        Point(P256.G.x + P256.p, P256.G.y),  # koordinat >= p
        Point(P256.p, 0),  # batas x = p
        (True, False),  # bool bukan int koordinat
        "not-a-point",
        12345,
    ],
)
def test_ecdsa_verify_rejects_invalid_public_keys_p256(bad_Q):
    d, _ = ecdh.generate_keypair()
    sig = ecdsa.sign(d, b"pesan sah")
    assert ecdsa.verify(bad_Q, b"pesan sah", sig, P256) is False


def test_ecdsa_verify_rejects_small_subgroup_public_key_on_toy():
    """Titik (30, 0) ada di kurva TOY tetapi berorde 2 (bukan subgrup berorde n = 5)."""
    sig = ecdsa.sign(2, b"pesan 14", TOY)
    assert ecdsa.verify(Point(30, 0), b"pesan 14", sig, TOY) is False


@pytest.mark.parametrize(
    "bad_sig",
    [
        (0, 1),
        (1, 0),
        (0, 0),
        (P256.n, 1),
        (1, P256.n),
        (-1, 1),
        (1, -1),
        (P256.n + 1, 1),
        (1, P256.n + 1),
        (True, 1),
        (1, True),
        (1.0, 1),
    ],
)
def test_ecdsa_verify_rejects_out_of_range_and_mistyped_rs(bad_sig):
    _, Q = ecdh.generate_keypair()
    assert ecdsa.verify(Q, b"pesan", bad_sig, P256) is False


def test_ecdsa_signature_malleability_property_documented():
    """Sifat matematis ECDSA: (r, n - s) juga sah; mutasi lain (r, s ± 1) harus gagal."""
    d, Q = ecdh.generate_keypair()
    msg = b"uji malleability"
    r, s = ecdsa.sign(d, msg)
    assert ecdsa.verify(Q, msg, (r, s)) is True
    assert ecdsa.verify(Q, msg, (r, P256.n - s)) is True
    assert ecdsa.verify(Q, msg, (r, (s + 1) % P256.n or 1)) is False
    assert ecdsa.verify(Q, msg, ((r + 1) % P256.n or 1, s)) is False


# ---------------------------------------------------------------- ECDSA: batas d, k, pesan


@pytest.mark.parametrize("bad_d", [0, -1, P256.n, P256.n + 1, True, False, 1.5, "1"])
def test_ecdsa_sign_and_rfc6979_reject_invalid_private_key(bad_d):
    with pytest.raises(ValueError):
        ecdsa.sign(bad_d, b"pesan")
    with pytest.raises(ValueError):
        ecdsa.sign_with_k(bad_d, 12345, 7)
    with pytest.raises(ValueError):
        next(ecdsa.rfc6979_nonces(bad_d, hashlib.sha256(b"pesan").digest()))


@pytest.mark.parametrize("bad_k", [0, -1, P256.n, P256.n + 1, True, False, 1.5])
def test_ecdsa_sign_with_k_rejects_invalid_nonce(bad_k):
    with pytest.raises(ValueError):
        ecdsa.sign_with_k(5, 12345, bad_k)


@pytest.mark.parametrize("d", [1, P256.n - 1])
def test_ecdsa_boundary_private_keys_match_openssl(d):
    """Kunci batas d = 1 (Q = G) dan d = n - 1 (Q = -G) harus konsisten dengan OpenSSL."""
    Q = P256.multiply(d, P256.G)
    msg = b"uji batas kunci privat"
    r, s = ecdsa.sign(d, msg)
    assert ecdsa.verify(Q, msg, (r, s))

    lib_key = ec.derive_private_key(d, ec.SECP256R1())
    lib_key.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("msg", [b"", b"\x00", b"\xff" * 64, b"A" * (256 * 1024)])
def test_ecdsa_empty_and_large_messages_interoperate_with_openssl(msg):
    d, Q = ecdh.generate_keypair()
    r, s = ecdsa.sign(d, msg)
    assert ecdsa.verify(Q, msg, (r, s))

    lib_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), P256.encode_point(Q))
    lib_pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))

    lib_priv = ec.derive_private_key(d, ec.SECP256R1())
    lr, ls = decode_dss_signature(lib_priv.sign(msg, ec.ECDSA(hashes.SHA256())))
    assert ecdsa.verify(Q, msg, (lr, ls))


def test_ecdsa_nonce_reuse_recovery_holds_for_random_keys():
    """Uji properti matematis: k yang dipakai ulang selalu membocorkan d persis."""
    for _ in range(3):
        d, _ = ecdh.generate_keypair()
        m1, m2 = secrets.token_bytes(32), secrets.token_bytes(32)
        z1, z2 = ecdsa.hash_message(m1), ecdsa.hash_message(m2)
        k = secrets.randbelow(P256.n - 1) + 1
        sig1 = ecdsa.sign_with_k(d, z1, k)
        sig2 = ecdsa.sign_with_k(d, z2, k)
        assert sig1 is not None and sig2 is not None
        (r, s1), (r2, s2) = sig1, sig2
        assert r == r2
        k_rec = (z1 - z2) * inverse_mod(s1 - s2, P256.n) % P256.n
        d_rec = (s1 * k_rec - z1) * inverse_mod(r, P256.n) % P256.n
        assert k_rec == k and d_rec == d


# ---------------------------------------------------------------- ECDH & validasi SP 800-56A


@pytest.mark.parametrize("bad_d", [0, -1, P256.n, P256.n + 1, True, False, "1"])
def test_ecdh_shared_secret_rejects_invalid_private_key(bad_d):
    with pytest.raises(ValueError):
        ecdh.shared_secret(bad_d, P256.G)


def test_ecdh_rejects_quadratic_twist_and_other_curve_points():
    """Titik pada kurva lain (b' != b) atau twist P-256 harus ditolak sebelum perkalian skalar."""
    d, _ = ecdh.generate_keypair()
    # Titik pada kurva invalid-curve y^2 = x^3 - 3x + (b + 1) untuk x = 0 -> y^2 = b + 1
    # dan titik dengan x = 1, y = 1 (tidak memenuhi persamaan P-256)
    for bad in (Point(0, 0), Point(1, 1), Point(P256.G.x, P256.p - 1), Point(P256.p - 1, P256.p - 1)):
        assert not P256.is_on_curve(bad)
        with pytest.raises(ValueError):
            ecdh.shared_secret(d, bad)


@pytest.mark.parametrize("d_a, d_b", [(1, 1), (1, P256.n - 1), (P256.n - 1, P256.n - 1)])
def test_ecdh_boundary_keys_agree_and_match_openssl(d_a, d_b):
    Q_a = P256.multiply(d_a, P256.G)
    Q_b = P256.multiply(d_b, P256.G)
    S_ab = ecdh.shared_secret(d_a, Q_b)
    S_ba = ecdh.shared_secret(d_b, Q_a)
    assert S_ab == S_ba

    lib_a = ec.derive_private_key(d_a, ec.SECP256R1())
    lib_b_pub = ec.derive_private_key(d_b, ec.SECP256R1()).public_key()
    assert S_ab.x.to_bytes(32, "big") == lib_a.exchange(ec.ECDH(), lib_b_pub)
    assert P256.encode_point(Q_a) == lib_a.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


@pytest.mark.parametrize(
    "bad_encoded",
    [
        b"",
        b"\x00",
        b"\x00" * 65,
        b"\x02" + P256.G.x.to_bytes(32, "big"),  # compressed point tidak didukung
        b"\x03" + P256.G.x.to_bytes(32, "big"),  # compressed point tidak didukung
        b"\x04" + P256.p.to_bytes(32, "big") + (0).to_bytes(32, "big"),  # x == p
        b"\x04" + (0).to_bytes(32, "big") + P256.p.to_bytes(32, "big"),  # y == p
        b"\x04" + b"\x00" * 63,
        b"\x04" + b"\x00" * 65,
        "04" + "00" * 64,  # str, bukan bytes
        None,
    ],
)
def test_decode_point_rejects_malformed_and_unsupported_encodings(bad_encoded):
    with pytest.raises(ValueError):
        P256.decode_point(bad_encoded)


def test_encode_point_rejects_infinity():
    with pytest.raises(ValueError):
        P256.encode_point(INFINITY)


# ---------------------------------------------------------------- Aksioma grup & aritmetika kurva


def test_p256_domain_parameters_non_singular_and_generator_valid():
    """Diskriminan kurva 4a³ + 27b² ≠ 0 (mod p), G di kurva, dan n·G = O."""
    discriminant = (4 * pow(P256.a, 3, P256.p) + 27 * pow(P256.b, 2, P256.p)) % P256.p
    assert discriminant != 0
    assert P256.is_on_curve(P256.G)
    assert P256.multiply(P256.n, P256.G) is INFINITY


def test_group_axioms_on_p256():
    """Uji komutatif, asosiatif, distributif, dan asosiatif skalar di P-256."""
    a, b, c = 17, 42, 99
    P = P256.multiply(a, P256.G)
    Q = P256.multiply(b, P256.G)
    R = P256.multiply(c, P256.G)

    assert P256.add(P, Q) == P256.add(Q, P)
    assert P256.add(P256.add(P, Q), R) == P256.add(P, P256.add(Q, R))
    assert P256.add(P, Q) == P256.multiply(a + b, P256.G)
    assert P256.multiply(a, Q) == P256.multiply((a * b) % P256.n, P256.G)
    assert P256.add(P, P) == P256.double(P)
    assert P256.add(P, Point(P.x, P256.p - P.y)) is INFINITY


def test_curve_special_edge_cases():
    assert P256.double(INFINITY) is INFINITY
    assert TOY.double(Point(30, 0)) is INFINITY  # garis singgung vertikal (y = 0)
    assert P256.multiply(0, P256.G) is INFINITY
    assert P256.multiply(1, P256.G) == P256.G
    assert P256.add(P256.G, INFINITY) == P256.G
    assert P256.add(INFINITY, P256.G) == P256.G
    for bad_k in (-1, -100, True, False, 1.5):
        with pytest.raises(ValueError):
            P256.multiply(bad_k, P256.G)


def test_inverse_mod_edge_cases():
    assert inverse_mod(-12, 97) == 97 - 89
    assert inverse_mod(12 + 5 * 97, 97) == 89
    for bad_m in (1, 0, -5):
        with pytest.raises(ValueError):
            inverse_mod(1, bad_m)
    for bad_a, bad_m in ((True, 97), (12, True), (1.0, 97)):
        with pytest.raises(TypeError):
            inverse_mod(bad_a, bad_m)


# ---------------------------------------------------------------- HKDF (RFC 5869)


def test_hkdf_rfc5869_case2_long_inputs_and_multi_block_output():
    """RFC 5869 Lampiran A.2: IKM, salt, info, dan OKM panjang (82 byte = 3 blok HMAC)."""
    ikm = bytes(range(0x00, 0x50))
    salt = bytes(range(0x60, 0xB0))
    info = bytes(range(0xB0, 0x100))
    expected_prk = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
    expected_okm = (
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87"
    )
    assert hkdf_extract(salt, ikm).hex() == expected_prk
    assert hkdf(ikm, salt, info, 82).hex() == expected_okm


def test_hkdf_length_boundaries_and_domain_separation():
    prk = hkdf_extract(b"salt", b"ikm")
    assert hkdf_expand(prk, b"info", 0) == b""
    max_okm = hkdf_expand(prk, b"info", 255 * HASH_LEN)
    assert len(max_okm) == 255 * HASH_LEN

    for bad_len in (-1, 255 * HASH_LEN + 1, True, 1.5):
        with pytest.raises(ValueError):
            hkdf_expand(prk, b"info", bad_len)

    # Perubahan 1 bit pada IKM, salt, atau info menghasilkan kunci berbeda total
    base = hkdf(b"\x01" * 32, b"\x02" * 16, b"context-v1", 64)
    assert hkdf(b"\x00" + b"\x01" * 31, b"\x02" * 16, b"context-v1", 64) != base
    assert hkdf(b"\x01" * 32, b"\x03" + b"\x02" * 15, b"context-v1", 64) != base
    assert hkdf(b"\x01" * 32, b"\x02" * 16, b"context-v2", 64) != base
