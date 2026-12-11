"""Hasil modul ECC buatan sendiri harus IDENTIK dengan library `cryptography` (OpenSSL).

Setiap pengujian diulang dengan beberapa kunci acak.
"""

import secrets

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ecc import ecdh, ecdsa
from ecc.curve import P256
from ecc.kdf import hkdf

ROUNDS = 3
ECDSA_SHA256 = ec.ECDSA(hashes.SHA256())


def lib_public_bytes(lib_private_key):
    return lib_private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def lib_public_key(Q):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), P256.encode_point(Q))


def test_public_key_identical():
    for _ in range(ROUNDS):
        d, Q = ecdh.generate_keypair()
        assert P256.encode_point(Q) == lib_public_bytes(ec.derive_private_key(d, ec.SECP256R1()))


def test_ecdh_shared_secret_identical():
    for _ in range(ROUNDS):
        d_ours, Q_ours = ecdh.generate_keypair()
        lib_key = ec.generate_private_key(ec.SECP256R1())
        S = ecdh.shared_secret(d_ours, P256.decode_point(lib_public_bytes(lib_key)))
        assert S.x.to_bytes(32, "big") == lib_key.exchange(ec.ECDH(), lib_public_key(Q_ours))


def test_our_signature_accepted_by_library():
    for _ in range(ROUNDS):
        d, Q = ecdh.generate_keypair()
        message = secrets.token_bytes(40)
        r, s = ecdsa.sign(d, message)
        lib_public_key(Q).verify(encode_dss_signature(r, s), message, ECDSA_SHA256)  # error jika tidak sah
        with pytest.raises(InvalidSignature):
            lib_public_key(Q).verify(encode_dss_signature(r, s), message + b"!", ECDSA_SHA256)


def test_library_signature_accepted_by_ours():
    for _ in range(ROUNDS):
        lib_key = ec.generate_private_key(ec.SECP256R1())
        message = secrets.token_bytes(40)
        r, s = decode_dss_signature(lib_key.sign(message, ECDSA_SHA256))
        Q = P256.decode_point(lib_public_bytes(lib_key))
        assert ecdsa.verify(Q, message, (r, s))
        assert not ecdsa.verify(Q, message + b"!", (r, s))


def test_signature_identical_to_library_deterministic_ecdsa():
    """RFC 6979 kami menghasilkan tanda tangan yang sama persis dengan OpenSSL."""
    for _ in range(ROUNDS):
        d, _ = ecdh.generate_keypair()
        message = secrets.token_bytes(40)
        try:
            der = ec.derive_private_key(d, ec.SECP256R1()).sign(
                message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
            )
        except UnsupportedAlgorithm:
            pytest.skip("OpenSSL di mesin ini belum mendukung ECDSA deterministik (butuh ≥ 3.2)")
        assert ecdsa.sign(d, message) == decode_dss_signature(der)


def test_hkdf_identical():
    for _ in range(ROUNDS):
        ikm, salt, info = secrets.token_bytes(32), secrets.token_bytes(16), secrets.token_bytes(50)
        expected = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=info).derive(ikm)
        assert hkdf(ikm, salt, info, 64) == expected
