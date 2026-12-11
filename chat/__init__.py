"""Aplikasi Secure Chat di atas modul ecc/.

- identity.py : kunci identitas ECDSA jangka panjang, contacts/, fingerprint
- protocol.py : format paket, handshake ECDH + ECDSA, sesi AES-256-GCM
- mitm.py     : penyerang Man-in-the-Middle (relay.py --mitm, attacks/mitm.py)
- ui.py       : render HTML untuk UI client dan dashboard relay
"""
