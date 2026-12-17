"""Suite uji keamanan jaringan, relay, UI, dan end-to-end independen.

Menguji skenario serangan nyata pada ChatClient, Relay, dan lapisan WebSocket/HTTP:
- Pencegahan loop ping-pong handshake DoS (replay hello, hello palsu, dan hello lama belum terlihat)
- Penolakan replay ACK lintas sesi pada ChatClient nyata
- Penolakan spoofing `from`, duplikat username, paket sebelum join, dan JSON rusak di Relay/UI
- Pengerasan Web: Content-Security-Policy, variasi bypass header Origin, dan escape XSS di semua form/peringatan
"""

import asyncio
import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
import websockets
from websockets.sync.client import connect

from chat import protocol, ui
from chat.identity import Identity
from client import ChatClient
from ecc import ecdh
from relay import Relay

ROOT = Path(__file__).resolve().parent.parent


def _id(name):
    return Identity(name, *ecdh.generate_keypair())


# ---------------------------------------------------------------- In-process ChatClient adversarial tests


class RecordingRelay:
    """Tiruan bus relay FIFO untuk menguji state machine ChatClient secara deterministik."""

    def __init__(self, queue, transcript):
        self.queue = queue
        self.transcript = transcript

    async def send(self, raw):
        packet = json.loads(raw)
        self.transcript.append(packet)
        self.queue.append(packet)


def _wired_clients():
    """Dua ChatClient (alice & bob) terhubung lewat antrean FIFO persis seperti WebSocket relay."""
    alice_id, bob_id = _id("alice"), _id("bob")
    contacts = {"alice": alice_id.Q, "bob": bob_id.Q}
    alice = ChatClient(alice_id, contacts, "ws://unused")
    bob = ChatClient(bob_id, contacts, "ws://unused")
    peers = {"alice": alice, "bob": bob}
    queue = []
    transcript = []

    alice.relay = RecordingRelay(queue, transcript)
    bob.relay = RecordingRelay(queue, transcript)

    async def drain(limit=50):
        steps = 0
        while queue:
            assert steps < limit, f"Kemungkinan loop tak terbatas setelah {limit} paket!"
            pkt = queue.pop(0)
            target = peers.get(pkt.get("to"))
            if target is not None:
                await target.on_relay_packet(json.dumps(pkt))
            steps += 1

    return alice, bob, transcript, drain


def test_replayed_hello_does_not_trigger_ping_pong_or_break_active_session():
    """Regresi: relay jahat me-replay hello lama Bob ke Alice setelah handshake selesai.

    Alice WAJIB menolak replay, TIDAK mengirim hello baru, dan sesi aktif tetap bisa dipakai chat.
    """

    async def scenario():
        alice, bob, transcript, drain = _wired_clients()
        presence = json.dumps({"type": "presence", "online": ["alice", "bob"]})
        await alice.on_relay_packet(presence)
        await bob.on_relay_packet(presence)
        await drain()
        assert alice.session is not None and bob.session is not None

        initial_session_id = alice.session.session_id
        bob_old_hello = next(p for p in transcript if p["type"] == "hello" and p["from"] == "bob")
        hello_count_before = sum(1 for p in transcript if p["type"] == "hello")

        # Relay memutar ulang hello lama Bob ke Alice 3 kali
        for _ in range(3):
            await alice.on_relay_packet(json.dumps(bob_old_hello))
            await drain()

        hello_count_after = sum(1 for p in transcript if p["type"] == "hello")
        assert hello_count_after == hello_count_before  # 0 hello baru → tidak ada ping-pong!
        assert alice.session.session_id == initial_session_id  # sesi aktif tidak rusak

        # Chat normal masih berjalan dan ter-ACK
        await alice.send_text("sesi tetap utuh")
        await drain()
        assert any(m.kind == "in" and m.text == "sesi tetap utuh" for m in bob.messages)
        assert any(m.kind == "out" and m.text == "sesi tetap utuh" and m.status == "Terkirim ✓" for m in alice.messages)

    asyncio.run(scenario())


def test_forged_fresh_hello_mid_session_does_not_reset_or_ping_pong():
    """Hello palsu dengan nonce baru di tengah sesi aktif tidak boleh menghancurkan sesi atau memicu loop."""

    async def scenario():
        alice, bob, transcript, drain = _wired_clients()
        presence = json.dumps({"type": "presence", "online": ["alice", "bob"]})
        await alice.on_relay_packet(presence)
        await bob.on_relay_packet(presence)
        await drain()
        assert alice.session is not None

        initial_session_id = alice.session.session_id
        hello_count_before = sum(1 for p in transcript if p["type"] == "hello")

        mallory = _id("mallory")
        fake_bob = Identity("bob", mallory.d, mallory.Q)
        forged_hello = protocol.make_hello(fake_bob, "alice", protocol.new_ephemeral())
        await alice.on_relay_packet(json.dumps(forged_hello))
        await drain()

        assert sum(1 for p in transcript if p["type"] == "hello") == hello_count_before
        assert alice.session.session_id == initial_session_id

        await alice.send_text("tetap aman")
        await drain()
        assert any(m.kind == "in" and m.text == "tetap aman" for m in bob.messages)

    asyncio.run(scenario())


def test_unseen_stale_hello_converges_without_infinite_ping_pong():
    """Skenario paling sulit: relay menyuntikkan hello sah milik Bob yang sebelumnya di-drop (belum masuk cache).

    State machine harus konvergen dalam jumlah hello terbatas (tidak infinite loop) dan sesi tetap sinkron.
    """

    async def scenario():
        alice, bob, transcript, drain = _wired_clients()
        presence = json.dumps({"type": "presence", "online": ["alice", "bob"]})
        await alice.on_relay_packet(presence)
        await bob.on_relay_packet(presence)
        await drain()
        assert alice.session is not None and bob.session is not None

        # Simulasikan hello sah yang dibuat Bob sebelumnya tetapi belum pernah dilihat Alice
        stale_unseen_hello = protocol.make_hello(bob.identity, "alice", protocol.new_ephemeral())
        hellos_before = sum(1 for p in transcript if p["type"] == "hello")

        await alice.on_relay_packet(json.dumps(stale_unseen_hello))
        await drain()

        hellos_added = sum(1 for p in transcript if p["type"] == "hello") - hellos_before
        assert hellos_added <= 4  # berhenti dalam batas kecil, bukan infinite ping-pong!
        assert alice.session is not None and bob.session is not None
        assert alice.session.session_id == bob.session.session_id

        await alice.send_text("konvergen dengan baik")
        await drain()
        assert any(m.kind == "in" and m.text == "konvergen dengan baik" for m in bob.messages)

    asyncio.run(scenario())


def test_cross_session_ack_replay_rejected_by_chat_client():
    """Regresi: ACK dari sesi 1 tidak boleh menandai pesan di sesi 2 sebagai Terkirim ✓."""

    async def scenario():
        alice, bob, _, _ = _wired_clients()
        queue = []
        held_acks = []

        class AckHoldingRelay:
            def __init__(self, hold_acks):
                self.hold_acks = hold_acks

            async def send(self, raw):
                pkt = json.loads(raw)
                if self.hold_acks and pkt["type"] == "ack":
                    held_acks.append(pkt)
                    return
                queue.append(pkt)

        peers = {"alice": alice, "bob": bob}
        alice.relay = AckHoldingRelay(hold_acks=False)
        bob.relay = AckHoldingRelay(hold_acks=True)

        async def drain():
            while queue:
                pkt = queue.pop(0)
                await peers[pkt["to"]].on_relay_packet(json.dumps(pkt))

        presence = json.dumps({"type": "presence", "online": ["alice", "bob"]})
        await alice.on_relay_packet(presence)
        await bob.on_relay_packet(presence)
        await drain()

        await alice.send_text("pesan sesi 1")
        await drain()
        assert len(held_acks) == 1
        old_ack = held_acks[0]
        assert alice.messages[-1].status == "Mengirim…"

        # Handshake ulang ke sesi 2
        await alice.set_insecure(False)
        await drain()
        assert alice.session.session_id != old_ack["session_id"]

        # Relay mengirimkan ACK sesi 1 terlambat di sesi 2 → WAJIB ditolak
        await alice.on_relay_packet(json.dumps(old_ack))
        assert any(m.kind == "error" and "sesi aktif" in m.text for m in alice.messages)
        # Pesan sesi 1 tetap tidak berubah statusnya setelah sesi berganti
        msg_s1 = next(m for m in alice.messages if m.kind == "out" and m.text == "pesan sesi 1")
        assert msg_s1.status == "Mengirim…"

    asyncio.run(scenario())


# ---------------------------------------------------------------- Web & UI security checks


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "null",
        "http://localhost:8001.evil.com",
        "http://evil.com/http://localhost:8001",
        "https://localhost:8001",
        "http://127.0.0.1:8002",
        "http://[::1]:8001",
        "ws://localhost:8001",
    ],
)
def test_origin_allowed_rejects_bypass_variants(origin):
    assert ui.origin_allowed(origin, 8001) is False


def test_xss_escaped_in_reject_banner_and_dashboard_mitm_forms():
    """Semua jalur HTML dinamis (banner error, form MITM ditahan, catatan pesan diubah) harus escape XSS."""
    xss = '"><script>alert(1)</script>'
    fake_client = SimpleNamespace(
        identity=SimpleNamespace(name="alice"),
        relay=object(),
        peer="bob",
        error=xss,
        session=None,
        peer_identity=None,
        insecure=False,
    )
    status_html = ui.client_status(fake_client)
    assert "<script>" not in status_html and "&lt;script&gt;" in status_html

    held_html = ui.held_message("pkt-1", xss, "bob")
    assert "<script>" not in held_html and "&quot;&gt;&lt;script&gt;" in held_html

    fwd_html = ui.forwarded_message(xss, xss + "2", "bob")
    assert "<script>" not in fwd_html


# ---------------------------------------------------------------- Live Relay & HTTP/WS security E2E


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_http(url, timeout=15):
    deadline = time.monotonic() + timeout
    while True:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                return resp.read().decode("utf-8")
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.15)


def test_live_relay_blocks_spoofing_duplicate_join_and_serves_csp(tmp_path):
    """Uji langsung proses relay.py: CSP di HTML, tolak duplikat join, tolak paket sebelum join, dan buang spoofing `from`."""
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "relay.py"), "--port", str(port)],
        cwd=tmp_path,
        env={"PYTHONPATH": str(ROOT), **__import__("os").environ},
    )
    try:
        html = _wait_http(f"http://127.0.0.1:{port}/")
        assert "Content-Security-Policy" in html
        assert "default-src 'self'" in html

        # 1. Origin asing ditolak pada /relay maupun /ws
        for endpoint in ("/relay", "/ws"):
            with pytest.raises(websockets.InvalidStatus):
                connect(f"ws://127.0.0.1:{port}{endpoint}", origin="http://localhost:9000.evil.com")

        # 2. Mengirim paket selain join sebagai paket pertama ditutup (1008)
        with connect(f"ws://127.0.0.1:{port}/relay") as ws_bad:
            ws_bad.send(json.dumps({"type": "reject", "from": "alice", "to": "bob", "reason": "hi"}))
            with pytest.raises(websockets.ConnectionClosed) as exc:
                ws_bad.recv(timeout=5)
            assert exc.value.rcvd.code == 1008

        # 3. Duplikat nama ditolak (1008), dan spoofing `from` dibuang relay
        with connect(f"ws://127.0.0.1:{port}/ws") as dash, connect(f"ws://127.0.0.1:{port}/relay") as ws_alice:
            ws_alice.send(json.dumps({"type": "join", "name": "alice"}))
            assert json.loads(ws_alice.recv(timeout=5))["online"] == ["alice"]

            with connect(f"ws://127.0.0.1:{port}/relay") as ws_dup:
                ws_dup.send(json.dumps({"type": "join", "name": "alice"}))
                with pytest.raises(websockets.ConnectionClosed) as exc:
                    ws_dup.recv(timeout=5)
                assert exc.value.rcvd.code == 1008

            # Spoofing `from: "bob"` saat login sebagai "alice" → dibuang relay
            ws_alice.send(json.dumps({"type": "reject", "from": "bob", "to": "alice", "reason": "spoof"}))
            deadline = time.monotonic() + 5
            saw_drop = False
            while time.monotonic() < deadline:
                msg = json.loads(dash.recv(timeout=2))
                if "pengirim palsu" in msg["html"]:
                    saw_drop = True
                    break
            assert saw_drop

            # JSON rusak di dashboard WS tidak menjatuhkan koneksi
            dash.send("{not valid json")
            ws_alice.send("{also broken json")
            saw_malformed = False
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                msg = json.loads(dash.recv(timeout=2))
                if "Dibuang relay" in msg["html"]:
                    saw_malformed = True
                    break
            assert saw_malformed
    finally:
        proc.terminate()
        proc.wait(timeout=10)
