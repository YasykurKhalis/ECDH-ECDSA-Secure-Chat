"""Uji end-to-end: relay dan dua client berjalan sebagai proses sungguhan, lalu
dikendalikan lewat WebSocket UI persis seperti tab browser."""

import contextlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import websockets
from websockets.sync.client import connect

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Tab:
    """Meniru satu tab browser: tersambung ke /ws dan mencatat semua potongan HTML."""

    def __init__(self, ws):
        self.ws = ws
        self.fragments = []
        self.cursor = 0  # wait_for hanya mencari setelah fragmen yang terakhir ditemukan

    def send(self, **data):
        self.ws.send(json.dumps(data))

    def wait_for(self, text, timeout=20):
        """Tunggu potongan HTML berikutnya yang memuat `text`, lalu kembalikan potongan itu."""
        deadline = time.monotonic() + timeout
        while True:
            while self.cursor < len(self.fragments):
                fragment = self.fragments[self.cursor]
                self.cursor += 1
                if text in fragment:
                    return fragment
            try:
                message = self.ws.recv(timeout=max(0.01, deadline - time.monotonic()))
            except TimeoutError:
                raise AssertionError(f"{text!r} tidak muncul dalam {timeout} detik") from None
            self.fragments.append(json.loads(message)["html"])

    def seen(self):
        """Semua HTML yang pernah diterima tab ini."""
        return "".join(self.fragments)


class Demo:
    """Folder sementara berisi kunci alice & bob, plus proses relay dan client."""

    def __init__(self, workdir):
        self.workdir = workdir
        self.env = {**os.environ, "PYTHONPATH": str(ROOT)}
        self.ports = {"relay": free_port(), "alice": free_port(), "bob": free_port()}
        self.procs = {}
        self.connections = contextlib.ExitStack()
        keygen = [sys.executable, str(ROOT / "keygen.py"), "alice", "bob"]
        subprocess.run(keygen, cwd=workdir, env=self.env, check=True, capture_output=True)

    def start(self, name, *args):
        if name == "relay":
            command = [str(ROOT / "relay.py"), *args]
        else:
            relay_url = f"ws://127.0.0.1:{self.ports['relay']}/relay"
            command = [str(ROOT / "client.py"), "--name", name, "--relay", relay_url, *args]
        command += ["--port", str(self.ports[name])]
        self.procs[name] = subprocess.Popen([sys.executable, *command], cwd=self.workdir, env=self.env)

    def stop(self, name):
        process = self.procs.pop(name)
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def tab(self, name):
        """Buka 'tab browser' ke UI `name`, menunggu sampai servernya siap."""
        deadline = time.monotonic() + 15
        while True:
            try:
                return Tab(self.connections.enter_context(connect(f"ws://127.0.0.1:{self.ports[name]}/ws")))
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)


@pytest.fixture
def demo(tmp_path):
    demo = Demo(tmp_path)
    yield demo
    demo.connections.close()
    for name in list(demo.procs):
        demo.stop(name)


def start_all(demo, *relay_args):
    """Jalankan relay + alice + bob, lalu buka tiga 'tab': alice, bob, dashboard."""
    demo.start("relay", *relay_args)
    demo.start("alice")
    demo.start("bob")
    return demo.tab("alice"), demo.tab("bob"), demo.tab("relay")


def test_chat_end_to_end(demo):
    alice, bob, dashboard = start_all(demo)
    alice.wait_for("Terverifikasi ECDSA ✓")
    bob.wait_for("Terverifikasi ECDSA ✓")

    alice.send(action="send", text="halo bob <b>tebal</b>")
    bubble = bob.wait_for("halo bob")
    assert "&lt;b&gt;tebal&lt;/b&gt;" in bubble  # teks dari lawan di-escape, tidak dijadikan HTML
    assert "Tampilkan prosedur ECC" in bubble and "4. ECDSA verify" in bubble
    alice.wait_for("Terkirim ✓")

    dashboard.wait_for("Hanya melihat ciphertext")
    assert "halo bob" not in dashboard.seen()


@pytest.mark.parametrize("variant, reason", [("keep-sig", "TIDAK VALID"), ("resign", "TIDAK COCOK")])
def test_mitm_rejected_while_verifying(demo, variant, reason):
    alice, bob, dashboard = start_all(demo, "--mitm", variant)
    alice.wait_for(reason)
    bob.wait_for(reason)
    dashboard.wait_for("Handshake ditolak")


def test_mitm_succeeds_without_verification(demo):
    """Alur video: chat normal → relay di-restart dengan --mitm → ditolak → verifikasi
    dimatikan di kedua client → penyerang membaca dan mengubah pesan."""
    alice, bob, _ = start_all(demo)
    alice.wait_for("Terverifikasi ECDSA ✓")

    demo.stop("relay")
    demo.start("relay", "--mitm", "resign")
    dashboard = demo.tab("relay")
    alice.wait_for("TIDAK COCOK")  # client tersambung ulang sendiri, lalu MITM terdeteksi

    alice.send(action="insecure", value=True)
    alice.wait_for("menolak handshake")  # bob masih memverifikasi, jadi bob menolak
    bob.send(action="insecure", value=True)
    alice.wait_for("TIDAK terverifikasi")
    bob.wait_for("TIDAK terverifikasi")

    alice.send(action="send", text="transfer ke rekening 123")
    held = dashboard.wait_for("Plaintext hasil dekripsi penyerang")
    assert "transfer ke rekening 123" in held and "Berhasil membaca plaintext" in held
    row_id = re.search(r'name="id" value="(pkt-\d+)"', held).group(1)
    dashboard.send(action="forward", id=row_id, text="transfer ke rekening 999")
    assert "TIDAK diverifikasi" in bob.wait_for("transfer ke rekening 999")
    alice.wait_for("Terkirim ✓")
    assert "DIUBAH oleh penyerang" in dashboard.wait_for("transfer ke rekening 999")


def test_ui_rejects_foreign_origin(demo):
    demo.start("alice")
    demo.tab("alice")  # tunggu sampai server UI siap
    with pytest.raises(websockets.InvalidStatus):
        connect(f"ws://127.0.0.1:{demo.ports['alice']}/ws", origin="http://evil.example")
