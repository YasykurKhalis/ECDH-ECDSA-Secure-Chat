"""Client Secure Chat: semua operasi kriptografi berjalan di proses Python ini.

    python client.py --name user1 --port 8001

Proses ini mengerjakan dua hal sekaligus:
1. Menyajikan UI chat di http://localhost:<port>. Browser hanya menampilkan
   potongan HTML yang dikirim lewat WebSocket /ws (lihat web/app.js).
2. Tersambung ke relay untuk bertukar paket hello/msg/ack/reject dengan lawan
   bicara (format paket dan kriptografinya ada di chat/protocol.py).
"""

import argparse
import asyncio
import json
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from time import monotonic, strftime

import uvicorn
import websockets
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from chat import protocol, ui
from chat.identity import load_contacts, load_identity, valid_name
from chat.protocol import ProtocolError

WEB_DIR = Path(__file__).resolve().parent / "web"


@dataclass
class ChatMessage:
    """Satu baris di UI chat."""

    kind: str  # "out" (dikirim), "in" (diterima), atau "error" (pemberitahuan merah)
    text: str
    msg_id: str = ""
    status: str = ""
    steps: dict = field(default_factory=dict)  # langkah ECC untuk panel prosedur
    time: str = field(default_factory=lambda: strftime("%H:%M:%S"))
    session_id: str = ""  # pengikat status ACK ke sesi tempat pesan dikirim


MAX_REHANDSHAKE_REPLIES = 2  # batas balasan re-handshake beruntun untuk mencegah ping-pong DoS
REHANDSHAKE_WINDOW_SECONDS = 2.0


class ChatClient:
    """Status client: koneksi relay, handshake dengan lawan, sesi, dan daftar pesan."""

    def __init__(self, identity, contacts, relay_url):
        self.identity = identity
        self.contacts = contacts
        self.relay_url = relay_url
        self.relay = None  # koneksi WebSocket ke relay (None = belum tersambung)
        self.ui_sockets = set()  # tab browser yang sedang terbuka
        self.insecure = False  # "mode tidak aman": verifikasi ECDSA dimatikan
        self.messages = []
        self.peer = None  # nama lawan bicara yang sedang online
        self.seen_hellos = protocol.HelloReplayCache()  # anti-replay hello lintas sesi
        self._rehandshake_replies = 0
        self._last_rehandshake = 0.0
        self.reset_session()

    def reset_session(self):
        """Lupakan sesi lama; handshake berikutnya memakai kunci efemeral baru."""
        self.eph = None  # Ephemeral milik kita; None = hello sesi ini belum dikirim
        self.peer_hello = None  # hello lawan untuk sesi ini
        self.session = None  # protocol.Session setelah handshake berhasil
        self.peer_identity = None  # kunci identitas lawan dari hello-nya
        self.error = None  # alasan handshake ditolak (banner merah)

    # ------------------------------------------------------------ koneksi ke relay

    async def run_relay(self):
        """Tetap tersambung ke relay; sambung ulang otomatis bila relay mati atau di-restart."""
        while True:
            try:
                async with websockets.connect(self.relay_url, max_size=protocol.MAX_PACKET_CHARS) as relay:
                    self.relay = relay
                    await relay.send(json.dumps({"type": "join", "name": self.identity.name}))
                    await self.refresh_status()
                    async for raw in relay:
                        await self.on_relay_packet(raw)
            except (OSError, websockets.WebSocketException):
                pass  # relay belum jalan atau koneksi putus; coba lagi sebentar lagi
            self.relay = None
            self.peer = None
            self.reset_session()
            await self.refresh_status()
            await asyncio.sleep(1)

    async def send_packet(self, packet):
        if self.relay is not None:
            try:
                await self.relay.send(json.dumps(packet))
            except websockets.ConnectionClosed:
                pass  # run_relay akan menyambung ulang

    async def on_relay_packet(self, raw):
        """Relay tidak dipercaya: setiap paket divalidasi dulu sebelum diproses."""
        try:
            packet = protocol.parse_packet(raw)
        except ProtocolError as error:
            await self.add_message(ChatMessage("error", f"Paket dari relay dibuang: {error}"))
            return
        kind = packet["type"]
        if kind == "presence":
            await self.on_presence(packet["online"])
        elif kind == "join" or packet["from"] != self.peer or packet["to"] != self.identity.name:
            return  # bukan dari lawan bicara kita
        elif kind == "hello":
            await self.on_hello(packet)
        elif kind == "msg":
            await self.on_msg(packet)
        elif kind == "ack":
            await self.on_ack(packet)
        elif kind == "reject":
            await self.on_reject(packet)

    # ------------------------------------------------------------ handshake

    async def on_presence(self, online):
        others = [name for name in online if name != self.identity.name]
        # shortcut: chat hanya untuk 2 orang; lawan = pengguna lain pertama yang online
        peer = others[0] if others else None
        if peer != self.peer:
            self.peer = peer
            self._rehandshake_replies = 0
            self.reset_session()
            if peer is not None:
                await self.send_hello()
        await self.refresh_status()

    async def send_hello(self):
        """Langkah 1–2 handshake: kunci ECDH efemeral baru, lalu kirim hello bertanda tangan."""
        self.eph = protocol.new_ephemeral()
        await self.send_packet(protocol.make_hello(self.identity, self.peer, self.eph))

    async def on_hello(self, hello):
        """Langkah 3–5 handshake: verifikasi hello lawan lebih dulu, lalu turunkan kunci sesi."""
        try:
            protocol.verify_hello(
                self.identity.name, hello, self.contacts, verify=not self.insecure, seen_hellos=self.seen_hellos
            )
        except ProtocolError as error:
            if self.session is not None:
                # Jangan hancurkan sesi aktif dan jangan balas hello untuk paket palsu/replay
                await self.add_message(ChatMessage("error", f"Hello tidak sah ditolak: {error}"))
                return
            self.error = str(error)
            reject = {"type": "reject", "from": self.identity.name, "to": self.peer, "reason": self.error[:500]}
            await self.send_packet(reject)
            await self.refresh_status()
            return

        if self.peer_hello is not None:
            now = monotonic()
            if now - self._last_rehandshake > REHANDSHAKE_WINDOW_SECONDS:
                self._rehandshake_replies = 0
            if self._rehandshake_replies < MAX_REHANDSHAKE_REPLIES:
                self.reset_session()  # lawan memulai sesi baru (restart atau mengganti mode)
                await self.send_hello()
                self._rehandshake_replies += 1
                self._last_rehandshake = now
            else:
                # Batas balasan re-handshake tercapai: pakai self.eph yang sudah dikirim agar
                # kedua pihak konvergen tanpa memicu loop ping-pong tak terbatas.
                self._rehandshake_replies = 0
                self.session = None
                self.error = None
        if self.eph is None:
            await self.send_hello()
        self.peer_hello = hello
        try:
            self.session, self.peer_identity = protocol.accept_hello(
                self.identity.name,
                self.eph,
                hello,
                self.contacts,
                verify=not self.insecure,
                seen_hellos=self.seen_hellos,
            )
            self.error = None
        except ProtocolError as error:
            self.error = str(error)
            reject = {"type": "reject", "from": self.identity.name, "to": self.peer, "reason": self.error[:500]}
            await self.send_packet(reject)
        await self.refresh_status()

    async def on_reject(self, packet):
        self.eph = None
        self.peer_hello = None
        self.session = None
        self._rehandshake_replies = 0
        if self.error is None:  # alasan dari deteksi kita sendiri lebih penting untuk ditampilkan
            self.error = f"{packet['from']} menolak handshake: {packet['reason']}"
        await self.refresh_status()

    async def set_insecure(self, enabled):
        """Ganti mode verifikasi, lalu ulangi handshake dengan kunci efemeral baru."""
        self.insecure = enabled
        self._rehandshake_replies = 0
        self.reset_session()
        if self.peer is not None:
            await self.send_hello()
        await self.refresh_status()

    # ------------------------------------------------------------ pesan

    async def send_text(self, text):
        if self.session is None:
            await self.add_message(ChatMessage("error", "Pesan tidak dikirim: belum ada sesi aman dengan lawan"))
            return
        try:
            packet, steps = self.session.encrypt(text, self.identity)
        except ProtocolError as error:
            await self.add_message(ChatMessage("error", str(error)))
            return
        self._rehandshake_replies = 0
        msg_id = packet["header"]["msg_id"]
        await self.add_message(
            ChatMessage("out", text, msg_id, "Mengirim…", {**self.session.record, **steps}, session_id=self.session.session_id)
        )
        await self.send_packet(packet)

    async def on_msg(self, packet):
        if self.session is None:
            await self.add_message(ChatMessage("error", "Pesan ditolak: belum ada sesi aman dengan lawan"))
            return
        try:
            text, steps = self.session.decrypt(packet, self.peer_identity, verify=not self.insecure)
        except ProtocolError as error:
            await self.add_message(ChatMessage("error", str(error)))
            return
        self._rehandshake_replies = 0
        msg_id = packet["header"]["msg_id"]
        status = "TIDAK diverifikasi" if self.insecure else "Tanda tangan valid ✓"
        await self.add_message(
            ChatMessage("in", text, msg_id, status, {**self.session.record, **steps}, session_id=self.session.session_id)
        )
        await self.send_packet(self.session.make_ack(self.identity, msg_id))

    async def on_ack(self, packet):
        if self.session is None:
            return
        try:
            msg_id = self.session.check_ack(packet, self.peer_identity, verify=not self.insecure)
        except ProtocolError as error:
            await self.add_message(ChatMessage("error", str(error)))
            return
        for message in self.messages:
            if (
                message.kind == "out"
                and message.msg_id == msg_id
                and message.session_id == self.session.session_id
                and message.status != "Terkirim ✓"
            ):
                message.status = "Terkirim ✓"
                await ui.push(self.ui_sockets, f"status-{msg_id}", ui.message_status(message))

    # ------------------------------------------------------------ UI browser

    async def refresh_status(self):
        await ui.push(self.ui_sockets, "status", ui.client_status(self))

    async def add_message(self, message):
        self.messages.append(message)
        await ui.push(self.ui_sockets, "messages", ui.message_html(message), insert="beforeend")

    async def on_ui_action(self, data):
        """Aksi dari browser: kirim pesan atau ubah mode tidak aman."""
        if not isinstance(data, dict):
            return
        action = data.get("action")
        if action == "send" and isinstance(data.get("text"), str) and data["text"].strip():
            await self.send_text(data["text"])
        elif action == "insecure" and isinstance(data.get("value"), bool):
            await self.set_insecure(data["value"])


def create_app(client, port):
    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(client.run_relay())
        yield
        task.cancel()

    app = FastAPI(lifespan=lifespan)
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/")
    async def index():
        page = (WEB_DIR / "client.html").read_text(encoding="utf-8")
        return HTMLResponse(page.replace("{{name}}", escape(client.identity.name)))

    @app.websocket("/ws")
    async def ui_socket(websocket: WebSocket):
        if not ui.origin_allowed(websocket.headers.get("origin"), port):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        client.ui_sockets.add(websocket)
        await websocket.send_text(json.dumps({"target": "status", "html": ui.client_status(client)}))
        await websocket.send_text(json.dumps({"target": "messages", "html": ui.message_list(client.messages)}))
        try:
            while True:
                try:
                    data = await websocket.receive_json()
                except ValueError:
                    continue
                await client.on_ui_action(data)
        except WebSocketDisconnect:
            pass
        finally:
            client.ui_sockets.discard(websocket)

    return app


def main():
    parser = argparse.ArgumentParser(description="Client Secure Chat dengan UI di browser.")
    parser.add_argument("--name", required=True, type=valid_name, help="nama pengguna, misalnya user1")
    parser.add_argument("--port", type=int, default=8001, help="port UI di http://localhost:<port>")
    parser.add_argument("--relay", default="ws://127.0.0.1:9000/relay", help="alamat WebSocket relay")
    args = parser.parse_args()
    try:
        identity = load_identity(args.name)
    except FileNotFoundError:
        sys.exit(f"keys/{args.name}.key belum ada. Jalankan dulu: python keygen.py {args.name}")
    client = ChatClient(identity, load_contacts(), args.relay)
    print(f"[{args.name}] UI chat: http://localhost:{args.port}  (relay: {args.relay})", flush=True)
    app = create_app(client, args.port)
    uvicorn.run(app, host="127.0.0.1", port=args.port, ws_max_size=protocol.MAX_PACKET_CHARS, log_level="warning")


if __name__ == "__main__":
    main()
