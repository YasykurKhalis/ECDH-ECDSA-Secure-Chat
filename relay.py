"""Relay Secure Chat dan dashboard "apa yang dilihat server".

    python relay.py --port 9000                   relay jujur
    python relay.py --port 9000 --mitm            penyerang MITM varian a (keep-sig)
    python relay.py --port 9000 --mitm resign     penyerang MITM varian b (resign)

Relay meneruskan paket antar-client berdasarkan field `to`. Relay jujur TIDAK
memegang kunci apa pun, jadi ia hanya melihat public key, tanda tangan, dan
ciphertext. Dalam mode --mitm relay mengganti kunci ECDH di setiap hello
(lihat chat/mitm.py). Dashboard di http://localhost:<port> menampilkan setiap
paket yang lewat secara real-time.
"""

import argparse
import itertools
import json
from pathlib import Path
from time import strftime

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from chat import protocol, ui
from chat.mitm import VARIANTS, MitmAttacker
from chat.protocol import ProtocolError

WEB_DIR = Path(__file__).resolve().parent / "web"
HISTORY_ROWS = 300  # shortcut: dashboard hanya menyimpan 300 paket terakhir di memori

# Penilaian dashboard untuk setiap jenis paket: (teks badge, gaya)
VERDICTS = {
    "hello": ("Public key + tanda tangan (bukan rahasia)", "info"),
    "msg": ("Hanya melihat ciphertext", "cipher"),
    "ack": ("ACK bertanda tangan", "info"),
    "reject": ("Handshake ditolak", "danger"),
}


class Relay:
    def __init__(self, mitm_variant=None):
        self.clients = {}  # nama → WebSocket client yang sedang online
        self.dashboards = set()  # tab dashboard yang terbuka
        self.rows = {}  # id baris → HTML; riwayat untuk dashboard yang baru dibuka
        self.row_ids = itertools.count(1)
        self.mitm = MitmAttacker(mitm_variant) if mitm_variant else None
        self.held = {}  # id baris → (paket, plaintext, judul) yang ditahan penyerang
        self.reading_plaintext = False  # apakah pesan terakhir berhasil dibaca relay

    async def serve_client(self, websocket):
        """Satu koneksi client: paket pertama wajib join {name}, sisanya diteruskan."""
        try:
            join = protocol.parse_packet(await websocket.receive_text())
        except (ProtocolError, WebSocketDisconnect, KeyError):
            return
        name = join.get("name")
        if join["type"] != "join" or name in self.clients:
            await websocket.close(code=1008, reason="harus join dengan nama yang belum dipakai")
            return
        self.clients[name] = websocket
        await self.broadcast_presence()
        try:
            while True:
                await self.on_packet(name, await websocket.receive_text())
        except (WebSocketDisconnect, KeyError):
            pass
        finally:
            del self.clients[name]
            await self.broadcast_presence()

    async def on_packet(self, sender, raw):
        try:
            packet = protocol.parse_packet(raw)
        except ProtocolError as error:
            await self.show(f"dari {sender}", f"Dibuang relay: {error}", "warn", raw)
            return
        if packet["type"] in ("join", "presence") or packet["from"] != sender:
            await self.show(f"dari {sender}", "Dibuang relay: pengirim palsu", "warn", packet)
            return
        title = f"{packet['from']} → {packet['to']} · {packet['type'].upper()}"

        if self.mitm and packet["type"] == "hello":
            forged = self.mitm.intercept_hello(packet)
            note = ui.replaced_key(packet["ecdh_pub"], forged["ecdh_pub"])
            await self.show(title, "MITM: public key ECDH diganti kunci penyerang", "danger", forged, note)
            await self.forward(forged)
            return

        if packet["type"] == "msg":
            text = self.mitm.decrypt(packet) if self.mitm else None
            if self.reading_plaintext != (text is not None):
                self.reading_plaintext = text is not None
                await ui.push(self.dashboards, "relay-status", ui.relay_status(self))
            if text is not None:
                # Korban tertipu: tahan pesan sampai penyerang menekan "Teruskan" di dashboard
                row_id = f"pkt-{next(self.row_ids)}"
                self.held[row_id] = (packet, text, title)
                form = ui.held_message(row_id, text, packet["to"])
                await self.show(title, "Berhasil membaca plaintext", "plain", packet, form, row_id)
                return

        if packet["type"] == "ack" and self.mitm:
            packet = self.mitm.intercept_ack(packet)

        verdict, kind = VERDICTS[packet["type"]]
        await self.show(title, verdict, kind, packet)
        await self.forward(packet)

    async def on_dashboard_action(self, data):
        """Tombol "Ubah & teruskan" di dashboard: enkripsi ulang pesan yang ditahan."""
        if not isinstance(data, dict) or data.get("action") != "forward":
            return
        text = data.get("text")
        if not isinstance(text, str) or not text.strip() or data.get("id") not in self.held:
            return
        row_id = data["id"]
        packet, original, title = self.held.pop(row_id)
        try:
            forged = self.mitm.reencrypt(packet, text)
        except ProtocolError as error:
            await self.show(title, f"Gagal meneruskan: {error}", "warn", packet, row_id=row_id)
            return
        await self.forward(forged)
        note = ui.forwarded_message(original, text, packet["to"])
        await self.show(title, "Berhasil membaca plaintext", "plain", forged, note, row_id)

    async def forward(self, packet):
        target = self.clients.get(packet["to"])
        if target is not None:
            try:
                await target.send_text(json.dumps(packet))
            except Exception:  # tujuan baru saja terputus; handler-nya sendiri yang membersihkan
                pass

    async def broadcast_presence(self):
        presence = json.dumps({"type": "presence", "online": sorted(self.clients)})
        for websocket in list(self.clients.values()):
            try:
                await websocket.send_text(presence)
            except Exception:
                pass
        await ui.push(self.dashboards, "relay-status", ui.relay_status(self))

    async def show(self, title, verdict, kind, content, extra="", row_id=None):
        """Tambahkan baris paket di dashboard (paling baru di atas), atau perbarui baris row_id."""
        row_id = row_id or f"pkt-{next(self.row_ids)}"
        is_new = row_id not in self.rows
        html = ui.packet_row(row_id, strftime("%H:%M:%S"), title, verdict, kind, content, extra)
        self.rows[row_id] = html
        if len(self.rows) > HISTORY_ROWS:
            del self.rows[next(iter(self.rows))]
        if is_new:
            await ui.push(self.dashboards, "packets", html, insert="afterbegin")
        else:
            await ui.push(self.dashboards, row_id, html)


def create_app(relay, port):
    app = FastAPI()
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/")
    async def dashboard_page():
        return FileResponse(WEB_DIR / "dashboard.html")

    @app.websocket("/relay")
    async def client_socket(websocket: WebSocket):
        if not ui.origin_allowed(websocket.headers.get("origin"), port):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        await relay.serve_client(websocket)

    @app.websocket("/ws")
    async def dashboard_socket(websocket: WebSocket):
        if not ui.origin_allowed(websocket.headers.get("origin"), port):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        relay.dashboards.add(websocket)
        await websocket.send_text(json.dumps({"target": "relay-status", "html": ui.relay_status(relay)}))
        await websocket.send_text(json.dumps({"target": "packets", "html": ui.packet_list(list(relay.rows.values()))}))
        try:
            while True:
                try:
                    data = await websocket.receive_json()
                except ValueError:
                    continue
                await relay.on_dashboard_action(data)
        except WebSocketDisconnect:
            pass
        finally:
            relay.dashboards.discard(websocket)

    return app


def main():
    parser = argparse.ArgumentParser(description="Relay Secure Chat + dashboard server.")
    parser.add_argument("--port", type=int, default=9000, help="port relay dan dashboard")
    parser.add_argument(
        "--mitm",
        nargs="?",
        const="keep-sig",
        choices=sorted(VARIANTS),
        help="jadikan relay penyerang MITM: keep-sig (varian a, default) atau resign (varian b)",
    )
    args = parser.parse_args()
    relay = Relay(args.mitm)
    mode = f"MODE MITM, {VARIANTS[args.mitm]}" if args.mitm else "relay jujur"
    print(f"[relay] {mode}. Dashboard: http://localhost:{args.port}", flush=True)
    app = create_app(relay, args.port)
    uvicorn.run(app, host="127.0.0.1", port=args.port, ws_max_size=protocol.MAX_PACKET_CHARS, log_level="warning")


if __name__ == "__main__":
    main()
