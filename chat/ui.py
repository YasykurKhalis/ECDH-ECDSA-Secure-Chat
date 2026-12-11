"""Render HTML untuk UI client dan dashboard relay.

Seluruh HTML dibuat di Python lalu dikirim lewat WebSocket; browser hanya
menempelkannya ke halaman (web/app.js). Semua teks dari luar (pesan, nama,
alasan penolakan, isi paket) di-escape dengan html.escape sehingga tidak bisa
menyisipkan HTML atau JavaScript (XSS).
"""

import json
from html import escape

from .identity import fingerprint
from .protocol import HEX


def origin_allowed(origin, port):
    """Tolak WebSocket yang dibuka dari situs lain (cross-site WebSocket hijacking).

    Browser selalu mengirim header Origin. Tanpa pemeriksaan ini, halaman web
    mana pun yang sedang dibuka bisa tersambung ke ws://localhost lalu membaca
    chat. Klien non-browser (test, script) tidak mengirim Origin.
    """
    return origin is None or origin in (f"http://localhost:{port}", f"http://127.0.0.1:{port}")


async def push(sockets, target, html, insert=None):
    """Kirim potongan HTML ke semua tab browser yang terbuka.

    insert=None mengganti elemen ber-id `target`; "beforeend"/"afterbegin"
    menambahkan html ke dalam elemen tersebut.
    """
    data = json.dumps({"target": target, "html": html, "insert": insert})
    for socket in list(sockets):
        try:
            await socket.send_text(data)
        except Exception:  # tab sudah ditutup; lewati saja
            sockets.discard(socket)


def badge(text, kind):
    return f'<span class="badge {kind}">{escape(text)}</span>'


# ---------------------------------------------------------------- UI client


def client_status(c):
    """Header UI client: koneksi relay, lawan bicara, fingerprint, status verifikasi."""
    relay = badge("Terhubung ke relay", "ok") if c.relay else badge("Menyambung ke relay…", "muted")
    parts = [f'<div class="row"><h1>Secure Chat · {escape(c.identity.name)}</h1>{relay}</div>']
    if c.peer is None:
        parts.append('<p class="muted">Menunggu lawan bicara online…</p>')
    else:
        if c.error:
            security = badge("Ditolak", "danger")
        elif c.session is None:
            security = badge("Handshake…", "muted")
        elif c.insecure:
            security = badge("⚠ TIDAK terverifikasi", "warn")
        else:
            security = badge("Terverifikasi ECDSA ✓", "ok")
        parts.append(f'<div class="row"><span>Lawan bicara: <strong>{escape(c.peer)}</strong></span>{security}</div>')
        if c.peer_identity is not None:
            note = f"cocok dengan contacts/{c.peer}.pub" if not c.insecure else "TIDAK dicek, mode tidak aman"
            parts.append(
                f'<p class="fingerprint">Fingerprint {escape(c.peer)}: {fingerprint(c.peer_identity)}'
                f' <span class="muted">({escape(note)})</span></p>'
            )
    if c.error:
        parts.append(f'<div class="alert" role="alert">⛔ KONEKSI DITOLAK. {escape(c.error)}</div>')
    checked = " checked" if c.insecure else ""
    parts.append(
        f'<label class="insecure-toggle"><input type="checkbox" data-action="insecure"{checked}>'
        " Mode tidak aman: matikan verifikasi ECDSA <small>(hanya untuk demo serangan MITM)</small></label>"
    )
    if c.insecure:
        parts.append(
            '<div class="warn-box">⚠ Verifikasi ECDSA DIMATIKAN: identitas lawan tidak diperiksa, '
            "sehingga penyerang di tengah jalan bisa membaca dan mengubah pesan.</div>"
        )
    return f'<header id="status" class="status">{"".join(parts)}</header>'


def message_html(m):
    """Satu gelembung chat, atau pemberitahuan merah untuk kind == "error"."""
    if m.kind == "error":
        return f'<div class="notice" role="alert">⛔ {escape(m.text)}</div>'
    return (
        f'<article class="bubble {m.kind}"><p class="text">{escape(m.text)}</p>'
        f"<footer><time>{m.time}</time>{message_status(m)}</footer>"
        f"{procedure_panel(m.steps, outgoing=m.kind == 'out')}</article>"
    )


def message_status(m):
    return f'<span id="status-{m.msg_id}" class="msg-status">{escape(m.status)}</span>'


def message_list(messages):
    return f'<section id="messages" class="messages">{"".join(map(message_html, messages))}</section>'


# ---------------------------------------------------------------- panel prosedur ECC


def procedure_panel(steps, outgoing):
    """Panel "Tampilkan prosedur ECC" untuk satu pesan (elemen <details>, tanpa JavaScript).

    `steps` berisi bagian-bagian {judul: [langkah, ...]} dari protocol.py:
    key generation, ECDH, HKDF (milik sesi), lalu AES-GCM dan ECDSA (milik pesan).
    """
    sections = "".join(
        f'<section><h4>{escape(title)}</h4><table>{"".join(map(_step_row, records))}</table></section>'
        for title, records in steps.items()
    )
    if outgoing:
        note = "Verifikasi ECDSA (w, u1, u2, X) untuk pesan ini dikerjakan penerima: buka panel yang sama di sisi lawan."
    else:
        note = "Tanda tangan ECDSA (z, k, R, r, s) untuk pesan ini dibuat pengirim: buka panel yang sama di sisi lawan."
    return (
        f'<details class="procedure"><summary>Tampilkan prosedur ECC</summary>'
        f'<div class="procedure-body">{sections}<p class="muted">{escape(note)}</p></div></details>'
    )


def _step_row(step):
    return f'<tr><th>{escape(step["label"])}</th><td>{render_value(step["value"], step["private"])}</td></tr>'


def render_value(value, private=False):
    """Tampilkan satu nilai langkah ECC.

    Angka panjang dipotong sampai checkbox "Tampilkan angka penuh" dicentang;
    nilai privat (d, k, S, kunci sesi) disembunyikan sampai "Tampilkan nilai
    privat" dicentang. Keduanya diatur CSS (web/style.css).
    """
    html = _format(value)
    if private:
        return f'<span class="secret">{html}</span><span class="hidden-note">•••• disembunyikan (nilai privat)</span>'
    return html


def _format(value):
    if isinstance(value, bool):
        return "✓ ya" if value else "✗ tidak"
    if value is None:
        return "O (titik di tak hingga)"
    if isinstance(value, tuple):  # titik (x, y) atau tanda tangan (r, s)
        return "(" + ", ".join(_format(item) for item in value) + ")"
    if isinstance(value, int):
        return _number(str(value) if value < 10**6 else hex(value))
    if isinstance(value, bytes):
        return _number(value.hex()) if value else "(kosong)"
    return escape(str(value))  # teks: plaintext, AAD


def _number(text):
    if len(text) <= 24:
        return f'<span class="mono">{text}</span>'
    return f'<span class="mono"><span class="short">{text[:10]}…{text[-8:]}</span><span class="full">{text}</span></span>'


# ---------------------------------------------------------------- dashboard relay


def relay_status(relay):
    online = ", ".join(sorted(relay.clients)) or "belum ada"
    if relay.mitm is None:
        mode = badge("Relay jujur: tidak memegang kunci apa pun", "ok")
    else:
        mode = badge(f"MODE PENYERANG MITM ({relay.mitm.description})", "danger")
    if relay.reading_plaintext:
        view = badge("Berhasil membaca plaintext", "plain")
    else:
        view = badge("Hanya melihat ciphertext", "cipher")
    return (
        f'<header id="relay-status" class="status"><div class="row"><h1>Dashboard server</h1>{mode}</div>'
        "<p>Semua paket yang lewat relay, persis seperti yang dilihat server atau penyadap jaringan.</p>"
        f'<div class="row"><span>Client online: <strong>{escape(online)}</strong></span>'
        f"<span>Isi pesan terakhir: {view}</span></div></header>"
    )


def packet_row(row_id, time, title, verdict, kind, content, extra=""):
    """Satu baris paket di dashboard: judul, penilaian (badge), dan isi paket."""
    body = json.dumps(shorten(content), indent=2, ensure_ascii=False)
    return (
        f'<article id="{row_id}" class="packet {kind}"><div class="row">'
        f"<span><time>{time}</time> <strong>{escape(title)}</strong></span>{badge(verdict, kind)}</div>"
        f"<pre>{escape(body)}</pre>{extra}</article>"
    )


def replaced_key(original, forged):
    """Catatan MITM di baris hello: kunci ECDH asli vs kunci penyerang."""
    return (
        f'<p class="mitm">Kunci ECDH asli <code>{escape(shorten(original))}</code> diganti dengan '
        f"kunci penyerang <code>{escape(shorten(forged))}</code></p>"
    )


def held_message(row_id, text, receiver):
    """Pesan yang berhasil didekripsi penyerang, ditahan dengan form untuk mengubahnya."""
    return (
        f'<div class="mitm"><p>Plaintext hasil dekripsi penyerang: <strong>{escape(text)}</strong></p>'
        f'<form class="forward"><input type="hidden" name="action" value="forward">'
        f'<input type="hidden" name="id" value="{row_id}">'
        f'<input name="text" value="{escape(text)}" maxlength="1000" required>'
        f"<button>Ubah &amp; teruskan ke {escape(receiver)}</button></form></div>"
    )


def forwarded_message(original, sent, receiver):
    changed = " (DIUBAH oleh penyerang)" if sent != original else " (tanpa diubah)"
    return (
        f'<div class="mitm"><p>Plaintext asli: <strong>{escape(original)}</strong></p>'
        f"<p>Diteruskan ke {escape(receiver)}: <strong>{escape(sent)}</strong>{changed}</p></div>"
    )


def packet_list(rows):
    return f'<section id="packets" class="packets">{"".join(reversed(rows))}</section>'


def shorten(value):
    """Potong string hex panjang agar paket muat di layar, misalnya 04a1b2…9f8e (65 byte)."""
    if isinstance(value, dict):
        return {key: shorten(item) for key, item in value.items()}
    if isinstance(value, str) and len(value) > 40 and HEX.fullmatch(value):
        return f"{value[:16]}…{value[-8:]} ({len(value) // 2} byte)"
    if isinstance(value, str) and len(value) > 300:
        return value[:300] + "…"
    return value
