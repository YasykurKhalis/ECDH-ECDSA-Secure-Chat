"""Test render HTML: escape teks dari luar (XSS), cek Origin, panel prosedur ECC,
dan tampilan paket di dashboard."""

from types import SimpleNamespace

from chat import protocol, ui
from chat.identity import Identity
from ecc import ecdh
from ecc.curve import Point


def message(**overrides):
    fields = {"kind": "in", "text": "halo", "msg_id": "ab" * 16, "status": "ok", "time": "12:00:00", "steps": {}}
    return SimpleNamespace(**{**fields, **overrides})


def test_message_text_is_escaped():
    html = ui.message_html(message(text='<img src=x onerror="alert(1)">'))
    assert "<img" not in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html


def test_error_notice_is_escaped():
    html = ui.message_html(message(kind="error", text="<script>alert(1)</script>"))
    assert "<script>" not in html


def test_origin_check():
    assert ui.origin_allowed(None, 8001)  # klien non-browser
    assert ui.origin_allowed("http://localhost:8001", 8001)
    assert ui.origin_allowed("http://127.0.0.1:8001", 8001)
    assert not ui.origin_allowed("http://evil.example", 8001)
    assert not ui.origin_allowed("http://localhost:8002", 8001)


def real_message_steps():
    """Langkah ECC dari pesan sungguhan: handshake alice ↔ bob, lalu alice mengirim 'halo'."""
    alice, bob = (Identity(name, *ecdh.generate_keypair()) for name in ("alice", "bob"))
    contacts = {"alice": alice.Q, "bob": bob.Q}
    eph_a, eph_b = protocol.new_ephemeral(), protocol.new_ephemeral()
    session_a, _ = protocol.accept_hello("alice", eph_a, protocol.make_hello(bob, "alice", eph_b), contacts)
    session_b, _ = protocol.accept_hello("bob", eph_b, protocol.make_hello(alice, "bob", eph_a), contacts)
    packet, sent_steps = session_a.encrypt("halo", alice)
    _, received_steps = session_b.decrypt(packet, alice.Q)
    return {**session_a.record, **sent_steps}, {**session_b.record, **received_steps}


def test_procedure_panel_shows_every_section_and_hides_private_values():
    sent, received = real_message_steps()
    for steps, outgoing, ecdsa_title in [(sent, True, "5. ECDSA sign"), (received, False, "4. ECDSA verify")]:
        html = ui.procedure_panel(steps, outgoing)
        assert html.startswith("<details") and "Tampilkan prosedur ECC" in html
        for title in ("1. Key generation", "2. ECDH", "3. HKDF", "AES-256-GCM", ecdsa_title):
            assert title in html
        private_steps = sum(step["private"] for records in steps.values() for step in records)
        assert private_steps >= 6  # d, S, x(S), IKM, PRK, OKM, kunci AES, k (sign)
        assert html.count('class="hidden-note"') == private_steps


def test_render_value_formats():
    assert ui.render_value(Point(3, 6)) == '(<span class="mono">3</span>, <span class="mono">6</span>)'
    assert ui.render_value(None) == "O (titik di tak hingga)"
    assert ui.render_value(True) == "✓ ya"
    long_number = ui.render_value(2**255 + 1)
    assert 'class="short"' in long_number and hex(2**255 + 1) in long_number  # versi pendek + penuh
    hidden = ui.render_value(12345, private=True)
    assert hidden.startswith('<span class="secret">') and "disembunyikan" in hidden
    assert ui.render_value("<script>") == "&lt;script&gt;"


def test_dashboard_shortens_hex_and_escapes():
    assert ui.shorten({"ciphertext": "ab" * 100}) == {"ciphertext": "abababababababab…abababab (100 byte)"}
    html = ui.packet_row("pkt-1", "12:00:00", "a → b", "ok", "info", {"reason": "<b>x</b>"})
    assert "<b>x</b>" not in html
