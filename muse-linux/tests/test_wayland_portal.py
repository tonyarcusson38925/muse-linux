import asyncio
import json
import unittest
from unittest.mock import MagicMock

from muse_linux.noise import (
    NoiseGatewayClient,
    ServiceType,
    _field_bytes,
    _field_varint,
    decode_transport_frame,
    encode_transport_frames,
)
from muse_linux.noise import JsonEventLineParser
from muse_linux.node.wayland_portal import (
    BTN_LEFT,
    BTN_MIDDLE,
    BTN_RIGHT,
    WaylandRemoteDesktopPortal,
    _frame_brightness_stats,
    _scale_crop_box,
    key_to_keysym,
)


class _FakeVariant:
    def __init__(self, value):
        self._value = value

    def unpack(self):
        return self._value


class _FakeFDList:
    def __init__(self, fds):
        self._fds = fds

    def get(self, idx):
        return self._fds[idx]


class _FakeDBusConn:
    """In-memory mock of Gio.DBusConnection for testing portal handshake & input calls."""

    def __init__(self, *, restore_token_out="tok-new-123"):
        self.calls = []
        self._subs = {}
        self._next_sub = 1
        self._restore_token_out = restore_token_out
        self.fail_restore_once = False

    def get_unique_name(self):
        return ":1.42"

    def signal_subscribe(self, bus, iface, signal, path, arg0, flags, cb, user_data):
        sid = self._next_sub
        self._next_sub += 1
        self._subs[sid] = (path, cb)
        return sid

    def signal_unsubscribe(self, sid):
        self._subs.pop(sid, None)

    def _emit_response(self, req_path, code, results):
        for path, cb in list(self._subs.values()):
            if path == req_path:
                cb(self, ":1.1", path, "org.freedesktop.portal.Request", "Response", _FakeVariant((code, results)), None)

    def call_sync(self, bus, obj_path, iface, method, args, reply_type, flags, timeout, cancellable):
        unpacked = args.unpack() if args is not None else None
        self.calls.append((iface, method, unpacked))

        if iface == "org.freedesktop.portal.RemoteDesktop" and method == "CreateSession":
            opts = unpacked[0]
            tok = opts["handle_token"]
            req_path = f"/org/freedesktop/portal/desktop/request/1_42/{tok}"
            self._emit_response(req_path, 0, {"session_handle": "/org/freedesktop/portal/desktop/session/1_42/s1"})
            return _FakeVariant((req_path,))

        if iface == "org.freedesktop.portal.RemoteDesktop" and method == "SelectDevices":
            sess, opts = unpacked
            tok = opts["handle_token"]
            req_path = f"/org/freedesktop/portal/desktop/request/1_42/{tok}"
            if self.fail_restore_once and "restore_token" in opts:
                self.fail_restore_once = False
                self._emit_response(req_path, 1, {})
            else:
                self._emit_response(req_path, 0, {})
            return _FakeVariant((req_path,))

        if iface == "org.freedesktop.portal.ScreenCast" and method == "SelectSources":
            sess, opts = unpacked
            tok = opts["handle_token"]
            req_path = f"/org/freedesktop/portal/desktop/request/1_42/{tok}"
            self._emit_response(req_path, 0, {})
            return _FakeVariant((req_path,))

        if iface == "org.freedesktop.portal.RemoteDesktop" and method == "Start":
            sess, parent, opts = unpacked
            tok = opts["handle_token"]
            req_path = f"/org/freedesktop/portal/desktop/request/1_42/{tok}"
            self._emit_response(
                req_path,
                0,
                {
                    "restore_token": self._restore_token_out,
                    "streams": [(99, {"size": (2560, 1440)})],
                },
            )
            return _FakeVariant((req_path,))

        return None

    def call_with_unix_fd_list_sync(self, bus, obj_path, iface, method, args, reply_type, flags, timeout, fd_list, cancellable):
        self.calls.append((iface, method, args.unpack() if args is not None else None))
        return _FakeVariant((0,)), _FakeFDList([-1])


class _FakeNoiseSession:
    def encrypt(self, data: bytes) -> bytes:
        return data

    def decrypt(self, data: bytes) -> bytes:
        return data

    def close(self) -> None:
        pass


class _FakeWS:
    def __init__(self, on_send):
        self._in = asyncio.Queue()
        self._on_send = on_send
        self.sent = []

    async def send(self, data: bytes):
        self.sent.append(data)
        await self._on_send(data, self._in)

    async def recv(self) -> bytes:
        return await self._in.get()

    async def close(self):
        await self._in.put(None)


def _encode_service_resp(stream_id: int, status: int, body: bytes = b"", end_body: bool = True) -> bytes:
    resp = _field_varint(1, status)
    if body:
        resp += _field_bytes(3, body)
    if end_body:
        resp += _field_varint(4, 1)
    sf = _field_varint(1, stream_id) + _field_bytes(3, resp)
    return _field_bytes(1, sf)


def _encode_body_chunk(stream_id: int, chunk: bytes, end_body: bool = False) -> bytes:
    bc = _field_bytes(1, chunk) + (_field_varint(2, 1) if end_body else b"")
    sf = _field_varint(1, stream_id) + _field_bytes(4, bc)
    return _field_bytes(1, sf)


class TestWaylandPortalAndNoise(unittest.TestCase):
    def test_key_to_keysym_mapping(self):
        self.assertEqual(key_to_keysym("a"), ord("a"))
        self.assertEqual(key_to_keysym("return"), 0xFF0D)
        self.assertEqual(key_to_keysym("esc"), 0xFF1B)
        self.assertEqual(key_to_keysym("arrowup"), 0xFF52)
        self.assertEqual(key_to_keysym("page_down"), 0xFF56)
        self.assertEqual(key_to_keysym("f1"), 0xFFBE)
        self.assertEqual(key_to_keysym("f12"), 0xFFC9)
        self.assertEqual(key_to_keysym("control"), 0xFFE3)
        self.assertEqual(key_to_keysym("option"), 0xFFE9)
        self.assertEqual(key_to_keysym("shift"), 0xFFE1)
        self.assertEqual(key_to_keysym("command"), 0xFFE3)
        self.assertEqual(key_to_keysym("中"), 0x01000000 | ord("中"))
        self.assertIsNone(key_to_keysym("win"))
        self.assertIsNone(key_to_keysym("super"))
        self.assertEqual(key_to_keysym("super", allow_super=True), 0xFFEB)

    def test_hidpi_crop_scaling_and_brightness_stats(self):
        # 2x HiDPI: logical 1536x960 -> physical 3072x1920
        self.assertEqual(_scale_crop_box((100, 50, 500, 400), (1536, 960), (3072, 1920)), (200, 100, 1000, 800))
        # Out-of-bounds crop rejected cleanly instead of clamping to 1px strip
        self.assertIsNone(_scale_crop_box((2346, 263, 149, 199), (1536, 960), (3072, 1920)))
        # Tiny degenerate crop rejected
        self.assertIsNone(_scale_crop_box((0, 0, 8, 8), (1536, 960), (3072, 1920)))
        # Brightness stats
        self.assertEqual(_frame_brightness_stats(bytes(300)), (0, 0.0))
        mx, avg = _frame_brightness_stats(bytes([100] * 300))
        self.assertEqual(mx, 100)
        self.assertAlmostEqual(avg, 100.0)

    def test_json_event_line_parser(self):
        p = JsonEventLineParser()
        self.assertEqual(p.feed(b'{"type":"pin'), [])
        evs = p.feed(b'g"}\n\n: keepalive\ndata: {"type":"client.invoke","id":1}\n{bad json}\n{"ok":true}\n')
        self.assertEqual(len(evs), 3)
        self.assertEqual(evs[0]["type"], "ping")
        self.assertEqual(evs[1]["type"], "client.invoke")
        self.assertTrue(evs[2]["ok"])

    def test_portal_session_handshake_and_inputs(self):
        conn = _FakeDBusConn(restore_token_out="rtok-999")
        saved_tokens = []
        portal = WaylandRemoteDesktopPortal(
            restore_token="stale-tok",
            on_restore_token=saved_tokens.append,
            dbus_conn=conn,
        )
        conn.fail_restore_once = True

        self.assertTrue(portal.ensure_session(timeout=5.0))
        self.assertTrue(portal.is_authorized)
        self.assertEqual(portal.screen_size, (2560, 1440))
        self.assertEqual(saved_tokens, [None, "rtok-999"])

        methods = [(i.split(".")[-1], m) for i, m, _ in conn.calls]
        self.assertIn(("RemoteDesktop", "CreateSession"), methods)
        self.assertIn(("RemoteDesktop", "SelectDevices"), methods)
        self.assertIn(("ScreenCast", "SelectSources"), methods)
        self.assertIn(("RemoteDesktop", "Start"), methods)
        self.assertIn(("ScreenCast", "OpenPipeWireRemote"), methods)

        sd_opts = next(args[1] for i, m, args in conn.calls if i.endswith("RemoteDesktop") and m == "SelectDevices")
        ss_opts = next(args[1] for i, m, args in conn.calls if i.endswith("ScreenCast") and m == "SelectSources")
        self.assertIn("persist_mode", sd_opts)
        self.assertNotIn("persist_mode", ss_opts)

        conn.calls.clear()
        portal.click(100.0, 200.0, button="left", click_count=2, modifiers=["shift"])
        portal.click(10.0, 20.0, button="right")
        portal.click(10.0, 20.0, button="center")
        portal.scroll(50.0, 60.0, direction="down", amount=4)
        portal.drag(0.0, 0.0, 100.0, 100.0, steps=2, duration=0.01)
        portal.press_key("control+s")
        portal.type_text("hi\n")

        btn_events = [c[2][2] for c in conn.calls if c[1] == "NotifyPointerButton"]
        self.assertIn(BTN_LEFT, btn_events)
        self.assertIn(BTN_RIGHT, btn_events)
        self.assertIn(BTN_MIDDLE, btn_events)
        scroll_events = [c[2] for c in conn.calls if c[1] == "NotifyPointerAxisDiscrete"]
        self.assertEqual(scroll_events[0][2], 0)
        self.assertEqual(scroll_events[0][3], 4)
        key_syms = [c[2][2] for c in conn.calls if c[1] == "NotifyKeyboardKeysym"]
        self.assertIn(0xFFE3, key_syms)  # Control_L
        self.assertIn(ord("s"), key_syms)
        self.assertIn(0xFF0D, key_syms)  # Return
        portal._pw_fd = None
        portal.close()

    def test_noise_multiplexed_stream_and_request(self):
        async def _run():
            async def _on_send(raw: bytes, q_in: asyncio.Queue):
                _, _, _, env = decode_transport_frame(raw)
                # Extract stream_id quickly: outer field 2 is service_frame, inner field 1 is stream_id
                if b"/chat/subscribe" in env:
                    for f in encode_transport_frames(_encode_service_resp(1, 200, b"", end_body=False)):
                        await q_in.put(f)
                elif b"/client/register-capabilities" in env:
                    # Also push a server event on stream 1 while responding on stream 2
                    ev = json.dumps({"type": "client.invoke", "invoke_id": "inv-1", "command_id": "system.which"}).encode() + b"\n"
                    for f in encode_transport_frames(_encode_body_chunk(1, ev, end_body=False)):
                        await q_in.put(f)
                    for f in encode_transport_frames(_encode_service_resp(2, 200, b'{"ok":true}', end_body=True)):
                        await q_in.put(f)

            client = NoiseGatewayClient("wss://example.invalid/v1/noise")
            client._noise = _FakeNoiseSession()
            client._ws = _FakeWS(_on_send)
            client._recv_task = asyncio.create_task(client._recv_loop())
            try:
                sid, resp, sub_q = await client.open_stream(ServiceType.DAEMON, "POST", "/chat/subscribe", body=b"{}")
                self.assertEqual(sid, 1)
                self.assertEqual(resp.status, 200)
                self.assertFalse(resp.end_body)

                reg = await client.request(ServiceType.DAEMON, "POST", "/client/register-capabilities", body=b"{}")
                self.assertEqual(reg.status, 200)
                self.assertEqual(reg.body, b'{"ok":true}')

                kind, (chunk, end_body) = await asyncio.wait_for(sub_q.get(), timeout=2.0)
                self.assertEqual(kind, "body_chunk")
                self.assertFalse(end_body)
                evs = JsonEventLineParser().feed(chunk)
                self.assertEqual(evs[0]["invoke_id"], "inv-1")
            finally:
                await client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
