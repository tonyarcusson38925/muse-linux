"""GNOME Wayland Computer Use backend via XDG Portals (RemoteDesktop + ScreenCast) and PipeWire/GStreamer."""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

log = logging.getLogger("muse_linux.portal")

PORTAL_BUS = "org.freedesktop.portal.Desktop"
PORTAL_PATH = "/org/freedesktop/portal/desktop"
IFACE_RD = "org.freedesktop.portal.RemoteDesktop"
IFACE_SC = "org.freedesktop.portal.ScreenCast"
IFACE_REQ = "org.freedesktop.portal.Request"
IFACE_SESSION = "org.freedesktop.portal.Session"

# Linux input-event-codes (evdev)
BTN_LEFT = 272
BTN_RIGHT = 273
BTN_MIDDLE = 274

BUTTON_MAP: dict[str, int] = {
    "left": BTN_LEFT,
    "right": BTN_RIGHT,
    "center": BTN_MIDDLE,
    "middle": BTN_MIDDLE,
}

AXIS_VERTICAL = 0
AXIS_HORIZONTAL = 1

# XKB keysym constants
_KEYSYMS: dict[str, int] = {
    "return": 0xFF0D,
    "enter": 0xFF0D,
    "kpenter": 0xFF0D,
    "keypad_enter": 0xFF0D,
    "tab": 0xFF09,
    "escape": 0xFF1B,
    "esc": 0xFF1B,
    "space": 0x0020,
    "backspace": 0xFF08,
    "delete": 0xFF08,
    "forward_delete": 0xFFFF,
    "del": 0xFFFF,
    "insert": 0xFF63,
    "up": 0xFF52,
    "arrowup": 0xFF52,
    "uparrow": 0xFF52,
    "down": 0xFF54,
    "arrowdown": 0xFF54,
    "downarrow": 0xFF54,
    "left": 0xFF51,
    "arrowleft": 0xFF51,
    "leftarrow": 0xFF51,
    "right": 0xFF53,
    "arrowright": 0xFF53,
    "rightarrow": 0xFF53,
    "home": 0xFF50,
    "end": 0xFF57,
    "page_up": 0xFF55,
    "pageup": 0xFF55,
    "page_down": 0xFF56,
    "pagedown": 0xFF56,
    "capslock": 0xFFE5,
    "caps_lock": 0xFFE5,
    # Modifiers
    "control": 0xFFE3,
    "ctrl": 0xFFE3,
    "command": 0xFFE3,
    "cmd": 0xFFE3,
    "control_l": 0xFFE3,
    "control_r": 0xFFE4,
    "shift": 0xFFE1,
    "shift_l": 0xFFE1,
    "shift_r": 0xFFE2,
    "alt": 0xFFE9,
    "option": 0xFFE9,
    "alt_l": 0xFFE9,
    "alt_r": 0xFFEA,
    # Punctuation aliases from Muse ComputerControlArgs
    "minus": ord("-"),
    "equal": ord("="),
    "equals": ord("="),
    "bracketleft": ord("["),
    "bracketright": ord("]"),
    "backslash": ord("\\"),
    "semicolon": ord(";"),
    "apostrophe": ord("'"),
    "quote": ord("'"),
    "comma": ord(","),
    "period": ord("."),
    "keypad_period": ord("."),
    "slash": ord("/"),
    "grave": ord("`"),
    "backtick": ord("`"),
    "plus": ord("+"),
}

for _i in range(1, 13):
    _KEYSYMS[f"f{_i}"] = 0xFFBE + (_i - 1)
for _d in range(10):
    _KEYSYMS[f"keypad{_d}"] = 0xFFB0 + _d

_REFUSED_KEYS = frozenset({"windows", "win", "super", "meta", "super_l", "super_r", "meta_l", "meta_r"})
_MODIFIER_ALIASES = frozenset({"control", "ctrl", "command", "cmd", "shift", "alt", "option"})


def key_to_keysym(name: str, *, allow_super: bool = False) -> int | None:
    """Maps a Muse key name, alias, or single character to an XKB keysym."""
    if not name:
        return None
    low = name.strip().lower()
    if not allow_super and low in _REFUSED_KEYS:
        return None
    if allow_super and low in _REFUSED_KEYS:
        return 0xFFEB  # Super_L
    if low in _KEYSYMS:
        return _KEYSYMS[low]
    if len(name) == 1:
        cp = ord(name)
        if 0x20 <= cp <= 0x7E:
            return cp
        if name == "\n" or name == "\r":
            return 0xFF0D
        if name == "\t":
            return 0xFF09
        if cp > 0x7F:
            return 0x01000000 | cp
    return None


@dataclass
class CapturedFrame:
    data: bytes
    mime_type: str
    width: int
    height: int
    screen_width: int
    screen_height: int
    fell_back_to_fullscreen: bool = False
    is_black: bool = False
    mean_brightness: float = 0.0
    warning: str = ""


def _frame_brightness_stats(rgb: bytes, *, max_samples: int = 12000) -> tuple[int, float]:
    """Fast strided (max_channel_value, mean_channel_value) over tightly packed RGB bytes."""
    n = len(rgb)
    if n == 0:
        return 0, 0.0
    step = max(1, n // max_samples)
    samples = rgb[::step]
    if not samples:
        return 0, 0.0
    return int(max(samples)), float(sum(samples)) / len(samples)


def _scale_crop_box(
    crop_box: tuple[int, int, int, int],
    logical_size: tuple[int, int],
    physical_size: tuple[int, int],
) -> tuple[int, int, int, int] | None:
    """Scales a logical crop box to physical frame coordinates when HiDPI scaling is active."""
    rx, ry, rw, rh = crop_box
    pw, ph = physical_size
    lw, lh = logical_size
    if rw < 16 or rh < 16 or pw <= 0 or ph <= 0:
        return None
    if lw > 0 and lh > 0 and (pw != lw or ph != lh):
        # Uniform HiDPI scaling only when the box lies within logical screen bounds.
        if rx < 0 or ry < 0 or rx >= lw or ry >= lh:
            return None
        scale = min(pw / float(lw), ph / float(lh))
        cx = int(round(rx * scale))
        cy = int(round(ry * scale))
        cw = int(round(rw * scale))
        ch = int(round(rh * scale))
    else:
        cx, cy, cw, ch = int(rx), int(ry), int(rw), int(rh)
    if cx >= pw - 1 or cy >= ph - 1:
        return None
    cx = max(0, cx)
    cy = max(0, cy)
    cw = min(pw - cx, cw)
    ch = min(ph - cy, ch)
    if cw < 16 or ch < 16:
        return None
    return (cx, cy, cw, ch)


class _PortalSignalLoop:
    """Dedicated GLib.MainContext thread for D-Bus portal Response signals."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ctx: Any = None
        self._loop: Any = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def ensure_started(self) -> Any:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._ctx
            import gi

            gi.require_version("GLib", "2.0")
            from gi.repository import GLib

            self._ready.clear()
            ctx = GLib.MainContext.new()
            loop = GLib.MainLoop.new(ctx, False)
            self._ctx = ctx
            self._loop = loop

            def _run() -> None:
                ctx.push_thread_default()
                self._ready.set()
                try:
                    loop.run()
                finally:
                    ctx.pop_thread_default()

            self._thread = threading.Thread(target=_run, daemon=True, name="muse-portal-glib")
            self._thread.start()
            self._ready.wait(timeout=5.0)
            return self._ctx

    def run_on_loop(self, fn: Callable[[], Any], timeout: float = 10.0) -> Any:
        from gi.repository import GLib

        ctx = self.ensure_started()
        done = threading.Event()
        box: list[Any] = [None, None]

        def _cb() -> bool:
            try:
                box[0] = fn()
            except Exception as exc:
                box[1] = exc
            finally:
                done.set()
            return False

        src = GLib.idle_source_new()
        src.set_callback(_cb)
        src.attach(ctx)
        if not done.wait(timeout=timeout):
            raise TimeoutError("portal GLib loop call timed out")
        if box[1] is not None:
            raise box[1]
        return box[0]


def _unpack_variant(val: Any) -> Any:
    if hasattr(val, "unpack"):
        return val.unpack()
    return val


def _encode_rgb_with_gstreamer(rgb: bytes, width: int, height: int, fmt: str, quality: int) -> bytes:
    import gi

    gi.require_version("Gst", "1.0")
    from gi.repository import Gst

    Gst.init(None)
    if fmt == "png":
        enc_desc = "pngenc compression-level=6"
    else:
        q = max(10, min(100, int(quality)))
        enc_desc = f"jpegenc quality={q}"
    pipeline_str = (
        f"appsrc name=src format=time is-live=false block=true "
        f"caps=video/x-raw,format=RGB,width={width},height={height},framerate=1/1 ! "
        f"videoconvert ! {enc_desc} ! appsink name=sink sync=false"
    )
    pipe = Gst.parse_launch(pipeline_str)
    src = pipe.get_by_name("src")
    sink = pipe.get_by_name("sink")
    pipe.set_state(Gst.State.PLAYING)
    try:
        buf = Gst.Buffer.new_wrapped(rgb)
        src.emit("push-buffer", buf)
        src.emit("end-of-stream")
        sample = sink.emit("try-pull-sample", 5 * Gst.SECOND)
        if sample is None:
            raise RuntimeError(f"GStreamer {fmt} encode returned no sample")
        out_buf = sample.get_buffer()
        ok, map_info = out_buf.map(Gst.MapFlags.READ)
        if not ok:
            raise RuntimeError("Failed to map encoded GStreamer buffer")
        try:
            return bytes(map_info.data)
        finally:
            out_buf.unmap(map_info)
    finally:
        pipe.set_state(Gst.State.NULL)


def _crop_and_scale_rgb(
    rgb: bytes,
    width: int,
    height: int,
    stride: int,
    crop_box: tuple[int, int, int, int] | None,
    max_edge: int,
) -> tuple[bytes, int, int]:
    """Optional crop + nearest/bilinear downscale with Pillow fast-path and pure-Python fallback."""
    cx, cy, cw, ch = 0, 0, width, height
    if crop_box is not None:
        rx, ry, rw, rh = crop_box
        cx = max(0, min(width - 1, int(rx)))
        cy = max(0, min(height - 1, int(ry)))
        cw = max(1, min(width - cx, int(rw)))
        ch = max(1, min(height - cy, int(rh)))

    # First strip row stride padding if needed
    tight = bytearray()
    row_bytes = cw * 3
    if stride == width * 3 and cx == 0 and cy == 0 and cw == width and ch == height:
        tight_bytes = rgb[: width * height * 3]
    else:
        for y in range(cy, cy + ch):
            start = y * stride + cx * 3
            tight.extend(rgb[start : start + row_bytes])
        tight_bytes = bytes(tight)

    if max(cw, ch) <= max_edge:
        return tight_bytes, cw, ch

    scale = max_edge / float(max(cw, ch))
    nw = max(1, int(round(cw * scale)))
    nh = max(1, int(round(ch * scale)))

    try:
        from PIL import Image  # type: ignore[import-not-found]

        img = Image.frombytes("RGB", (cw, ch), tight_bytes)
        img = img.resize((nw, nh), Image.Resampling.BILINEAR)
        return img.tobytes(), nw, nh
    except Exception:
        # Pure Python nearest-neighbor fallback
        out = bytearray(nw * nh * 3)
        for dy in range(nh):
            sy = min(ch - 1, int(dy * ch / nh))
            s_row = sy * cw * 3
            d_row = dy * nw * 3
            for dx in range(nw):
                sx = min(cw - 1, int(dx * cw / nw))
                si = s_row + sx * 3
                di = d_row + dx * 3
                out[di : di + 3] = tight_bytes[si : si + 3]
        return bytes(out), nw, nh


def _encode_rgb(rgb: bytes, width: int, height: int, fmt: str = "jpeg", quality: int = 85) -> tuple[bytes, str]:
    norm_fmt = "png" if fmt.lower() == "png" else "jpeg"
    mime = "image/png" if norm_fmt == "png" else "image/jpeg"
    try:
        import io
        from PIL import Image  # type: ignore[import-not-found]

        img = Image.frombytes("RGB", (width, height), rgb)
        buf = io.BytesIO()
        if norm_fmt == "png":
            img.save(buf, format="PNG")
        else:
            img.save(buf, format="JPEG", quality=max(10, min(100, int(quality))))
        return buf.getvalue(), mime
    except Exception:
        data = _encode_rgb_with_gstreamer(rgb, width, height, norm_fmt, quality)
        return data, mime


class WaylandRemoteDesktopPortal:
    """Zero-root GNOME Wayland screen capture + input injection via XDG Portals & PipeWire."""

    def __init__(
        self,
        *,
        restore_token: str | None = None,
        on_restore_token: Callable[[str | None], None] | None = None,
        dbus_conn: Any = None,
    ) -> None:
        self.restore_token = restore_token
        self.on_restore_token = on_restore_token
        self._conn = dbus_conn
        self._uses_external_conn = dbus_conn is not None
        self._signal_loop = _PortalSignalLoop()
        self._session_lock = threading.Lock()
        self._input_lock = threading.Lock()

        self._session_handle: str | None = None
        self._stream_node_id: int | None = None
        self._stream_width: int = 0
        self._stream_height: int = 0
        self._pw_fd: int | None = None
        self._pipeline: Any = None
        self._appsink: Any = None
        self._held_keysyms: set[int] = set()
        self._held_buttons: set[int] = set()
        self._pointer_pos: tuple[float, float] = (0.0, 0.0)

    @property
    def is_authorized(self) -> bool:
        return self._session_handle is not None and self._stream_node_id is not None

    @property
    def screen_size(self) -> tuple[int, int]:
        if self._stream_width > 0 and self._stream_height > 0:
            return (self._stream_width, self._stream_height)
        return (1920, 1080)

    @property
    def pointer_position(self) -> tuple[float, float]:
        return self._pointer_pos

    def is_available(self) -> bool:
        try:
            import gi

            gi.require_version("Gio", "2.0")
            gi.require_version("Gst", "1.0")
            from gi.repository import Gio, Gst

            Gst.init(None)
            if Gst.ElementFactory.find("pipewiresrc") is None:
                return False
            conn = self._get_conn()
            res = conn.call_sync(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                gi.repository.GLib.Variant("(s)", (PORTAL_BUS,)),
                gi.repository.GLib.VariantType("(b)"),
                Gio.DBusCallFlags.NONE,
                2000,
                None,
            )
            return bool(res.unpack()[0])
        except Exception as exc:
            log.debug("Wayland portal unavailable: %s", exc)
            return False

    def _get_conn(self) -> Any:
        if self._conn is not None:
            return self._conn
        import gi

        gi.require_version("Gio", "2.0")
        from gi.repository import Gio

        self._conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        return self._conn

    def _new_token(self, prefix: str) -> str:
        return f"muse_{prefix}_{uuid.uuid4().hex[:12]}"

    def _request_path(self, conn: Any, token: str) -> str:
        sender = conn.get_unique_name().lstrip(":").replace(".", "_")
        return f"/org/freedesktop/portal/desktop/request/{sender}/{token}"

    def _call_portal_request(
        self,
        interface: str,
        method: str,
        args: Any,
        token: str,
        *,
        timeout: float = 60.0,
    ) -> tuple[int, dict[str, Any]]:
        import gi

        gi.require_version("Gio", "2.0")
        gi.require_version("GLib", "2.0")
        from gi.repository import Gio, GLib

        conn = self._get_conn()
        req_path = self._request_path(conn, token)
        event = threading.Event()
        result_box: list[Any] = [None, None]
        sub_id_box: list[int] = [0]

        def _on_response(_conn, _sender, _obj_path, _iface, _signal, params, _user_data=None) -> None:
            try:
                code, results = params.unpack()
                result_box[0] = (int(code), dict(results) if isinstance(results, dict) else {})
            except Exception as exc:
                result_box[1] = exc
            finally:
                event.set()

        def _subscribe_and_call() -> None:
            sub_id_box[0] = conn.signal_subscribe(
                PORTAL_BUS,
                IFACE_REQ,
                "Response",
                req_path,
                None,
                Gio.DBusSignalFlags.NONE,
                _on_response,
                None,
            )
            reply = conn.call_sync(
                PORTAL_BUS,
                PORTAL_PATH,
                interface,
                method,
                args,
                GLib.VariantType("(o)"),
                Gio.DBusCallFlags.NONE,
                15000,
                None,
            )
            actual_path = reply.unpack()[0]
            if actual_path and actual_path != req_path:
                conn.signal_unsubscribe(sub_id_box[0])
                sub_id_box[0] = conn.signal_subscribe(
                    PORTAL_BUS,
                    IFACE_REQ,
                    "Response",
                    actual_path,
                    None,
                    Gio.DBusSignalFlags.NONE,
                    _on_response,
                    None,
                )

        try:
            if self._uses_external_conn:
                _subscribe_and_call()
            else:
                self._signal_loop.run_on_loop(_subscribe_and_call, timeout=20.0)
            if not event.wait(timeout=timeout):
                raise TimeoutError(f"Portal {interface}.{method} timed out waiting for user response")
            if result_box[1] is not None:
                raise result_box[1]
            return result_box[0]
        finally:
            if sub_id_box[0]:
                try:
                    if self._uses_external_conn:
                        conn.signal_unsubscribe(sub_id_box[0])
                    else:
                        self._signal_loop.run_on_loop(lambda: conn.signal_unsubscribe(sub_id_box[0]), timeout=5.0)
                except Exception:
                    pass

    def ensure_session(self, *, timeout: float = 60.0) -> bool:
        with self._session_lock:
            if self.is_authorized:
                return True
            ok = self._open_session(use_restore_token=bool(self.restore_token), timeout=timeout)
            if not ok and self.restore_token:
                # Stale restore token: clear and retry once for fresh consent
                log.info("Portal restore_token rejected; clearing and retrying without token")
                self._set_restore_token(None)
                ok = self._open_session(use_restore_token=False, timeout=timeout)
            return ok

    def _set_restore_token(self, token: str | None) -> None:
        self.restore_token = token
        if self.on_restore_token is not None:
            try:
                self.on_restore_token(token)
            except Exception as exc:
                log.warning("Failed to persist portal restore_token: %s", exc)

    def _open_session(self, *, use_restore_token: bool, timeout: float) -> bool:
        import gi

        gi.require_version("Gio", "2.0")
        gi.require_version("GLib", "2.0")
        from gi.repository import Gio, GLib

        try:
            # 1. CreateSession
            t1 = self._new_token("cs")
            st = self._new_token("sess")
            code, res = self._call_portal_request(
                IFACE_RD,
                "CreateSession",
                GLib.Variant("(a{sv})", ({
                    "handle_token": GLib.Variant("s", t1),
                    "session_handle_token": GLib.Variant("s", st),
                },)),
                t1,
                timeout=15.0,
            )
            if code != 0 or "session_handle" not in res:
                log.warning("RemoteDesktop.CreateSession failed: code=%s", code)
                return False
            session_handle = str(res["session_handle"])
            self._session_handle = session_handle

            # 2. SelectDevices (keyboard=1 | pointer=2 => 3, persist_mode=2)
            t2 = self._new_token("sd")
            dev_opts: dict[str, Any] = {
                "handle_token": GLib.Variant("s", t2),
                "types": GLib.Variant("u", 3),
                "persist_mode": GLib.Variant("u", 2),
            }
            if use_restore_token and self.restore_token:
                dev_opts["restore_token"] = GLib.Variant("s", self.restore_token)
            code, _ = self._call_portal_request(
                IFACE_RD,
                "SelectDevices",
                GLib.Variant("(oa{sv})", (session_handle, dev_opts)),
                t2,
                timeout=15.0,
            )
            if code != 0:
                log.warning("RemoteDesktop.SelectDevices failed: code=%s", code)
                self._close_session_locked()
                return False

            # 3. ScreenCast.SelectSources on the SAME RemoteDesktop session (monitor=1, cursor embedded=2)
            # Note: persist_mode belongs only on RemoteDesktop.SelectDevices; passing it here raises
            # InvalidArgument ("Remote desktop sessions cannot persist") on xdg-desktop-portal.
            t3 = self._new_token("ss")
            sc_opts: dict[str, Any] = {
                "handle_token": GLib.Variant("s", t3),
                "types": GLib.Variant("u", 1),
                "multiple": GLib.Variant("b", False),
                "cursor_mode": GLib.Variant("u", 2),
            }
            code, _ = self._call_portal_request(
                IFACE_SC,
                "SelectSources",
                GLib.Variant("(oa{sv})", (session_handle, sc_opts)),
                t3,
                timeout=15.0,
            )
            if code != 0:
                log.warning("ScreenCast.SelectSources failed: code=%s", code)
                self._close_session_locked()
                return False

            # 4. RemoteDesktop.Start (triggers GNOME consent dialog once; silent when restore_token valid)
            t4 = self._new_token("start")
            code, start_res = self._call_portal_request(
                IFACE_RD,
                "Start",
                GLib.Variant("(osa{sv})", (session_handle, "", {
                    "handle_token": GLib.Variant("s", t4),
                })),
                t4,
                timeout=timeout,
            )
            if code != 0:
                log.warning("RemoteDesktop.Start denied/cancelled: code=%s", code)
                self._close_session_locked()
                return False

            new_token = start_res.get("restore_token")
            if isinstance(new_token, str) and new_token:
                self._set_restore_token(new_token)

            streams = start_res.get("streams") or []
            if not streams:
                log.warning("RemoteDesktop.Start returned no ScreenCast streams")
                self._close_session_locked()
                return False
            node_id, props = streams[0]
            self._stream_node_id = int(node_id)
            if isinstance(props, dict) and "size" in props:
                size = _unpack_variant(props["size"])
                if isinstance(size, (tuple, list)) and len(size) == 2:
                    self._stream_width = int(size[0])
                    self._stream_height = int(size[1])

            # 5. OpenPipeWireRemote FD
            conn = self._get_conn()
            reply, fd_list = conn.call_with_unix_fd_list_sync(
                PORTAL_BUS,
                PORTAL_PATH,
                IFACE_SC,
                "OpenPipeWireRemote",
                GLib.Variant("(oa{sv})", (session_handle, {})),
                GLib.VariantType("(h)"),
                Gio.DBusCallFlags.NONE,
                15000,
                None,
                None,
            )
            fd_index = int(reply.unpack()[0])
            if fd_list is not None:
                self._pw_fd = fd_list.get(fd_index)
            log.info(
                "GNOME Wayland portal authorized: node_id=%s size=%dx%d",
                self._stream_node_id,
                self._stream_width,
                self._stream_height,
            )
            return True
        except Exception as exc:
            log.warning("Failed to open Wayland portal session: %s", exc)
            self._close_session_locked()
            return False

    def _close_session_locked(self) -> None:
        self._stop_pipeline_locked()
        if self._pw_fd is not None:
            try:
                os.close(self._pw_fd)
            except OSError:
                pass
            self._pw_fd = None
        if self._session_handle is not None:
            handle = self._session_handle
            self._session_handle = None
            try:
                import gi

                gi.require_version("Gio", "2.0")
                from gi.repository import Gio

                self._get_conn().call_sync(
                    PORTAL_BUS,
                    handle,
                    IFACE_SESSION,
                    "Close",
                    None,
                    None,
                    Gio.DBusCallFlags.NONE,
                    2000,
                    None,
                )
            except Exception:
                pass
        self._stream_node_id = None
        self._held_keysyms.clear()
        self._held_buttons.clear()

    def close(self) -> None:
        with self._session_lock:
            self.release_all_held()
            self._close_session_locked()

    def _stop_pipeline_locked(self) -> None:
        if self._pipeline is not None:
            try:
                from gi.repository import Gst

                self._pipeline.set_state(Gst.State.NULL)
            except Exception:
                pass
            self._pipeline = None
            self._appsink = None

    def _ensure_pipeline_locked(self) -> Any:
        if self._pipeline is not None and self._appsink is not None:
            return self._appsink
        if self._pw_fd is None or self._stream_node_id is None:
            raise RuntimeError("PipeWire stream not initialized")
        import gi

        gi.require_version("Gst", "1.0")
        from gi.repository import Gst

        Gst.init(None)
        dup_fd = os.dup(self._pw_fd)
        desc = (
            f"pipewiresrc fd={dup_fd} path={self._stream_node_id} do-timestamp=true ! "
            "videoconvert ! video/x-raw,format=RGB ! "
            "appsink name=sink max-buffers=1 drop=true sync=false enable-last-sample=true"
        )
        pipe = Gst.parse_launch(desc)
        sink = pipe.get_by_name("sink")
        ret = pipe.set_state(Gst.State.PLAYING)
        if ret == Gst.StateChangeReturn.FAILURE:
            pipe.set_state(Gst.State.NULL)
            raise RuntimeError("Failed to start PipeWire GStreamer capture pipeline")
        self._pipeline = pipe
        self._appsink = sink
        return sink

    def capture_frame(
        self,
        *,
        crop_box: tuple[int, int, int, int] | None = None,
        fmt: str = "jpeg",
        quality: int = 85,
        max_edge: int = 1600,
        black_retries: int = 4,
    ) -> CapturedFrame:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        import gi

        gi.require_version("Gst", "1.0")
        from gi.repository import Gst

        logical_size = (self._stream_width, self._stream_height)
        raw = b""
        w = h = 0
        full_max = 0
        full_mean = 0.0
        with self._session_lock:
            sink = self._ensure_pipeline_locked()
            attempts = max(1, int(black_retries))
            for attempt in range(attempts):
                sample = sink.emit("try-pull-sample", 3 * Gst.SECOND)
                if sample is None:
                    sample = sink.get_property("last-sample")
                if sample is None:
                    if attempt == attempts - 1:
                        raise RuntimeError("No frame available from PipeWire stream")
                    time.sleep(0.1)
                    continue
                caps = sample.get_caps()
                st = caps.get_structure(0)
                w = int(st.get_value("width"))
                h = int(st.get_value("height"))
                buf = sample.get_buffer()
                ok, info = buf.map(Gst.MapFlags.READ)
                if not ok:
                    raise RuntimeError("Failed to map PipeWire frame buffer")
                try:
                    raw = bytes(info.data)
                finally:
                    buf.unmap(info)
                full_max, full_mean = _frame_brightness_stats(raw)
                if full_max > 0 or attempt == attempts - 1:
                    break
                time.sleep(0.12)

        stride = len(raw) // h if h > 0 else w * 3
        fell_back = False
        warning = ""
        effective_crop: tuple[int, int, int, int] | None = None
        if crop_box is not None:
            effective_crop = _scale_crop_box(crop_box, logical_size, (w, h))
            if effective_crop is None:
                fell_back = True
                warning = "Window crop bounds were outside or smaller than the display; returned full monitor capture."

        rgb, out_w, out_h = _crop_and_scale_rgb(raw, w, h, stride, effective_crop, max_edge)
        out_max, out_mean = _frame_brightness_stats(rgb)
        if effective_crop is not None and (out_max == 0 or out_mean < 1.5) and full_max > 0 and full_mean >= 1.5:
            # Cropped region was black/blank while the full PipeWire monitor frame has content.
            rgb, out_w, out_h = _crop_and_scale_rgb(raw, w, h, stride, None, max_edge)
            out_max, out_mean = full_max, full_mean
            fell_back = True
            warning = (
                "Selected window region captured as black (common for Wayland/Electron surfaces "
                "without reliable global coordinates); fell back to full monitor capture."
            )

        is_black = out_max == 0
        if is_black and not warning:
            warning = "Captured PipeWire frame is fully black (screen may be locked, blank, or compositor returned empty buffers)."

        encoded, mime = _encode_rgb(rgb, out_w, out_h, fmt=fmt, quality=quality)
        return CapturedFrame(
            data=encoded,
            mime_type=mime,
            width=out_w,
            height=out_h,
            screen_width=w,
            screen_height=h,
            fell_back_to_fullscreen=fell_back,
            is_black=is_black,
            mean_brightness=round(out_mean, 2),
            warning=warning,
        )

    # --- Input injection helpers ---

    def _rd_notify(self, method: str, args: Any) -> None:
        if not self._session_handle:
            raise RuntimeError("portal_authorization_required")
        import gi

        gi.require_version("Gio", "2.0")
        from gi.repository import Gio

        self._get_conn().call_sync(
            PORTAL_BUS,
            PORTAL_PATH,
            IFACE_RD,
            method,
            args,
            None,
            Gio.DBusCallFlags.NONE,
            5000,
            None,
        )

    def _press_modifiers(self, modifiers: list[str] | None) -> list[int]:
        syms: list[int] = []
        for mod in modifiers or []:
            ks = key_to_keysym(mod)
            if ks is not None:
                self._notify_keysym(ks, 1)
                syms.append(ks)
        return syms

    def _release_modifiers(self, syms: list[int]) -> None:
        for ks in reversed(syms):
            try:
                self._notify_keysym(ks, 0)
            except Exception:
                pass

    def _notify_keysym(self, keysym: int, state: int) -> None:
        from gi.repository import GLib

        assert self._session_handle is not None
        self._rd_notify(
            "NotifyKeyboardKeysym",
            GLib.Variant("(oa{sv}iu)", (self._session_handle, {}, int(keysym), int(state))),
        )
        if state:
            self._held_keysyms.add(int(keysym))
        else:
            self._held_keysyms.discard(int(keysym))

    def _notify_button(self, evdev_btn: int, state: int) -> None:
        from gi.repository import GLib

        assert self._session_handle is not None
        self._rd_notify(
            "NotifyPointerButton",
            GLib.Variant("(oa{sv}iu)", (self._session_handle, {}, int(evdev_btn), int(state))),
        )
        if state:
            self._held_buttons.add(int(evdev_btn))
        else:
            self._held_buttons.discard(int(evdev_btn))

    def move(self, x: float, y: float) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        from gi.repository import GLib

        assert self._session_handle is not None and self._stream_node_id is not None
        fx, fy = max(0.0, float(x)), max(0.0, float(y))
        with self._input_lock:
            self._rd_notify(
                "NotifyPointerMotionAbsolute",
                GLib.Variant("(oa{sv}udd)", (self._session_handle, {}, int(self._stream_node_id), fx, fy)),
            )
            self._pointer_pos = (fx, fy)

    def mouse_down(self, x: float | None = None, y: float | None = None, button: str = "left") -> None:
        if x is not None and y is not None:
            self.move(x, y)
        elif not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        btn = BUTTON_MAP.get(button.lower(), BTN_LEFT)
        with self._input_lock:
            self._notify_button(btn, 1)

    def mouse_up(self, x: float | None = None, y: float | None = None, button: str = "left") -> None:
        if x is not None and y is not None:
            self.move(x, y)
        elif not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        btn = BUTTON_MAP.get(button.lower(), BTN_LEFT)
        with self._input_lock:
            self._notify_button(btn, 0)

    def click(
        self,
        x: float,
        y: float,
        *,
        button: str = "left",
        click_count: int = 1,
        modifiers: list[str] | None = None,
    ) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        btn = BUTTON_MAP.get(button.lower(), BTN_LEFT)
        count = max(1, min(3, int(click_count)))
        with self._input_lock:
            held = self._press_modifiers(modifiers)
            try:
                from gi.repository import GLib

                assert self._session_handle is not None and self._stream_node_id is not None
                fx, fy = max(0.0, float(x)), max(0.0, float(y))
                self._rd_notify(
                    "NotifyPointerMotionAbsolute",
                    GLib.Variant("(oa{sv}udd)", (self._session_handle, {}, int(self._stream_node_id), fx, fy)),
                )
                self._pointer_pos = (fx, fy)
                for idx in range(count):
                    if idx > 0:
                        time.sleep(0.04)
                    self._notify_button(btn, 1)
                    time.sleep(0.02)
                    self._notify_button(btn, 0)
            finally:
                self._release_modifiers(held)

    def drag(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        steps: int = 12,
        duration: float = 0.35,
        modifiers: list[str] | None = None,
    ) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        from gi.repository import GLib

        n_steps = max(1, min(100, int(steps)))
        dur = max(0.01, min(10.0, float(duration)))
        step_sleep = dur / n_steps
        with self._input_lock:
            held = self._press_modifiers(modifiers)
            try:
                assert self._session_handle is not None and self._stream_node_id is not None
                self._rd_notify(
                    "NotifyPointerMotionAbsolute",
                    GLib.Variant("(oa{sv}udd)", (self._session_handle, {}, int(self._stream_node_id), float(x1), float(y1))),
                )
                self._notify_button(BTN_LEFT, 1)
                for i in range(1, n_steps + 1):
                    t = i / n_steps
                    cx = float(x1) + (float(x2) - float(x1)) * t
                    cy = float(y1) + (float(y2) - float(y1)) * t
                    self._rd_notify(
                        "NotifyPointerMotionAbsolute",
                        GLib.Variant("(oa{sv}udd)", (self._session_handle, {}, int(self._stream_node_id), cx, cy)),
                    )
                    self._pointer_pos = (cx, cy)
                    time.sleep(step_sleep)
                self._notify_button(BTN_LEFT, 0)
            finally:
                self._release_modifiers(held)

    def scroll(self, x: float, y: float, *, direction: str = "down", amount: int = 3) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        from gi.repository import GLib

        d = direction.lower()
        amt = max(1, min(100, int(amount)))
        if d == "up":
            axis, steps = AXIS_VERTICAL, -amt
        elif d == "left":
            axis, steps = AXIS_HORIZONTAL, -amt
        elif d == "right":
            axis, steps = AXIS_HORIZONTAL, amt
        else:
            axis, steps = AXIS_VERTICAL, amt
        with self._input_lock:
            assert self._session_handle is not None and self._stream_node_id is not None
            fx, fy = max(0.0, float(x)), max(0.0, float(y))
            self._rd_notify(
                "NotifyPointerMotionAbsolute",
                GLib.Variant("(oa{sv}udd)", (self._session_handle, {}, int(self._stream_node_id), fx, fy)),
            )
            self._pointer_pos = (fx, fy)
            self._rd_notify(
                "NotifyPointerAxisDiscrete",
                GLib.Variant("(oa{sv}ui)", (self._session_handle, {}, int(axis), int(steps))),
            )

    def press_key(self, key: str, *, modifiers: list[str] | None = None) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        combo_mods = list(modifiers or [])
        main_key = key
        if "+" in key and len(key) > 1:
            parts = [p.strip() for p in key.split("+") if p.strip()]
            if parts:
                main_key = parts[-1]
                combo_mods.extend(parts[:-1])
        ks = key_to_keysym(main_key)
        if ks is None:
            raise ValueError(f"unsupported_or_refused_key: {key}")
        with self._input_lock:
            held = self._press_modifiers(combo_mods)
            try:
                self._notify_keysym(ks, 1)
                time.sleep(0.015)
                self._notify_keysym(ks, 0)
            finally:
                self._release_modifiers(held)

    def hold_key(self, keys: list[str]) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        with self._input_lock:
            for k in keys:
                ks = key_to_keysym(k)
                if ks is None:
                    raise ValueError(f"unsupported_or_refused_key: {k}")
                self._notify_keysym(ks, 1)

    def release_key(self, keys: list[str]) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        with self._input_lock:
            for k in keys:
                ks = key_to_keysym(k)
                if ks is not None:
                    self._notify_keysym(ks, 0)

    def type_text(self, text: str) -> None:
        if not self.ensure_session():
            raise RuntimeError("portal_authorization_required")
        with self._input_lock:
            for ch in text:
                if ch == "\r":
                    continue
                ks = key_to_keysym(ch)
                if ks is None:
                    continue
                self._notify_keysym(ks, 1)
                self._notify_keysym(ks, 0)
                time.sleep(0.005)

    def release_all_held(self) -> None:
        if not self._session_handle:
            self._held_keysyms.clear()
            self._held_buttons.clear()
            return
        with self._input_lock:
            for btn in list(self._held_buttons):
                try:
                    self._notify_button(btn, 0)
                except Exception:
                    pass
            for ks in list(self._held_keysyms):
                try:
                    self._notify_keysym(ks, 0)
                except Exception:
                    pass
