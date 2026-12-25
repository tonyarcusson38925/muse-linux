"""AT-SPI2 window/element observer, XWayland & /proc GUI app fallback, and .desktop launcher."""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("muse_linux.a11y")

DEFAULT_BLOCKED_APPS = frozenset({
    "muse-linux",
    "muse",
    "com.meta.muse.linux",
    "keepassxc",
    "1password",
    "bitwarden",
})

_ACTIONABLE_ROLES = frozenset({
    "push button",
    "toggle button",
    "check box",
    "radio button",
    "combo box",
    "entry",
    "password text",
    "text",
    "link",
    "menu",
    "menu item",
    "check menu item",
    "radio menu item",
    "page tab",
    "list item",
    "table cell",
    "tree item",
    "slider",
    "spin button",
    "button",
})

_SKIP_AT_SPI_APPS = frozenset({
    "gnome-shell",
    "ibus-extension-gtk3",
    "xdg-desktop-portal-gtk",
    "xdg-desktop-portal-gnome",
    "mutter-x11-frames",
})

_SKIP_PROC_MARKERS = (
    "--type=",
    "crashpad",
    "zygote",
    "language_server",
    "--import=",
    "sidecar_sdk",
    "xdg-desktop-portal",
    "ibus-",
    "gnome-shell",
    "gsd-",
    "dbus-",
    "pipewire",
    "wireplumber",
    "oo7-daemon",
    "gcr-",
    "evolution-",
    "goa-",
    "gvfs",
    "at-spi",
    "systemd",
    "tracker-",
    "localsearch",
)


@dataclass
class WindowInfo:
    app: str
    pid: int
    window_id: str
    title: str
    x: int
    y: int
    width: int
    height: int
    is_foreground: bool = False
    source: str = "atspi"  # "atspi" | "x11" | "proc_wayland" | "desktop"

    def to_dict(self) -> dict[str, Any]:
        return {
            "app": self.app,
            "pid": self.pid,
            "window_id": self.window_id,
            "title": self.title,
            "x": self.x,
            "y": self.y,
            "width": self.width,
            "height": self.height,
            "is_foreground": self.is_foreground,
            "source": self.source,
        }


@dataclass
class ObservedElement:
    number: int
    id: str
    parent_id: str
    role: str
    label: str
    value: str
    states: list[str]
    frame: list[int]  # [left, top, right, bottom] normalized 0..1000 within window
    abs_center: tuple[float, float]
    _accessible: Any = field(default=None, repr=False)

    def format_line(self) -> str:
        parts = [str(self.number), self.role]
        if self.label:
            parts.append(repr(self.label))
        if self.value:
            parts.append(f"value={self.value!r}")
        if self.states:
            parts.append("[" + ", ".join(self.states) + "]")
        return " ".join(parts)

    def to_tree_node(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "parent_id": self.parent_id,
            "element_number": self.number,
            "role": self.role,
            "label": self.label,
            "value": self.value,
            "states": list(self.states),
            "frame": list(self.frame),
        }


def _is_blocked(app_name: str, blocked_apps: set[str] | frozenset[str] | None = None) -> bool:
    low = (app_name or "").strip().lower()
    if not low:
        return False
    combined = set(DEFAULT_BLOCKED_APPS)
    if blocked_apps:
        combined.update(b.strip().lower() for b in blocked_apps if b and b.strip())
    for rule in combined:
        stem = Path(rule).stem.lower()
        if rule == low or stem == low or (len(stem) >= 4 and stem in low):
            return True
    return False


def _norm_frame(
    ex: int, ey: int, ew: int, eh: int, win: WindowInfo
) -> tuple[list[int], tuple[float, float]]:
    w = max(1, win.width)
    h = max(1, win.height)
    left = int(round((ex - win.x) * 1000.0 / w))
    top = int(round((ey - win.y) * 1000.0 / h))
    right = int(round((ex + ew - win.x) * 1000.0 / w))
    bottom = int(round((ey + eh - win.y) * 1000.0 / h))
    left = max(0, min(1000, left))
    top = max(0, min(1000, top))
    right = max(left, min(1000, right))
    bottom = max(top, min(1000, bottom))
    cx = float(ex) + ew / 2.0
    cy = float(ey) + eh / 2.0
    return [left, top, right, bottom], (cx, cy)


def _desktop_fallback(screen_size: tuple[int, int]) -> WindowInfo:
    sw, sh = max(1, int(screen_size[0])), max(1, int(screen_size[1]))
    return WindowInfo(
        app="Desktop",
        pid=0,
        window_id="desktop:0",
        title="Desktop",
        x=0,
        y=0,
        width=sw,
        height=sh,
        is_foreground=True,
        source="desktop",
    )


def _read_proc_cmdline(pid: int) -> str:
    if pid <= 0:
        return ""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _read_proc_exe_token(cmd: str) -> str:
    if not cmd:
        return ""
    first = cmd.split()[0].strip("\"'")
    return Path(first).name.lower()


def _friendly_app_name(atspi_name: str, pid: int, desktop_index: dict[str, str]) -> str:
    cmd = _read_proc_cmdline(pid)
    low_cmd = cmd.lower()
    if "steamwebhelper" in low_cmd:
        return "Steam"
    exe_name = _read_proc_exe_token(cmd)
    if exe_name in desktop_index:
        return desktop_index[exe_name]
    if atspi_name.lower() in desktop_index:
        return desktop_index[atspi_name.lower()]
    if atspi_name.lower() in ("chromium", "chrome") and "antigravity" in low_cmd:
        return "Antigravity"
    return atspi_name


def _build_desktop_exec_index(apps: list[dict[str, str]]) -> dict[str, str]:
    """Maps executable basename / desktop_id (lowercase) -> display Name."""
    idx: dict[str, str] = {}
    for app in apps:
        name = app.get("name") or ""
        did = (app.get("desktop_id") or "").lower()
        exe_field = (app.get("exec") or "").strip()
        if not name:
            continue
        if did:
            idx[did] = name
        if exe_field:
            # Handle `env VAR=val /path/to/bin %U`
            toks = [t for t in exe_field.split() if t and not t.startswith("%") and "=" not in t]
            if toks and toks[0] == "env":
                toks = toks[1:]
            if toks:
                base = Path(toks[0].strip("\"'")).name.lower()
                if base and base not in ("sh", "bash", "python", "python3", "flatpak", "xdg-open"):
                    idx.setdefault(base, name)
    return idx


def _parse_xprop_windows(screen_size: tuple[int, int]) -> list[WindowInfo]:
    """Best-effort XWayland window enumeration via `xprop` (empty if no X11 windows)."""
    xprop = shutil.which("xprop")
    if not xprop:
        return []
    try:
        root = subprocess.run(
            [xprop, "-root", "_NET_CLIENT_LIST", "_NET_ACTIVE_WINDOW"],
            capture_output=True,
            timeout=1.5,
            check=False,
        )
        if root.returncode != 0:
            return []
        text = root.stdout.decode("utf-8", errors="replace")
    except Exception:
        return []

    active_wid = ""
    client_wids: list[str] = []
    for line in text.splitlines():
        if line.startswith("_NET_ACTIVE_WINDOW"):
            m = re.search(r"0x[0-9a-fA-F]+", line)
            if m and m.group(0) != "0x0":
                active_wid = m.group(0).lower()
        elif line.startswith("_NET_CLIENT_LIST"):
            client_wids = [w.lower() for w in re.findall(r"0x[0-9a-fA-F]+", line) if w != "0x0"]

    sw, sh = max(1, int(screen_size[0])), max(1, int(screen_size[1]))
    results: list[WindowInfo] = []
    for wid in client_wids[:50]:
        try:
            info = subprocess.run(
                [xprop, "-id", wid, "_NET_WM_PID", "WM_CLASS", "_NET_WM_NAME", "WM_NAME"],
                capture_output=True,
                timeout=1.0,
                check=False,
            )
            if info.returncode != 0:
                continue
            out = info.stdout.decode("utf-8", errors="replace")
        except Exception:
            continue
        pid = 0
        title = ""
        app = ""
        for line in out.splitlines():
            if line.startswith("_NET_WM_PID"):
                m = re.search(r"(\d+)", line)
                if m:
                    pid = int(m.group(1))
            elif line.startswith("_NET_WM_NAME") and not title:
                m = re.search(r'=\s*"(.*)"\s*$', line)
                if m:
                    title = m.group(1)
            elif line.startswith("WM_NAME") and not title:
                m = re.search(r'=\s*"(.*)"\s*$', line)
                if m:
                    title = m.group(1)
            elif line.startswith("WM_CLASS"):
                quoted = re.findall(r'"([^"]+)"', line)
                if quoted:
                    app = quoted[-1]
        if not app and not title:
            continue
        results.append(WindowInfo(
            app=app or title,
            pid=pid,
            window_id=f"x11:{wid}",
            title=title or app,
            x=0,
            y=0,
            width=sw,
            height=sh,
            is_foreground=(wid == active_wid),
            source="x11",
        ))
    return results


def _discover_wayland_gui_processes(
    *,
    desktop_index: dict[str, str],
    seen_pids: set[int],
    seen_apps: set[str],
    blocked_apps: set[str],
    screen_size: tuple[int, int],
    proc_root: Path = Path("/proc"),
) -> list[WindowInfo]:
    """Discovers running Electron/Chromium/native Wayland GUI apps missing from AT-SPI2.

    Matches `/proc/<pid>` main executables against installed `.desktop` entries so apps
    whose `/proc/<pid>/environ` omits `WAYLAND_DISPLAY` (e.g., Antigravity, Bilibili)
    are still discovered reliably without spawning child helpers.
    """
    sw, sh = max(1, int(screen_size[0])), max(1, int(screen_size[1]))
    found: list[WindowInfo] = []
    if not proc_root.is_dir():
        return found
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in seen_pids or pid == os.getpid():
            continue
        try:
            cmd_bytes = (entry / "cmdline").read_bytes()
            if not cmd_bytes:
                continue
            cmd = cmd_bytes.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            low_cmd = cmd.lower()
            if any(m in low_cmd for m in _SKIP_PROC_MARKERS):
                continue
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            exe_token = _read_proc_exe_token(cmd)
        except OSError:
            continue

        display_name = desktop_index.get(exe_token) or desktop_index.get(comm.lower())
        if not display_name:
            # Also match `electron /path/to/app` or known Electron binary names
            if "antigravity" in exe_token or "antigravity" in comm.lower():
                display_name = "Antigravity"
            elif exe_token == "wechatappex":
                continue
            else:
                continue

        if _is_blocked(display_name, blocked_apps) or _is_blocked(exe_token, blocked_apps) or _is_blocked(cmd, blocked_apps):
            continue
        if display_name.lower() in seen_apps:
            continue
        seen_apps.add(display_name.lower())
        seen_pids.add(pid)
        found.append(WindowInfo(
            app=display_name,
            pid=pid,
            window_id=f"proc:{pid}",
            title=display_name,
            x=0,
            y=0,
            width=sw,
            height=sh,
            is_foreground=False,
            source="proc_wayland",
        ))
    return found


class LinuxAccessibilityObserver:
    """Enumerates windows (AT-SPI2 + XWayland + /proc Wayland apps), observes controls, and launches apps."""

    def __init__(self) -> None:
        self._window_refs: dict[str, Any] = {}

    def _get_atspi(self) -> Any:
        try:
            import gi

            gi.require_version("Atspi", "2.0")
            from gi.repository import Atspi

            return Atspi
        except Exception as exc:
            log.debug("AT-SPI2 unavailable: %s", exc)
            return None

    def list_windows(
        self,
        *,
        app_filter: str | None = None,
        blocked_apps: list[str] | set[str] | None = None,
        screen_size: tuple[int, int] = (1920, 1080),
        include_proc_fallback: bool = True,
    ) -> list[WindowInfo]:
        sw, sh = max(1, int(screen_size[0])), max(1, int(screen_size[1]))
        windows: list[WindowInfo] = []
        blocked_set = set(blocked_apps or ())
        filt = (app_filter or "").strip().lower()
        apps = self.list_apps(blocked_apps=blocked_set)
        desktop_index = _build_desktop_exec_index(apps)
        seen_pids: set[int] = set()
        seen_apps: set[str] = set()

        Atspi = self._get_atspi()
        if Atspi is not None:
            try:
                desktop = Atspi.get_desktop(0)
                if desktop is not None:
                    app_count = desktop.get_child_count()
                    for ai in range(app_count):
                        app = desktop.get_child_at_index(ai)
                        if app is None:
                            continue
                        try:
                            raw_app_name = (app.get_name() or "").strip()
                            if not raw_app_name or raw_app_name.lower() in _SKIP_AT_SPI_APPS:
                                continue
                            pid = int(app.get_process_id() or 0)
                            if pid == os.getpid():
                                continue
                            app_name = _friendly_app_name(raw_app_name, pid, desktop_index)
                            if _is_blocked(raw_app_name, blocked_set) or _is_blocked(app_name, blocked_set):
                                continue
                            win_count = app.get_child_count()
                            for wi in range(win_count):
                                win_acc = app.get_child_at_index(wi)
                                if win_acc is None:
                                    continue
                                role = (win_acc.get_role_name() or "").lower()
                                if role not in ("frame", "dialog", "window", "alert"):
                                    continue
                                states = win_acc.get_state_set()
                                if states is not None:
                                    showing = states.contains(Atspi.StateType.SHOWING)
                                    visible = states.contains(Atspi.StateType.VISIBLE)
                                    if not showing and not visible:
                                        continue
                                raw_title = (win_acc.get_name() or "").strip()
                                is_fg = bool(states and (
                                    states.contains(Atspi.StateType.ACTIVE)
                                    or states.contains(Atspi.StateType.FOCUSED)
                                ))
                                x, y, w, h = 0, 0, sw, sh
                                try:
                                    comp = win_acc.get_component_iface()
                                    if comp is not None:
                                        rect = comp.get_extents(Atspi.CoordType.SCREEN)
                                        if rect.width > 0 and rect.height > 0:
                                            rx, ry, rw, rh = int(rect.x), int(rect.y), int(rect.width), int(rect.height)
                                            # Discard off-screen/degenerate coordinates instead of clamping to 1px strips
                                            if 0 <= rx < sw and 0 <= ry < sh and rw >= 50 and rh >= 50:
                                                x, y = rx, ry
                                                w = min(sw - x, rw)
                                                h = min(sh - y, rh)
                                            elif rw >= 50 and rh >= 50:
                                                x, y, w, h = 0, 0, min(sw, rw), min(sh, rh)
                                except Exception:
                                    pass
                                # Skip untitled popup/tooltip frames (e.g. steamwebhelper Chromium helper windows)
                                if role == "frame" and not raw_title and (w < 400 or h < 300):
                                    continue
                                if role == "frame" and not raw_title and raw_app_name.lower() == "chromium":
                                    continue
                                title = raw_title or app_name
                                wid = f"{pid}:{ai}:{wi}"
                                self._window_refs[wid] = win_acc
                                seen_pids.add(pid)
                                seen_apps.add(app_name.lower())
                                if filt and filt not in app_name.lower() and filt not in title.lower():
                                    continue
                                windows.append(WindowInfo(
                                    app=app_name,
                                    pid=pid,
                                    window_id=wid,
                                    title=title,
                                    x=x,
                                    y=y,
                                    width=w,
                                    height=h,
                                    is_foreground=is_fg,
                                    source="atspi",
                                ))
                        except Exception:
                            continue
            except Exception as exc:
                log.debug("AT-SPI2 enumeration error: %s", exc)

        # Supplement with XWayland windows if present (gives true _NET_ACTIVE_WINDOW foreground state!)
        for xwin in _parse_xprop_windows((sw, sh)):
            if _is_blocked(xwin.app, blocked_set):
                continue
            if xwin.pid and xwin.pid in seen_pids:
                if xwin.is_foreground:
                    for existing in windows:
                        if existing.pid == xwin.pid:
                            existing.is_foreground = True
                continue
            seen_pids.add(xwin.pid)
            seen_apps.add(xwin.app.lower())
            if filt and filt not in xwin.app.lower() and filt not in xwin.title.lower():
                continue
            windows.append(xwin)

        # Supplement with native Wayland Electron/GUI processes absent from AT-SPI2 (e.g. Antigravity, Bilibili)
        if include_proc_fallback:
            for pwin in _discover_wayland_gui_processes(
                desktop_index=desktop_index,
                seen_pids=seen_pids,
                seen_apps=seen_apps,
                blocked_apps=blocked_set,
                screen_size=(sw, sh),
            ):
                if filt and filt not in pwin.app.lower() and filt not in pwin.title.lower():
                    continue
                windows.append(pwin)

        if not windows and (not filt or filt in "desktop"):
            windows.append(_desktop_fallback(screen_size))
        windows.sort(key=lambda w: (not w.is_foreground, w.source != "atspi", w.app.lower()))
        return windows

    def list_apps(self, *, blocked_apps: list[str] | set[str] | None = None) -> list[dict[str, str]]:
        blocked_set = set(blocked_apps or ())
        seen: dict[str, dict[str, str]] = {}
        search_dirs = [
            Path.home() / ".local/share/applications",
            Path("/usr/share/applications"),
        ]
        for d in search_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.desktop")):
                desktop_id = p.stem
                name = desktop_id
                exec_cmd = ""
                no_display = False
                is_app = False
                try:
                    in_entry = False
                    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                        s = line.strip()
                        if s.startswith("["):
                            in_entry = (s == "[Desktop Entry]")
                            continue
                        if not in_entry or "=" not in s:
                            continue
                        k, v = s.split("=", 1)
                        if k == "Type" and v == "Application":
                            is_app = True
                        elif k == "NoDisplay" and v.lower() == "true":
                            no_display = True
                        elif k == "Name" and name == desktop_id:
                            name = v.strip()
                        elif k == "Exec" and not exec_cmd:
                            exec_cmd = v.strip()
                except OSError:
                    continue
                if not is_app or no_display:
                    continue
                if _is_blocked(name, blocked_set) or _is_blocked(desktop_id, blocked_set):
                    continue
                key = name.lower()
                if key not in seen:
                    seen[key] = {"name": name, "desktop_id": desktop_id, "exec": exec_cmd}
        return sorted(seen.values(), key=lambda x: x["name"].lower())

    def open_app(
        self,
        app_name: str,
        *,
        url: str | None = None,
        blocked_apps: list[str] | set[str] | None = None,
    ) -> dict[str, Any]:
        if _is_blocked(app_name, set(blocked_apps or ())):
            return {"ok": False, "error": "app_blocked", "message": f"{app_name} is blocked"}

        if url and url.startswith(("https://", "http://")):
            opener = shutil.which("xdg-open")
            if opener:
                subprocess.Popen([opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return {"ok": True, "launched": url, "method": "xdg-open"}

        low = app_name.strip().lower()
        apps = self.list_apps(blocked_apps=blocked_apps)
        match = next(
            (a for a in apps if a["desktop_id"].lower() == low or a["name"].lower() == low),
            None,
        )
        if match is None:
            match = next(
                (a for a in apps if low in a["name"].lower() or low in a["desktop_id"].lower()),
                None,
            )
        gtk_launch = shutil.which("gtk-launch")
        if match is not None and gtk_launch:
            subprocess.Popen(
                [gtk_launch, match["desktop_id"]],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return {"ok": True, "launched": match["name"], "desktop_id": match["desktop_id"], "method": "gtk-launch"}

        exe = shutil.which(app_name)
        if exe:
            subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return {"ok": True, "launched": exe, "method": "exec"}

        return {"ok": False, "error": "app_not_found", "message": f"Could not find application {app_name!r}"}

    def activate_window(self, window: WindowInfo) -> bool:
        acc = self._window_refs.get(window.window_id)
        if acc is None:
            return True
        try:
            comp = acc.get_component_iface()
            if comp is not None:
                comp.grab_focus()
        except Exception:
            pass
        return True

    def observe_window(
        self,
        window: WindowInfo,
        *,
        max_elements: int = 150,
        max_depth: int = 8,
    ) -> tuple[list[ObservedElement], list[str], list[dict[str, Any]]]:
        acc = self._window_refs.get(window.window_id)
        Atspi = self._get_atspi()
        if acc is None or Atspi is None:
            return [], [], []

        elements: list[ObservedElement] = []
        tree_nodes: list[dict[str, Any]] = []
        counter = 0

        def _walk(node: Any, parent_id: str, depth: int) -> None:
            nonlocal counter
            if node is None or depth > max_depth or len(elements) >= max_elements:
                return
            try:
                state_set = node.get_state_set()
                if state_set is not None and not state_set.contains(Atspi.StateType.SHOWING):
                    return
                role = (node.get_role_name() or "").strip().lower()
                label = (node.get_name() or "").strip()
                value = ""
                if role != "password text":
                    try:
                        txt_iface = node.get_text_iface()
                        if txt_iface is not None:
                            cnt = int(txt_iface.get_character_count() or 0)
                            if 0 < cnt <= 200:
                                value = txt_iface.get_text(0, cnt) or ""
                    except Exception:
                        pass
                states: list[str] = []
                if state_set is not None:
                    for st_enum, st_name in (
                        (Atspi.StateType.FOCUSED, "focused"),
                        (Atspi.StateType.SELECTED, "selected"),
                        (Atspi.StateType.CHECKED, "checked"),
                        (Atspi.StateType.EXPANDED, "expanded"),
                        (Atspi.StateType.ENABLED, "enabled"),
                    ):
                        if state_set.contains(st_enum) and st_name != "enabled":
                            states.append(st_name)
                    if not state_set.contains(Atspi.StateType.ENABLED):
                        states.append("disabled")

                ex = ey = ew = eh = 0
                try:
                    comp = node.get_component_iface()
                    if comp is not None:
                        rect = comp.get_extents(Atspi.CoordType.SCREEN)
                        ex, ey, ew, eh = int(rect.x), int(rect.y), int(rect.width), int(rect.height)
                except Exception:
                    pass

                nid = f"n{counter}"
                counter += 1
                is_actionable = role in _ACTIONABLE_ROLES and ew > 0 and eh > 0 and (label or value or role in ("entry", "password text"))
                if is_actionable:
                    frame, center = _norm_frame(ex, ey, ew, eh, window)
                    el = ObservedElement(
                        number=len(elements) + 1,
                        id=nid,
                        parent_id=parent_id,
                        role=role,
                        label=label[:120],
                        value=value[:120],
                        states=states,
                        frame=frame,
                        abs_center=center,
                        _accessible=node,
                    )
                    elements.append(el)
                    tree_nodes.append(el.to_tree_node())

                child_count = min(int(node.get_child_count() or 0), 80)
                for i in range(child_count):
                    if len(elements) >= max_elements:
                        break
                    _walk(node.get_child_at_index(i), nid, depth + 1)
            except Exception:
                return

        try:
            _walk(acc, "", 0)
        except Exception as exc:
            log.debug("AT-SPI2 observe error on %s: %s", window.window_id, exc)

        lines = [el.format_line() for el in elements]
        return elements, lines, tree_nodes
