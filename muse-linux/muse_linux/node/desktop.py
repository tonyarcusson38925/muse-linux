"""Linux desktop automation backend (Wayland/X11 tools with safe fallbacks)."""

from __future__ import annotations

import base64
import mimetypes
import shutil
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

MAX_CLIPBOARD_FILE_BYTES = 10 * 1024 * 1024


class LinuxDesktop:
    """Thin wrapper around standard Linux desktop utilities."""

    def open_url(self, target: str) -> bool:
        opener = shutil.which("xdg-open")
        if not opener:
            return False
        try:
            subprocess.Popen(
                [opener, target],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
        except OSError:
            return False

    def notify(self, title: str, body: str) -> bool:
        notify_send = shutil.which("notify-send")
        if notify_send:
            try:
                subprocess.run([notify_send, title, body], check=False, timeout=5)
                return True
            except Exception:
                return False
        return False

    def clipboard_write(self, text: str) -> bool:
        wl_copy = shutil.which("wl-copy")
        if wl_copy:
            try:
                subprocess.run([wl_copy], input=text.encode("utf-8"), check=True, timeout=5)
                return True
            except Exception:
                return False
        xclip = shutil.which("xclip")
        if xclip:
            try:
                subprocess.run([xclip, "-selection", "clipboard"], input=text.encode("utf-8"), check=True, timeout=5)
                return True
            except Exception:
                return False
        return False

    def clipboard_read(self) -> str:
        wl_paste = shutil.which("wl-paste")
        if wl_paste:
            try:
                res = subprocess.run([wl_paste, "--no-newline"], capture_output=True, check=True, timeout=5)
                return res.stdout.decode("utf-8", errors="replace")
            except Exception:
                return ""
        xclip = shutil.which("xclip")
        if xclip:
            try:
                res = subprocess.run([xclip, "-o", "-selection", "clipboard"], capture_output=True, check=True, timeout=5)
                return res.stdout.decode("utf-8", errors="replace")
            except Exception:
                return ""
        return ""

    def clipboard_read_files(self) -> list[dict[str, str]]:
        """Reads files or images from the Wayland clipboard in Muse's bridge schema."""
        wl_paste = shutil.which("wl-paste")
        if not wl_paste:
            return []
        try:
            types_res = subprocess.run([wl_paste, "--list-types"], capture_output=True, check=True, timeout=5)
            offered = {line.strip() for line in types_res.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()}
        except Exception:
            return []

        files: list[dict[str, str]] = []
        if "text/uri-list" in offered:
            try:
                res = subprocess.run([wl_paste, "--type", "text/uri-list"], capture_output=True, check=True, timeout=5)
                for line in res.stdout.decode("utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parsed = urllib.parse.urlparse(line)
                    if parsed.scheme != "file":
                        continue
                    p = Path(urllib.parse.unquote(parsed.path))
                    if not p.is_file() or p.stat().st_size > MAX_CLIPBOARD_FILE_BYTES:
                        continue
                    mime, _ = mimetypes.guess_type(p.name)
                    files.append({
                        "filename": p.name,
                        "mimeType": mime or "application/octet-stream",
                        "dataBase64": base64.b64encode(p.read_bytes()).decode("ascii"),
                    })
                if files:
                    return files
            except Exception:
                pass

        for img_mime, ext in (("image/png", "png"), ("image/jpeg", "jpg")):
            if img_mime in offered:
                try:
                    res = subprocess.run([wl_paste, "--type", img_mime], capture_output=True, check=True, timeout=5)
                    raw = res.stdout
                    if 0 < len(raw) <= MAX_CLIPBOARD_FILE_BYTES:
                        return [{
                            "filename": f"clipboard.{ext}",
                            "mimeType": img_mime,
                            "dataBase64": base64.b64encode(raw).decode("ascii"),
                        }]
                except Exception:
                    pass
        return files

    def screenshot(self) -> bytes | None:
        grim = shutil.which("grim")
        if not grim:
            return None
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
            tmp_path = Path(tf.name)
        try:
            subprocess.run([grim, str(tmp_path)], check=True, timeout=10)
            return tmp_path.read_bytes()
        except Exception:
            return None
        finally:
            tmp_path.unlink(missing_ok=True)

    def which(self, program: str) -> str | None:
        return shutil.which(program)

    def type_text(self, text: str) -> bool:
        wtype = shutil.which("wtype")
        if wtype:
            try:
                subprocess.run([wtype, text], check=True, timeout=10)
                return True
            except Exception:
                return False
        return False

    def list_audio_inputs(self) -> list[dict[str, str]]:
        """Enumerates PipeWire audio input sources via `wpctl status`."""
        import re

        options: list[dict[str, str]] = [{"uid": "", "name": "System Default"}]
        wpctl = shutil.which("wpctl")
        if not wpctl:
            return options
        try:
            res = subprocess.run([wpctl, "status"], capture_output=True, check=True, timeout=4)
            text = res.stdout.decode("utf-8", errors="replace")
        except Exception:
            return options

        in_audio = False
        in_sources = False
        for raw_line in text.splitlines():
            if raw_line.startswith("Audio"):
                in_audio = True
                in_sources = False
                continue
            if raw_line.startswith("Video") or raw_line.startswith("Settings"):
                if in_audio:
                    break
            if not in_audio:
                continue
            if "Sources:" in raw_line:
                in_sources = True
                continue
            if in_sources and ("Filters:" in raw_line or "Streams:" in raw_line or "Sinks:" in raw_line):
                in_sources = False
                continue
            if in_sources:
                m = re.search(r"(\d+)\.\s+(.+?)(?:\s+\[vol:[^\]]*\])?\s*$", raw_line)
                if m:
                    options.append({"uid": m.group(1), "name": m.group(2).strip()})
        return options

    def set_autostart(self, enabled: bool, desktop_src: Path | None = None) -> bool:
        """Installs or removes the XDG autostart `.desktop` entry."""
        import os

        xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        autostart_dir = xdg_cfg / "autostart"
        target = autostart_dir / "com.meta.muse.linux.desktop"
        if not enabled:
            try:
                target.unlink(missing_ok=True)
                return True
            except OSError:
                return False
        src = desktop_src or (Path.home() / ".local/share/applications/com.meta.muse.linux.desktop")
        if not src.is_file():
            return False
        try:
            autostart_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            return True
        except OSError:
            return False
