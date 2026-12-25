"""Single-instance Unix domain socket IPC and hatch:// deep-link router."""

from __future__ import annotations

import json
import os
import socket
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .config import runtime_socket_path


@dataclass(frozen=True)
class DeepLinkAction:
    kind: str  # "focus" | "oauth_callback" | "window" | "ignored"
    uri: str
    params: dict[str, str]


def parse_deep_link(uri: str) -> DeepLinkAction:
    raw = uri.strip()
    if not raw:
        return DeepLinkAction("ignored", raw, {})
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme == "hatch":
        path = f"/{parsed.netloc}{parsed.path}".strip("/")
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items() if v}
        if not path:
            return DeepLinkAction("focus", raw, qs)
        if path == "connectors/oauth-callback":
            return DeepLinkAction("oauth_callback", raw, qs)
        if path.startswith("frl_login"):
            return DeepLinkAction("oauth_callback", raw, qs)
        return DeepLinkAction("ignored", raw, qs)
    if scheme == "endo-window":
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items() if v}
        return DeepLinkAction("window", raw, qs)
    return DeepLinkAction("ignored", raw, {})


def send_ipc_uri(uri: str, socket_path: Path | None = None) -> bool:
    sock_path = socket_path or runtime_socket_path()
    if not sock_path.exists():
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            s.connect(str(sock_path))
            s.sendall(json.dumps({"uri": uri}).encode("utf-8") + b"\n")
        return True
    except OSError:
        return False


class IpcServer:
    def __init__(self, on_uri: Callable[[DeepLinkAction], None], socket_path: Path | None = None) -> None:
        self._path = socket_path or runtime_socket_path()
        self._on_uri = on_uri
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    def start(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if self._path.exists():
            self._path.unlink()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(self._path))
        os.chmod(str(self._path), 0o600)
        s.listen(8)
        s.settimeout(0.5)
        self._sock = s
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                data = conn.recv(8192).decode("utf-8", errors="replace").strip()
                if data:
                    msg = json.loads(data)
                    uri = msg.get("uri", "")
                    if isinstance(uri, str):
                        self._on_uri(parse_deep_link(uri))
            except Exception:
                pass
            finally:
                conn.close()

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._path.exists():
            try:
                self._path.unlink()
            except OSError:
                pass
