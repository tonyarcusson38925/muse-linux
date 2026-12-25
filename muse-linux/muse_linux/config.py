"""XDG paths, persistent configuration, and secret storage."""

from __future__ import annotations

import json
import os
import stat
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


def _xdg(env_name: str, fallback: str) -> Path:
    val = os.environ.get(env_name)
    return Path(val) if val else Path.home() / fallback


def config_dir() -> Path:
    p = _xdg("XDG_CONFIG_HOME", ".config") / "muse-linux"
    p.mkdir(parents=True, exist_ok=True)
    return p


def cache_dir() -> Path:
    p = _xdg("XDG_CACHE_HOME", ".cache") / "muse-linux"
    p.mkdir(parents=True, exist_ok=True)
    return p


def data_dir() -> Path:
    p = _xdg("XDG_DATA_HOME", ".local/share") / "muse-linux"
    p.mkdir(parents=True, exist_ok=True)
    return p


def assets_dir() -> Path:
    p = cache_dir() / "assets"
    p.mkdir(parents=True, exist_ok=True)
    return p


def runtime_socket_path() -> Path:
    base = Path(os.environ.get("XDG_RUNTIME_DIR", f"/tmp/muse-linux-{os.getuid()}"))
    base.mkdir(parents=True, exist_ok=True)
    return base / "muse-linux.sock"


@dataclass
class AppState:
    node_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    display_name: str = field(default_factory=lambda: os.uname().nodename or "Linux Desktop")
    locale: str = "en_US"
    theme: str = "system"
    notifications_enabled: bool = True
    keep_awake: bool = False
    run_on_startup: bool = False
    show_floating_button: bool = False
    show_menu_bar_item: bool = True
    allowed_folders: list[str] = field(default_factory=list)
    blocked_folders: list[str] = field(default_factory=list)
    blocked_apps: list[str] = field(default_factory=list)
    full_disk_access_enabled: bool = False
    cua_permission_policy: str = "ask"
    cua_policies: dict[str, str] = field(default_factory=lambda: {"computer.control": "ask", "system.run": "ask"})
    cua_keep_screen_awake: bool = False
    local_browser_enabled: bool = False
    dictation_auto_send: bool = False
    dictation_streaming: bool = True
    dictation_mute_cues: bool = False
    dictation_input_device: str | None = None
    durable_preferences: dict[str, Any] = field(default_factory=dict)
    durable_caches: dict[str, Any] = field(default_factory=dict)
    selected_vm_name: str | None = None
    portal_restore_token: str | None = None

    @classmethod
    def load(cls, path: Path | None = None) -> "AppState":
        target = path or (config_dir() / "state.json")
        if not target.exists():
            state = cls()
            state.save(target)
            return state
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except Exception:
            return cls()
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in raw.items() if k in known}
        return cls(**filtered)

    def save(self, path: Path | None = None) -> None:
        target = path or (config_dir() / "state.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(target)


class SecretStore:
    """Stores auth tokens in D-Bus Secret Service (secret-tool) with 0600 file fallback."""

    SERVICE_NAME = "com.meta.muse.linux"

    def __init__(
        self,
        fallback_path: Path | None = None,
        *,
        use_keyring: bool = True,
    ) -> None:
        import shutil

        self._path = fallback_path or (config_dir() / "secrets.json")
        self._secret_tool = shutil.which("secret-tool") if use_keyring else None
        self._keyring_usable: bool | None = None if self._secret_tool else False

    @property
    def backend(self) -> str:
        return "secret-service" if self._secret_tool and self._keyring_usable is not False else "file-0600"

    def _run_secret_tool(self, args: list[str], *, input_bytes: bytes | None = None) -> tuple[int, str]:
        import subprocess

        assert self._secret_tool is not None
        try:
            res = subprocess.run(
                [self._secret_tool, *args],
                input=input_bytes,
                capture_output=True,
                timeout=3,
            )
            return res.returncode, res.stdout.decode("utf-8", errors="replace")
        except Exception:
            self._keyring_usable = False
            return -1, ""

    def _read_file(self) -> dict[str, str]:
        if not self._path.exists():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _write_file(self, data: dict[str, str]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".json.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        os.chmod(str(tmp), stat.S_IRUSR | stat.S_IWUSR)
        tmp.replace(self._path)

    def get(self, key: str) -> str | None:
        if self._secret_tool and self._keyring_usable is not False:
            rc, out = self._run_secret_tool(["lookup", "service", self.SERVICE_NAME, "key", key])
            if rc == 0:
                self._keyring_usable = True
                return out.rstrip("\n")
        return self._read_file().get(key)

    def set(self, key: str, value: str) -> None:
        if self._secret_tool and self._keyring_usable is not False:
            rc, _ = self._run_secret_tool(
                ["store", f"--label=Muse ({key})", "service", self.SERVICE_NAME, "key", key],
                input_bytes=value.encode("utf-8"),
            )
            if rc == 0:
                self._keyring_usable = True
                return
            self._keyring_usable = False
        data = self._read_file()
        data[key] = value
        self._write_file(data)

    def delete(self, key: str) -> None:
        if self._secret_tool and self._keyring_usable is not False:
            self._run_secret_tool(["clear", "service", self.SERVICE_NAME, "key", key])
        data = self._read_file()
        if key in data:
            del data[key]
            self._write_file(data)

    def clear(self) -> None:
        for known in (
            "access_token",
            "refresh_token",
            "account_session",
            "owner_id",
            "abra_user_id",
            "expires_at",
            "cookie_header",
            "recovery_secret",
        ):
            self.delete(known)
        if self._path.exists():
            self._path.unlink()
