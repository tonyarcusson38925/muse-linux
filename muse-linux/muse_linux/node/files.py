"""Scoped file access policy and operations matching Muse's allowed/blocked folders."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Iterable


class FileAccessDeniedError(PermissionError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "access_denied",
        path: str = "",
        allowed_folders: list[str] | None = None,
        blocked_folders: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.path = path
        self.allowed_folders = list(allowed_folders or ())
        self.blocked_folders = list(blocked_folders or ())


class FileAccessPolicy:
    def __init__(
        self,
        allowed_folders: Iterable[str] = (),
        blocked_folders: Iterable[str] = (),
    ) -> None:
        self.allowed = [Path(p).expanduser().resolve() for p in allowed_folders if p]
        self.blocked = [Path(p).expanduser().resolve() for p in blocked_folders if p]

    @staticmethod
    def _is_within(target: Path, root: Path) -> bool:
        try:
            target.relative_to(root)
            return True
        except ValueError:
            return False

    def explain(self, path: str | Path) -> tuple[bool, str, str]:
        """Returns (allowed, reason_code, human_readable_message)."""
        resolved = Path(path).expanduser().resolve()
        for b in self.blocked:
            if self._is_within(resolved, b):
                return (
                    False,
                    "blocked_folder",
                    f"Access denied: '{resolved}' is inside blocked folder '{b}'. "
                    "Remove it in Muse Settings → File system access (or edit blocked_folders in "
                    "~/.config/muse-linux/state.json) to allow access.",
                )
        if not self.allowed:
            return (
                False,
                "no_allowed_folders",
                f"Access denied: no allowed folders are configured yet (requested '{resolved}'). "
                "Add a folder or enable Full disk access in Muse Settings → File system access, "
                "or set allowed_folders in ~/.config/muse-linux/state.json.",
            )
        if any(self._is_within(resolved, a) for a in self.allowed):
            return (True, "allowed", "")
        roots = ", ".join(str(a) for a in self.allowed)
        return (
            False,
            "outside_allowed_folders",
            f"Access denied: '{resolved}' is outside your allowed folders ({roots}). "
            "Add it in Muse Settings → File system access or update allowed_folders in "
            "~/.config/muse-linux/state.json.",
        )

    def is_allowed(self, path: str | Path) -> bool:
        allowed, _code, _msg = self.explain(path)
        return allowed

    def check(self, path: str | Path) -> Path:
        resolved = Path(path).expanduser().resolve()
        allowed, code, msg = self.explain(resolved)
        if not allowed:
            raise FileAccessDeniedError(
                msg,
                code=code,
                path=str(resolved),
                allowed_folders=[str(a) for a in self.allowed],
                blocked_folders=[str(b) for b in self.blocked],
            )
        return resolved


class ScopedFileService:
    def __init__(self, policy: FileAccessPolicy) -> None:
        self.policy = policy

    def list_dir(self, path: str) -> list[dict]:
        root = self.policy.check(path)
        entries = []
        for entry in sorted(os.scandir(root), key=lambda e: e.name):
            st = entry.stat(follow_symlinks=False)
            entries.append({
                "name": entry.name,
                "path": str(Path(entry.path)),
                "is_dir": entry.is_dir(follow_symlinks=False),
                "size": st.st_size,
            })
        return entries

    def read_text(self, path: str, max_bytes: int = 2 * 1024 * 1024) -> str:
        target = self.policy.check(path)
        data = target.read_bytes()
        if len(data) > max_bytes:
            raise ValueError(f"File exceeds max_bytes ({len(data)} > {max_bytes})")
        return data.decode("utf-8", errors="replace")

    def write_text(self, path: str, content: str) -> dict:
        target = self.policy.check(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return {"path": str(target), "bytes": len(content.encode("utf-8"))}

    def mkdir(self, path: str) -> dict:
        target = self.policy.check(path)
        target.mkdir(parents=True, exist_ok=True)
        return {"path": str(target)}

    def delete(self, path: str) -> dict:
        target = self.policy.check(path)
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        else:
            target.unlink()
        return {"deleted": str(target)}
