"""Gated shell execution and long-running background job manager (e.g. for driving `agy` CLI)."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_CAPTURE_BYTES = 1024 * 1024  # 1 MiB per stream
MAX_RETURN_BYTES = 65536
MAX_JOBS = 64


def _build_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    local_bin = str(Path.home() / ".local" / "bin")
    path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    if local_bin not in path_parts:
        env["PATH"] = os.pathsep.join([local_bin, *path_parts])
    if extra_env:
        for k, v in extra_env.items():
            env[str(k)] = str(v)
    return env


def _kill_pg(proc: subprocess.Popen[bytes], sig: int) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.send_signal(sig)
        except Exception:
            pass


@dataclass
class _ShellJob:
    job_id: str
    command: str
    cwd: str
    timeout: float
    proc: subprocess.Popen[bytes]
    started_at: float = field(default_factory=time.monotonic)
    ended_at: float | None = None
    state: str = "running"  # "running" | "exited" | "killed" | "timed_out"
    exit_code: int | None = None
    stdout_buf: bytearray = field(default_factory=bytearray)
    stderr_buf: bytearray = field(default_factory=bytearray)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def _duration_ms(self) -> int:
        end = self.ended_at if self.ended_at is not None else time.monotonic()
        return max(0, int(round((end - self.started_at) * 1000)))

    def append_output(self, stream: str, chunk: bytes) -> None:
        if not chunk:
            return
        with self.lock:
            buf = self.stdout_buf if stream == "stdout" else self.stderr_buf
            remaining = MAX_CAPTURE_BYTES - len(buf)
            if remaining <= 0:
                if stream == "stdout":
                    self.stdout_truncated = True
                else:
                    self.stderr_truncated = True
                return
            if len(chunk) > remaining:
                buf.extend(chunk[:remaining])
                if stream == "stdout":
                    self.stdout_truncated = True
                else:
                    self.stderr_truncated = True
            else:
                buf.extend(chunk)

    def refresh_status(self) -> None:
        rc = self.proc.poll()
        with self.lock:
            if rc is not None and self.state == "running":
                self.exit_code = int(rc)
                self.state = "exited"
                if self.ended_at is None:
                    self.ended_at = time.monotonic()
            elif rc is not None and self.exit_code is None:
                self.exit_code = int(rc)
                if self.ended_at is None:
                    self.ended_at = time.monotonic()

    def snapshot(
        self,
        *,
        stdout_offset: int = 0,
        stderr_offset: int = 0,
        max_bytes: int = MAX_RETURN_BYTES,
    ) -> dict[str, Any]:
        self.refresh_status()
        cap = max(1, min(MAX_CAPTURE_BYTES, int(max_bytes)))
        with self.lock:
            so = max(0, min(len(self.stdout_buf), int(stdout_offset)))
            se = max(0, min(len(self.stderr_buf), int(stderr_offset)))
            out_slice = bytes(self.stdout_buf[so : so + cap])
            err_slice = bytes(self.stderr_buf[se : se + cap])
            return {
                "ok": True,
                "job_id": self.job_id,
                "pid": self.proc.pid,
                "command": self.command,
                "cwd": self.cwd,
                "state": self.state,
                "exit_code": self.exit_code,
                "stdout": out_slice.decode("utf-8", errors="replace"),
                "stderr": err_slice.decode("utf-8", errors="replace"),
                "stdout_offset": so + len(out_slice),
                "stderr_offset": se + len(err_slice),
                "stdout_total_bytes": len(self.stdout_buf),
                "stderr_total_bytes": len(self.stderr_buf),
                "stdout_truncated": self.stdout_truncated,
                "stderr_truncated": self.stderr_truncated,
                "duration_ms": self._duration_ms(),
            }


class ShellJobManager:
    """Runs foreground and background shell commands with timeout, polling, and process-group kill."""

    def __init__(self) -> None:
        self._jobs: dict[str, _ShellJob] = {}
        self._lock = threading.Lock()

    def _prune_old_jobs_locked(self) -> None:
        if len(self._jobs) < MAX_JOBS:
            return
        finished = [
            (j.ended_at or 0.0, jid)
            for jid, j in self._jobs.items()
            if j.state != "running"
        ]
        finished.sort()
        while len(self._jobs) >= MAX_JOBS and finished:
            _ts, jid = finished.pop(0)
            self._jobs.pop(jid, None)

    def _start_readers(self, job: _ShellJob) -> tuple[threading.Thread, threading.Thread]:
        def _pump(pipe: Any, stream: str) -> None:
            if pipe is None:
                return
            try:
                while True:
                    chunk = pipe.read(4096)
                    if not chunk:
                        break
                    job.append_output(stream, chunk)
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass

        t_out = threading.Thread(target=_pump, args=(job.proc.stdout, "stdout"), daemon=True)
        t_err = threading.Thread(target=_pump, args=(job.proc.stderr, "stderr"), daemon=True)
        t_out.start()
        t_err.start()
        return t_out, t_err

    def _resolve_cwd(self, cwd: str | None) -> str:
        if not cwd:
            return str(Path.home())
        resolved = Path(cwd).expanduser().resolve()
        if not resolved.exists() or not resolved.is_dir():
            raise ValueError(f"Working directory does not exist or is not a directory: {resolved}")
        return str(resolved)

    def exec(
        self,
        command: str,
        *,
        cwd: str | None = None,
        timeout: float | None = None,
        background: bool = False,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cmd = str(command or "").strip()
        if not cmd:
            return {"ok": False, "error": "missing_arg", "message": "command is required"}
        workdir = self._resolve_cwd(cwd)
        default_timeout = 300.0 if background else 30.0
        max_timeout = 3600.0 if background else 600.0
        eff_timeout = max(0.2, min(max_timeout, float(default_timeout if timeout is None else timeout)))

        proc = subprocess.Popen(
            cmd,
            shell=True,
            cwd=workdir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=_build_env(env),
        )
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        job = _ShellJob(job_id=job_id, command=cmd, cwd=workdir, timeout=eff_timeout, proc=proc)
        t_out, t_err = self._start_readers(job)

        if background:
            with self._lock:
                self._prune_old_jobs_locked()
                self._jobs[job_id] = job

            def _watch() -> None:
                deadline = job.started_at + eff_timeout
                while True:
                    if job.proc.poll() is not None:
                        job.refresh_status()
                        return
                    if time.monotonic() >= deadline:
                        with job.lock:
                            if job.state == "running":
                                job.state = "timed_out"
                                job.ended_at = time.monotonic()
                        _kill_pg(job.proc, signal.SIGTERM)
                        try:
                            job.proc.wait(timeout=1.5)
                        except subprocess.TimeoutExpired:
                            _kill_pg(job.proc, signal.SIGKILL)
                        job.refresh_status()
                        return
                    time.sleep(0.1)

            threading.Thread(target=_watch, daemon=True, name=f"muse-shell-{job_id}").start()
            return {
                "ok": True,
                "job_id": job_id,
                "pid": proc.pid,
                "state": "running",
                "cwd": workdir,
                "command": cmd,
                "timeout": eff_timeout,
            }

        timed_out = False
        try:
            proc.wait(timeout=eff_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_pg(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                _kill_pg(proc, signal.SIGKILL)
                proc.wait(timeout=1.5)
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        job.ended_at = time.monotonic()
        rc = proc.returncode
        with job.lock:
            job.exit_code = rc
            job.state = "timed_out" if timed_out else "exited"
            stdout = bytes(job.stdout_buf[:MAX_RETURN_BYTES]).decode("utf-8", errors="replace")
            stderr = bytes(job.stderr_buf[:MAX_RETURN_BYTES]).decode("utf-8", errors="replace")
            out_trunc = job.stdout_truncated or len(job.stdout_buf) > MAX_RETURN_BYTES
            err_trunc = job.stderr_truncated or len(job.stderr_buf) > MAX_RETURN_BYTES

        if timed_out:
            return {
                "ok": False,
                "error": "timeout",
                "message": f"Command timed out after {eff_timeout}s",
                "exit_code": rc,
                "timed_out": True,
                "stdout": stdout,
                "stderr": stderr,
                "stdout_truncated": out_trunc,
                "stderr_truncated": err_trunc,
                "duration_ms": job._duration_ms(),
            }
        return {
            "ok": rc == 0,
            "exit_code": rc,
            "timed_out": False,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_truncated": out_trunc,
            "stderr_truncated": err_trunc,
            "duration_ms": job._duration_ms(),
        }

    def poll(
        self,
        job_id: str,
        *,
        stdout_offset: int = 0,
        stderr_offset: int = 0,
        max_bytes: int = MAX_RETURN_BYTES,
    ) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(str(job_id))
        if job is None:
            return {"ok": False, "error": "job_not_found", "message": f"Unknown shell job: {job_id}"}
        return job.snapshot(stdout_offset=stdout_offset, stderr_offset=stderr_offset, max_bytes=max_bytes)

    def kill(self, job_id: str, *, sig: str = "TERM") -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(str(job_id))
        if job is None:
            return {"ok": False, "error": "job_not_found", "message": f"Unknown shell job: {job_id}"}
        sig_name = str(sig or "TERM").upper()
        sig_num = signal.SIGKILL if sig_name in ("KILL", "SIGKILL", "9") else signal.SIGTERM
        with job.lock:
            if job.state == "running":
                job.state = "killed"
                job.ended_at = time.monotonic()
        _kill_pg(job.proc, sig_num)
        try:
            job.proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            if sig_num != signal.SIGKILL:
                _kill_pg(job.proc, signal.SIGKILL)
        snap = job.snapshot()
        snap["signal"] = "KILL" if sig_num == signal.SIGKILL else "TERM"
        return snap

    def list_jobs(self) -> dict[str, Any]:
        with self._lock:
            jobs = list(self._jobs.values())
        items = []
        for j in jobs:
            j.refresh_status()
            items.append({
                "job_id": j.job_id,
                "pid": j.proc.pid,
                "command": j.command,
                "cwd": j.cwd,
                "state": j.state,
                "exit_code": j.exit_code,
                "duration_ms": j._duration_ms(),
            })
        return {"ok": True, "jobs": items}

    def shutdown(self) -> None:
        with self._lock:
            running = [j for j in self._jobs.values() if j.state == "running"]
        for j in running:
            try:
                _kill_pg(j.proc, signal.SIGTERM)
            except Exception:
                pass
