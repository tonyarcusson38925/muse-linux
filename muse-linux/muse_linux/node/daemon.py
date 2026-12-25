"""Desktop Node capability registry, live Noise RPC loop, and Computer Use dispatcher."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import signal
import subprocess
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from .a11y import LinuxAccessibilityObserver, ObservedElement, WindowInfo
from .desktop import LinuxDesktop
from .files import FileAccessDeniedError, FileAccessPolicy, ScopedFileService
from .shell import ShellJobManager
from .wayland_portal import WaylandRemoteDesktopPortal

log = logging.getLogger("muse_linux.node")

_ACTION_ALIASES: dict[str, dict[str, Any]] = {
    "left_click": {"action": "click", "button": "left"},
    "right_click": {"action": "click", "button": "right"},
    "middle_click": {"action": "click", "button": "center"},
    "double_click": {"action": "click", "click_count": 2},
    "triple_click": {"action": "click", "click_count": 3},
    "mouse_move": {"action": "move"},
    "left_click_drag": {"action": "drag"},
    "menu_click": {"action": "click"},
    "click_menu": {"action": "click"},
    "select_menu": {"action": "click"},
}

_DISCOVERY_ACTIONS = frozenset({"list_windows", "list_apps", "current_target", "frontmost_app"})
_STANDALONE_ACTIONS = frozenset({"open_app", "activate", "list_windows", "list_apps"})
_MAX_BATCH_STEPS = 20


def _norm_policy(val: str) -> str:
    if val == "allow":
        return "alwaysAllow"
    if val == "deny":
        return "alwaysDeny"
    if val in ("ask", "alwaysAllow", "alwaysDeny"):
        return val
    return "ask"


# Matches Muse.Node.Abstractions.Node.NodeArgType enum (1-based; 0 is rejected by VM)
_NODE_ARG_TYPES: dict[str, int] = {
    "string": 1,
    "integer": 2,
    "number": 3,
    "boolean": 4,
    "object": 5,
    "array": 6,
}


def _convert_arg_types(arg_map: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for k, v in arg_map.items():
        t = v.get("type", 1)
        if isinstance(t, str):
            t = _NODE_ARG_TYPES.get(t.lower(), 1)
        out[k] = {"type": int(t), "description": str(v.get("description", ""))}
    return out


def _command_descriptors(capabilities: list[str]) -> dict[str, dict[str, Any]]:
    descs: dict[str, dict[str, Any]] = {
        "computer.session": {
            "description": 'Start or end a computer-use session. action must be "start" or "end".',
            "required": {"action": {"type": "string", "description": '"start" or "end"'}},
            "optional": {
                "task": {"type": "string", "description": "Short task description shown to the user."},
                "session_id": {"type": "string", "description": "Session id returned by start."},
            },
            "permissions": ["accessibility"],
            "timeout_ms": 15000,
            "supports_background_execution": False,
        },
        "computer.observe": {
            "description": "Observe the selected window's UI controls and return a fresh observation_id.",
            "required": {},
            "optional": {
                "view": {"type": "string", "description": "compact, full, controls, changes, or image."},
                "element_number": {"type": "integer", "description": "Control number to inspect."},
                "observation_id": {"type": "string", "description": "Prior observation id."},
            },
            "permissions": ["accessibility"],
            "timeout_ms": 30000,
            "supports_background_execution": False,
        },
        "computer.control": {
            "description": "Act on this Linux PC via Wayland RemoteDesktop portal and AT-SPI2.",
            "required": {},
            "optional": {
                "action": {"type": "string", "description": "Single action name."},
                "actions": {"type": "array", "description": "Batch of 1-20 action objects."},
                "observation_id": {"type": "string", "description": "Observation id from computer.observe."},
                "element_number": {"type": "integer", "description": "Numbered control target."},
                "coordinate": {"type": "array", "description": "[x, y] normalized 0-1000 within selected window."},
                "start_coordinate": {"type": "array", "description": "Drag start [x, y] normalized 0-1000."},
                "button": {"type": "string", "description": "left, right, or center."},
                "click_count": {"type": "integer", "description": "1, 2, or 3."},
                "text": {"type": "string", "description": "Text to type or fill."},
                "key": {"type": "string", "description": "Key name or chord like control+s."},
                "modifiers": {"type": "string", "description": "Comma-separated modifier names."},
                "scroll_direction": {"type": "string", "description": "up, down, left, or right."},
                "scroll_amount": {"type": "integer", "description": "Wheel ticks 1-100."},
                "duration": {"type": "number", "description": "Duration in seconds."},
                "steps": {"type": "integer", "description": "Drag interpolation steps."},
                "app": {"type": "string", "description": "Application name or filter."},
                "window_id": {"type": "string", "description": "Window id from list_windows."},
                "url": {"type": "string", "description": "URL for open_app."},
            },
            "permissions": ["accessibility"],
            "timeout_ms": 60000,
            "supports_background_execution": False,
        },
        "screen.snap": {
            "description": "Capture the selected window (or primary display) as JPEG with numbered controls.",
            "required": {},
            "optional": {"annotate": {"type": "boolean", "description": "Include numbered control metadata."}},
            "permissions": ["screen_recording"],
            "timeout_ms": 30000,
            "supports_background_execution": False,
        },
        "files.list": {
            "description": "List entries inside an allowed directory.",
            "required": {"path": {"type": "string", "description": "Directory path."}},
            "optional": {},
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": True,
        },
        "files.read": {
            "description": "Read a UTF-8 text file inside an allowed directory.",
            "required": {"path": {"type": "string", "description": "File path."}},
            "optional": {},
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": True,
        },
        "files.write": {
            "description": "Write UTF-8 text content to a file inside an allowed directory.",
            "required": {
                "path": {"type": "string", "description": "File path."},
                "content": {"type": "string", "description": "File contents."},
            },
            "optional": {},
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": True,
        },
        "files.mkdir": {
            "description": "Create a directory inside an allowed path.",
            "required": {"path": {"type": "string", "description": "Directory path."}},
            "optional": {},
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": True,
        },
        "files.delete": {
            "description": "Delete a file inside an allowed directory.",
            "required": {"path": {"type": "string", "description": "File path."}},
            "optional": {},
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": True,
        },
        "clipboard.read": {
            "description": "Read plain text from the desktop clipboard.",
            "required": {},
            "optional": {},
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": True,
        },
        "clipboard.write": {
            "description": "Write plain text to the desktop clipboard.",
            "required": {"text": {"type": "string", "description": "Text to copy."}},
            "optional": {},
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": True,
        },
        "system.notify": {
            "description": "Show a desktop notification.",
            "required": {},
            "optional": {
                "title": {"type": "string", "description": "Notification title."},
                "body": {"type": "string", "description": "Notification body."},
            },
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": True,
        },
        "system.which": {
            "description": "Resolve an executable name on PATH.",
            "required": {"name": {"type": "string", "description": "Program name."}},
            "optional": {},
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": True,
        },
        "process.list": {
            "description": "List running user processes.",
            "required": {},
            "optional": {"filter": {"type": "string", "description": "Optional name substring filter."}},
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": True,
        },
        "process.kill": {
            "description": "Terminate a process by PID.",
            "required": {"pid": {"type": "integer", "description": "Process ID."}},
            "optional": {"signal": {"type": "string", "description": "TERM (default) or KILL."}},
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": False,
        },
        "system.run": {
            "description": "Run a shell command (gated by Settings → Computer use → Run commands).",
            "required": {"command": {"type": "string", "description": "Command string."}},
            "optional": {
                "cwd": {"type": "string", "description": "Working directory."},
                "timeout": {"type": "number", "description": "Timeout seconds."},
                "background": {"type": "boolean", "description": "Run asynchronously and return job_id."},
            },
            "permissions": [],
            "timeout_ms": 60000,
            "supports_background_execution": True,
        },
        "shell.exec": {
            "description": "Execute a shell command (e.g. ~/.local/bin/agy) in foreground or background without GUI takeover. Gated by Settings → Computer use → Run commands.",
            "required": {"command": {"type": "string", "description": "Shell command line to run."}},
            "optional": {
                "cwd": {"type": "string", "description": "Working directory (defaults to home directory)."},
                "timeout": {"type": "number", "description": "Timeout in seconds (default 30s foreground, 300s background)."},
                "background": {"type": "boolean", "description": "If true, starts a background job and returns job_id for shell.poll / shell.kill."},
                "env": {"type": "object", "description": "Optional extra environment variables."},
            },
            "permissions": [],
            "timeout_ms": 120000,
            "supports_background_execution": True,
        },
        "shell.poll": {
            "description": "Poll status and incremental stdout/stderr of a background shell.exec job.",
            "required": {"job_id": {"type": "string", "description": "Job id returned by shell.exec background=true."}},
            "optional": {
                "stdout_offset": {"type": "integer", "description": "Byte offset for incremental stdout read."},
                "stderr_offset": {"type": "integer", "description": "Byte offset for incremental stderr read."},
                "max_bytes": {"type": "integer", "description": "Maximum bytes to return per stream."},
            },
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": True,
        },
        "shell.kill": {
            "description": "Terminate a background shell.exec job and its process group.",
            "required": {"job_id": {"type": "string", "description": "Job id returned by shell.exec background=true."}},
            "optional": {"signal": {"type": "string", "description": "TERM (default) or KILL."}},
            "permissions": [],
            "timeout_ms": 15000,
            "supports_background_execution": False,
        },
        "shell.list": {
            "description": "List tracked shell.exec background jobs and their states.",
            "required": {},
            "optional": {},
            "permissions": [],
            "timeout_ms": 10000,
            "supports_background_execution": True,
        },
    }
    result: dict[str, dict[str, Any]] = {}
    for cap in capabilities:
        d = descs.get(cap)
        if d is None:
            continue
        result[cap] = {
            **d,
            "required": _convert_arg_types(d.get("required", {})),
            "optional": _convert_arg_types(d.get("optional", {})),
        }
    return result


def build_register_params(
    node_id: str,
    display_name: str,
    capabilities: list[str],
    *,
    version: str = __version__,
    enabled_permissions: list[str] | None = None,
) -> dict[str, Any]:
    """Builds the `/client/register-capabilities` request body matching NodeProtocol.BaseRegisterParams."""
    perms = list(enabled_permissions) if enabled_permissions is not None else ["accessibility", "screen_recording"]
    return {
        "client_id": node_id,
        "platform": "linux",
        "display_name": display_name,
        "version": version,
        "device_metadata": {
            "device_family": "PC",
            "model_id": "PC",
            "is_wakeup_supported": False,
            "delivery_app": "hatch",
        },
        "enabled_permissions": perms,
        "capabilities": {
            "data_sources": {},
            "device_commands": _command_descriptors(capabilities),
            "hatch_app_commands": {},
        },
    }


def _event_name_and_payload(event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Extracts event name and payload matching NodeProtocol.EventPayload.

    Live `/chat/subscribe` NDJSON events wrap the event name as:
        {"type": "event", "event": "client.invoke", "payload": {...}}
    """
    ev_type = str(event.get("type") or "")
    if ev_type == "event" and event.get("event"):
        name = str(event.get("event"))
    else:
        name = str(event.get("event") or event.get("method") or ev_type or "")
    payload = event.get("payload")
    if not isinstance(payload, dict):
        payload = event.get("params")
    if not isinstance(payload, dict):
        payload = event
    return name, payload


def parse_invoke_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Parses a `client.invoke` server event matching NodeProtocol.TryParseInvoke."""
    if not isinstance(event, dict):
        return None
    kind, payload = _event_name_and_payload(event)
    if kind != "client.invoke":
        return None
    invoke_id = str(payload.get("invoke_id") or payload.get("request_id") or event.get("invoke_id") or event.get("request_id") or "")
    command = str(payload.get("command_id") or payload.get("command") or event.get("command_id") or event.get("command") or "")
    if not invoke_id or not command:
        return None
    params = payload.get("params")
    if not isinstance(params, dict):
        raw_params = payload.get("params_json")
        if isinstance(raw_params, str) and raw_params.strip():
            try:
                parsed = json.loads(raw_params)
                params = parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                params = {}
        else:
            params = {}
    timeout_ms = payload.get("timeout_ms") or event.get("timeout_ms")
    return {
        "invoke_id": invoke_id,
        "command": command,
        "params": params,
        "timeout_ms": int(timeout_ms) if isinstance(timeout_ms, (int, float)) else None,
        "device_approval_binding": payload.get("device_approval_binding"),
    }


def build_invoke_result(
    client_id: str,
    invoke_id: str,
    command: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    """Formats a `/client/invoke-result` payload matching NodeProtocol.BuildInvokeOk/Error."""
    ok = bool(result.get("ok"))
    if ok:
        clean = dict(result)
        files = clean.pop("_files", None)
        envelope: dict[str, Any] = {
            "client_id": client_id,
            "invoke_id": invoke_id,
            "command": command,
            "ok": True,
            "payload_json": json.dumps(clean, ensure_ascii=False),
        }
        if isinstance(files, list) and files:
            envelope["files"] = files
        return envelope
    err_code = str(result.get("error") or result.get("code") or "internal_error")
    err_msg = str(result.get("message") or err_code)
    return {
        "client_id": client_id,
        "invoke_id": invoke_id,
        "command": command,
        "ok": False,
        "error": {"code": err_code, "message": err_msg},
    }


def normalize_control_args(raw: dict[str, Any]) -> dict[str, Any]:
    """Rewrites Muse ComputerControlArgs aliases into canonical action parameters."""
    out = dict(raw)
    act = str(out.get("action") or "").strip().lower()
    if act in _ACTION_ALIASES:
        mapping = _ACTION_ALIASES[act]
        out["action"] = mapping["action"]
        for k, v in mapping.items():
            if k != "action" and k not in out:
                out[k] = v
    elif act:
        out["action"] = act

    if "x" in out and "y" in out and "coordinate" not in out:
        out["coordinate"] = [out.pop("x"), out.pop("y")]
    if "from_x" in out and "from_y" in out and "start_coordinate" not in out:
        out["start_coordinate"] = [out.pop("from_x"), out.pop("from_y")]
    if "to_x" in out and "to_y" in out and "coordinate" not in out:
        out["coordinate"] = [out.pop("to_x"), out.pop("to_y")]
    if "direction" in out and "scroll_direction" not in out:
        out["scroll_direction"] = out.pop("direction")
    if "ms" in out and "duration" not in out:
        try:
            out["duration"] = float(out.pop("ms")) / 1000.0
        except (TypeError, ValueError):
            out.pop("ms", None)
    return out


def _parse_modifiers(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, str):
        return [p.strip() for p in raw.split(",") if p.strip()]
    if isinstance(raw, list):
        return [str(p).strip() for p in raw if str(p).strip()]
    return []


@dataclass
class ObservationSnapshot:
    observation_id: str
    window: WindowInfo
    elements: dict[int, ObservedElement]
    lines: list[str]
    tree: list[dict[str, Any]]
    created_at: float = field(default_factory=time.time)


class _ComputerSessionState:
    def __init__(self, max_observations: int = 16) -> None:
        self.session_id: str | None = None
        self.task: str = ""
        self.selected_window: WindowInfo | None = None
        self.observations: OrderedDict[str, ObservationSnapshot] = OrderedDict()
        self.last_observation_id: str | None = None
        self._max_observations = max_observations

    def start(self, task: str = "") -> str:
        if not self.session_id:
            self.session_id = f"cc-{uuid.uuid4().hex[:12]}"
        if task:
            self.task = task
        return self.session_id

    def end(self) -> None:
        self.session_id = None
        self.task = ""
        self.selected_window = None
        self.observations.clear()
        self.last_observation_id = None

    def record_observation(self, snap: ObservationSnapshot) -> dict[str, Any]:
        prev: ObservationSnapshot | None = None
        if self.last_observation_id and self.last_observation_id in self.observations:
            cand = self.observations[self.last_observation_id]
            if cand.window.window_id == snap.window.window_id:
                prev = cand
        self.observations[snap.observation_id] = snap
        self.observations.move_to_end(snap.observation_id)
        while len(self.observations) > self._max_observations:
            self.observations.popitem(last=False)
        self.last_observation_id = snap.observation_id

        if prev is None:
            return {"status": "baseline"}
        prev_set = set(prev.lines)
        cur_set = set(snap.lines)
        if prev_set == cur_set:
            return {"status": "no_change_observed"}
        return {
            "status": "changes_observed",
            "newly_observed_controls": [l for l in snap.lines if l not in prev_set][:30],
            "no_longer_observed_controls": [l for l in prev.lines if l not in cur_set][:30],
        }

    def get_observation(self, obs_id: str | None) -> ObservationSnapshot | None:
        if obs_id:
            return self.observations.get(obs_id)
        if self.last_observation_id:
            return self.observations.get(self.last_observation_id)
        return None


class DesktopNodeDaemon:
    def __init__(
        self,
        policy: FileAccessPolicy | None = None,
        desktop: LinuxDesktop | None = None,
        *,
        portal: WaylandRemoteDesktopPortal | None = None,
        a11y: LinuxAccessibilityObserver | None = None,
        cua_policy: str = "ask",
        cua_policies: dict[str, str] | None = None,
        blocked_apps: list[str] | None = None,
        on_registered: Callable[[list[str]], None] | None = None,
        on_status: Callable[[str], None] | None = None,
    ) -> None:
        self.policy = policy or FileAccessPolicy()
        self.files = ScopedFileService(self.policy)
        self.desktop = desktop or LinuxDesktop()
        self.portal = portal or WaylandRemoteDesktopPortal()
        self.a11y = a11y or LinuxAccessibilityObserver()
        self.shell = ShellJobManager()
        self.cua_policy = cua_policy
        self.cua_policies: dict[str, str] = dict(cua_policies) if cua_policies else {}
        self.blocked_apps: list[str] = list(blocked_apps) if blocked_apps else []
        self.on_registered = on_registered
        self.on_status = on_status

        self._session = _ComputerSessionState()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._in_flight: set[str] = set()
        self._in_flight_lock = threading.Lock()
        self._registered = False

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def is_registered(self) -> bool:
        return self._registered

    def _effective_policy(self, key: str) -> str:
        raw = self.cua_policies.get(key)
        if raw is None and key == "computer.control":
            raw = self.cua_policy
        elif raw is None:
            raw = self.cua_policy
        return _norm_policy(str(raw))

    def start_background_loop(
        self,
        ws_url: str | None = None,
        *,
        gateway_url: str | None = None,
        auth_token: str | None = None,
        vm_name: str | None = None,
        notary_token: str | None = None,
        node_id: str,
        display_name: str,
    ) -> None:
        self.stop()
        if not ws_url:
            if not gateway_url or not auth_token:
                raise ValueError("Provide either ws_url or (gateway_url, auth_token)")
            from ..noise import DEFAULT_GATEWAY_HOST, build_noise_ws_url

            noise_host = gateway_url
            if vm_name and f"{vm_name}.metaaivm.com" in gateway_url:
                noise_host = f"https://{DEFAULT_GATEWAY_HOST}"
            ws_url = build_noise_ws_url(
                noise_host,
                auth_token,
                vm_name=vm_name,
                notary_token=notary_token,
            )
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=lambda: asyncio.run(
                self._run_loop(ws_url, node_id, display_name, auth_token=auth_token)
            ),
            daemon=True,
            name="muse-node-daemon",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._registered = False
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        try:
            self.shell.shutdown()
        except Exception:
            pass
        try:
            self.portal.close()
        except Exception:
            pass

    def _emit_status(self, status: str) -> None:
        if self.on_status is not None:
            try:
                self.on_status(status)
            except Exception:
                pass

    async def _run_loop(
        self,
        ws_url: str,
        node_id: str,
        display_name: str,
        *,
        auth_token: str | None = None,
    ) -> None:
        from ..noise import (
            MUSE_APP_ID_HEADER,
            JsonEventLineParser,
            NoiseGatewayClient,
            ServiceType,
        )

        backoff = 2.0
        headers: list[tuple[str, str]] = [
            ("content-type", "application/json"),
            MUSE_APP_ID_HEADER,
        ]
        if auth_token:
            headers.append(("authorization", f"Bearer {auth_token}"))

        while not self._stop_event.is_set():
            client = NoiseGatewayClient(ws_url)
            keepalive_task: asyncio.Task[None] | None = None
            invoke_tasks: set[asyncio.Task[None]] = set()
            sub_sid: int | None = None
            try:
                self._emit_status("connecting")
                await client.connect()
                sub_sid, sub_resp, sub_q = await client.open_stream(
                    ServiceType.DAEMON,
                    "POST",
                    "/chat/subscribe",
                    headers=headers,
                    body=b"{}",
                    timeout=20.0,
                )
                log.info("Node /chat/subscribe status=%s", sub_resp.status)

                reg_params = build_register_params(
                    node_id,
                    display_name,
                    self.capabilities(),
                )
                reg_resp = await client.request(
                    ServiceType.DAEMON,
                    "POST",
                    "/client/register-capabilities",
                    headers=headers,
                    body=json.dumps(reg_params, ensure_ascii=False).encode("utf-8"),
                    timeout=20.0,
                )
                log.info(
                    "Node /client/register-capabilities status=%s body_len=%d",
                    reg_resp.status,
                    len(reg_resp.body),
                )
                if 200 <= reg_resp.status < 300:
                    self._registered = True
                    backoff = 2.0
                    self._emit_status("registered")
                    caps = self.capabilities()
                    try:
                        parsed = json.loads(reg_resp.body.decode("utf-8", errors="replace"))
                        rejected = parsed.get("rejected_ids") or parsed.get("result", {}).get("rejected_ids")
                        if rejected:
                            log.warning("VM rejected node commands: %s", rejected)
                    except Exception:
                        pass
                    if self.on_registered is not None:
                        try:
                            self.on_registered(caps)
                        except Exception:
                            pass
                else:
                    self._emit_status(f"register_http_{reg_resp.status}")
                    log.warning("Capability registration failed: HTTP %s", reg_resp.status)

                async def _keepalive() -> None:
                    while not self._stop_event.is_set() and client.is_connected:
                        await asyncio.sleep(30.0)
                        if self._stop_event.is_set() or not client.is_connected:
                            break
                        try:
                            await client.request(
                                ServiceType.DAEMON,
                                "POST",
                                "/api/ping",
                                headers=headers,
                                body=b'{"presence":"active"}',
                                timeout=15.0,
                            )
                        except Exception as exc:
                            log.debug("Node keepalive ping failed: %s", exc)
                            break

                async def _handle_invoke(inv: dict[str, Any]) -> None:
                    iid = inv["invoke_id"]
                    cmd = inv["command"]
                    log.info("Node invoke received: id=%s command=%s", iid, cmd)
                    try:
                        res = await asyncio.to_thread(self.invoke, cmd, inv["params"])
                        body = build_invoke_result(node_id, iid, cmd, res)
                        resp = await client.request(
                            ServiceType.DAEMON,
                            "POST",
                            "/client/invoke-result",
                            headers=headers,
                            body=json.dumps(body, ensure_ascii=False).encode("utf-8"),
                            timeout=30.0,
                        )
                        if 200 <= resp.status < 300:
                            log.info("Node invoke-result %s (%s): HTTP %s ok=%s", iid, cmd, resp.status, body.get("ok"))
                        else:
                            log.warning(
                                "Node invoke-result %s (%s): HTTP %s body=%s",
                                iid, cmd, resp.status,
                                resp.body.decode("utf-8", errors="replace")[:300],
                            )
                    except Exception as exc:
                        log.warning("Node invoke %s (%s) failed: %s", iid, cmd, exc)
                    finally:
                        with self._in_flight_lock:
                            self._in_flight.discard(iid)

                keepalive_task = asyncio.create_task(_keepalive())
                parser = JsonEventLineParser()
                if sub_resp.body:
                    for ev in parser.feed(sub_resp.body):
                        await self._dispatch_event(ev, _handle_invoke, invoke_tasks)

                while not self._stop_event.is_set() and not sub_resp.end_body:
                    try:
                        kind, payload = await asyncio.wait_for(sub_q.get(), timeout=1.0)
                    except asyncio.TimeoutError:
                        continue
                    if kind == "body_chunk":
                        chunk, end_body = payload
                        if chunk:
                            for ev in parser.feed(chunk):
                                await self._dispatch_event(ev, _handle_invoke, invoke_tasks)
                        if end_body:
                            break
                    elif kind in ("reset", "eof"):
                        log.info("Node subscribe stream ended: %s", kind)
                        break
            except Exception as exc:
                log.warning("Node daemon loop error: %s", exc)
            finally:
                self._registered = False
                if keepalive_task is not None:
                    keepalive_task.cancel()
                for t in list(invoke_tasks):
                    t.cancel()
                if sub_sid is not None:
                    client.close_stream(sub_sid)
                await client.close()

            if self._stop_event.is_set():
                break
            self._emit_status("reconnecting")
            sleep_end = time.monotonic() + backoff
            while time.monotonic() < sleep_end and not self._stop_event.is_set():
                await asyncio.sleep(0.25)
            backoff = min(30.0, backoff * 1.8)
        self._emit_status("stopped")

    async def _dispatch_event(
        self,
        ev: dict[str, Any],
        handle_invoke: Callable[[dict[str, Any]], Any],
        invoke_tasks: set[asyncio.Task[None]],
    ) -> None:
        ev_type, ev_payload = _event_name_and_payload(ev)
        if ev_type == "node.unpaired":
            log.warning("Node unpaired by server")
            self._stop_event.set()
            return
        if ev_type == "service.notice":
            log.info("Node service.notice: %s", ev_payload.get("code") or ev.get("code"))
            return
        if ev_type != "client.invoke":
            if any(k in ev_type for k in ("invoke", "node.", "client.")):
                log.info("Node event seen: type=%s keys=%s", ev_type, list(ev_payload.keys())[:10])
            return
        inv = parse_invoke_event(ev)
        if inv is None:
            log.warning("Unparsed client.invoke event keys=%s payload_keys=%s", list(ev.keys()), list(ev_payload.keys()))
            return
        iid = inv["invoke_id"]
        with self._in_flight_lock:
            if iid in self._in_flight:
                return
            self._in_flight.add(iid)
        task = asyncio.create_task(handle_invoke(inv))
        invoke_tasks.add(task)
        task.add_done_callback(invoke_tasks.discard)

    def capabilities(self) -> list[str]:
        caps = [
            "computer.session",
            "computer.observe",
            "computer.control",
            "files.list",
            "files.read",
            "files.write",
            "files.mkdir",
            "files.delete",
            "clipboard.read",
            "clipboard.write",
            "system.notify",
            "system.which",
            "process.list",
            "process.kill",
            "shell.exec",
            "shell.poll",
            "shell.kill",
            "shell.list",
        ]
        if self.portal.is_available() or self.desktop.which("grim"):
            caps.append("screen.snap")
        if self._effective_policy("system.run") == "alwaysAllow":
            caps.append("system.run")
        return caps

    def _check_cua_gate(self, policy_key: str = "computer.control") -> dict[str, Any] | None:
        pol = self._effective_policy(policy_key)
        if pol == "alwaysAllow":
            return None
        if pol == "alwaysDeny":
            return {
                "ok": False,
                "error": "permission_denied",
                "message": f"{policy_key} is denied in Muse Settings → Computer use.",
            }
        return {
            "ok": False,
            "error": "permission_required",
            "message": f"{policy_key} requires approval in Muse Settings → Computer use.",
        }

    def _to_screen_xy(self, coord: Any, win: WindowInfo) -> tuple[float, float]:
        if not isinstance(coord, (list, tuple)) or len(coord) != 2:
            raise ValueError("coordinate must be [x, y] normalized 0-1000")
        nx = max(0.0, min(1000.0, float(coord[0])))
        ny = max(0.0, min(1000.0, float(coord[1])))
        return (win.x + nx * win.width / 1000.0, win.y + ny * win.height / 1000.0)

    def _observe_snapshot(self, win: WindowInfo) -> tuple[ObservationSnapshot, dict[str, Any]]:
        elements, lines, tree = self.a11y.observe_window(win)
        el_map = {el.number: el for el in elements}
        obs_id = f"obs-{uuid.uuid4().hex[:10]}"
        snap = ObservationSnapshot(
            observation_id=obs_id,
            window=win,
            elements=el_map,
            lines=lines,
            tree=tree,
        )
        changes = self._session.record_observation(snap)
        return snap, changes

    def _capture_window_image(self, win: WindowInfo | None) -> tuple[dict[str, Any], list[dict[str, str]]]:
        sw, sh = self.portal.screen_size
        crop: tuple[int, int, int, int] | None = None
        skip_crop_reason = ""
        if win is not None:
            if win.window_id.startswith(("desktop:", "proc:")) or win.source in ("desktop", "proc_wayland"):
                skip_crop_reason = (
                    "GNOME Wayland does not expose global window position/bounds for this app; "
                    "returning full monitor capture."
                )
            elif win.x == 0 and win.y == 0 and (win.width < sw or win.height < sh):
                skip_crop_reason = (
                    "Wayland client reported (0, 0) origin without global position; "
                    "returning full monitor capture to avoid cropping a blank corner."
                )
            elif win.width >= 32 and win.height >= 32:
                crop = (win.x, win.y, win.width, win.height)

        frame_bytes: bytes | None = None
        mime = "image/jpeg"
        w = h = 0
        fell_back = False
        is_black = False
        warning = skip_crop_reason
        if self.portal.is_authorized or self.portal.is_available():
            try:
                frame = self.portal.capture_frame(crop_box=crop, fmt="jpeg", quality=85, max_edge=1600)
                frame_bytes = frame.data
                mime = frame.mime_type
                w, h = frame.width, frame.height
                fell_back = bool(getattr(frame, "fell_back_to_fullscreen", False))
                is_black = bool(getattr(frame, "is_black", False))
                if getattr(frame, "warning", ""):
                    warning = frame.warning
            except Exception as exc:
                log.warning("Portal capture_frame failed: %s", exc)

        if frame_bytes is None:
            png = self.desktop.screenshot()
            if png is not None:
                frame_bytes = png
                mime = "image/png"
                w, h = (win.width, win.height) if win else self.portal.screen_size

        if frame_bytes is None:
            raise RuntimeError("capture_unavailable")

        b64 = base64.b64encode(frame_bytes).decode("ascii")
        digest = hashlib.sha256(frame_bytes).hexdigest()
        filename = "screen-snap.png" if mime == "image/png" else "screen-snap.jpg"
        files = [{"name": filename, "mime_type": mime, "data_base64": b64}]
        meta: dict[str, Any] = {
            "width": w,
            "height": h,
            "coordinate_space": "normalized_0_1000",
            "coordinate_width": 1000,
            "coordinate_height": 1000,
            "image_digest": digest,
            "mime": mime,
            "data_b64": b64,
        }
        if fell_back or skip_crop_reason:
            meta["fell_back_to_fullscreen"] = True
        if is_black:
            meta["image_has_no_content"] = True
        if warning:
            meta["image_warning"] = warning
        return meta, files

    def _resolve_target_xy(self, args: dict[str, Any], win: WindowInfo) -> tuple[float, float]:
        if "element_number" in args and args["element_number"] is not None:
            num = int(args["element_number"])
            obs = self._session.get_observation(args.get("observation_id"))
            if obs is None:
                raise ValueError("stale_observation")
            el = obs.elements.get(num)
            if el is None:
                raise ValueError(f"element_number {num} not found in observation")
            return el.abs_center
        if "coordinate" in args and args["coordinate"] is not None:
            return self._to_screen_xy(args["coordinate"], win)
        label_query = str(args.get("element") or args.get("label") or "").strip().lower()
        if label_query:
            obs = self._session.get_observation(args.get("observation_id"))
            if obs is None:
                obs, _ = self._observe_snapshot(win)
            for el in obs.elements.values():
                combined = f"{el.role}:{el.label}".lower()
                if label_query == el.label.lower() or label_query in combined or label_query in el.label.lower():
                    return el.abs_center
            raise ValueError(f"element {label_query!r} not found")
        return (win.x + win.width / 2.0, win.y + win.height / 2.0)

    def _cmd_computer_session(self, params: dict[str, Any]) -> dict[str, Any]:
        action = str(params.get("action") or "").strip().lower()
        if action == "start":
            sid = self._session.start(str(params.get("task") or ""))
            return {
                "ok": True,
                "session_id": sid,
                "state": "started",
                "user_can_see_preview": True,
            }
        if action == "end":
            self._session.end()
            return {"ok": True, "state": "ended"}
        return {"ok": False, "error": "invalid_params", "message": 'computer.session action must be "start" or "end".'}

    def _cmd_computer_observe(self, params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("computer.control")
        if gate is not None:
            return gate
        win = self._session.selected_window
        if not self._session.session_id or win is None:
            return {
                "ok": False,
                "error": "observation_unavailable",
                "message": "No active computer-use session or window selected. Call computer.control open_app or activate first.",
            }
        view = str(params.get("view") or "compact").strip().lower()
        if view == "controls":
            view = "full"
        if view not in ("compact", "full", "changes", "image"):
            return {"ok": False, "error": "invalid_params", "message": "view must be compact, changes, full, controls or image."}

        snap, changes = self._observe_snapshot(win)
        res: dict[str, Any] = {
            "ok": True,
            "observation_id": snap.observation_id,
            "session_id": self._session.session_id,
            "window": win.to_dict(),
            "view": view,
            "elements": snap.lines,
            "element_count": len(snap.lines),
            "truncated": False,
            "changes": changes,
        }
        if view == "full":
            res["observation_tree"] = snap.tree
        elif view == "changes":
            res.pop("elements", None)
        elif view == "image":
            try:
                img_meta, files = self._capture_window_image(win)
                res.update(img_meta)
                res["_files"] = files
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
        return res

    def _cmd_computer_control(self, params: dict[str, Any]) -> dict[str, Any]:
        if "actions" in params and "action" in params:
            return {"ok": False, "error": "invalid_params", "message": "computer.control accepts either action or actions, not both."}
        if "actions" in params:
            return self._run_control_batch(params)

        args = normalize_control_args(params)
        action = str(args.get("action") or "").strip().lower()
        if not action:
            return {"ok": False, "error": "invalid_params", "message": "computer.control requires action."}

        if action in _DISCOVERY_ACTIONS:
            if self._effective_policy("computer.control") == "alwaysDeny":
                return self._check_cua_gate("computer.control") or {"ok": False, "error": "permission_denied"}
            return self._run_single_control(action, args)

        gate = self._check_cua_gate("computer.control")
        if gate is not None:
            return gate
        return self._run_single_control(action, args)

    def _run_control_batch(self, params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("computer.control")
        if gate is not None:
            return gate
        steps = params.get("actions")
        if not isinstance(steps, list) or len(steps) == 0:
            return {"ok": False, "error": "invalid_params", "message": "actions must be a non-empty array."}
        if len(steps) > _MAX_BATCH_STEPS:
            return {"ok": False, "error": "invalid_params", "message": f"actions has {len(steps)} items; maximum is {_MAX_BATCH_STEPS}."}

        top_obs = params.get("observation_id")
        receipts: list[dict[str, Any]] = []
        last_files: list[dict[str, str]] | None = None
        last_shot: dict[str, Any] | None = None

        for idx, raw_step in enumerate(steps):
            if not isinstance(raw_step, dict):
                return {"ok": False, "error": "wrong_type", "message": f"actions[{idx}] must be an object."}
            step = normalize_control_args(raw_step)
            act = str(step.get("action") or "").strip().lower()
            if not act:
                return {"ok": False, "error": "missing_arg", "message": f"actions[{idx}] missing action."}
            if top_obs and "observation_id" not in step:
                step["observation_id"] = top_obs
            if act == "screenshot":
                if idx != len(steps) - 1 or len(steps) < 2:
                    return {"ok": False, "error": "screenshot_not_last", "message": "screenshot must be the last of at least two steps."}
                shot = self._cmd_screen_snap({})
                if not shot.get("ok"):
                    return shot
                last_files = shot.pop("_files", None)
                last_shot = shot
                receipts.append({"index": idx, "action": "screenshot", "ok": True})
                continue
            r = self._run_single_control(act, step)
            if not r.get("ok"):
                receipts.append({"index": idx, "action": act, "ok": False, "error": r.get("error"), "message": r.get("message")})
                return {"ok": False, "error": r.get("error", "partial_failure"), "message": r.get("message", ""), "steps": receipts}
            if r.get("next_observation_id"):
                top_obs = r["next_observation_id"]
            receipts.append({"index": idx, "action": act, "ok": True, "input_dispatched": True})

        out: dict[str, Any] = {
            "ok": True,
            "steps": receipts,
            "next_observation_id": self._session.last_observation_id,
        }
        if last_shot is not None:
            out["screenshot"] = last_shot
        if last_files:
            out["_files"] = last_files
        return out

    def _run_single_control(self, action: str, args: dict[str, Any]) -> dict[str, Any]:
        sw, sh = self.portal.screen_size
        if action == "list_windows":
            wins = self.a11y.list_windows(
                app_filter=args.get("app"),
                blocked_apps=self.blocked_apps,
                screen_size=(sw, sh),
            )
            fg_known = any(w.is_foreground for w in wins)
            res: dict[str, Any] = {
                "ok": True,
                "action": "list_windows",
                "count": len(wins),
                "windows": [w.to_dict() for w in wins[:50]],
                "truncated": len(wins) > 50,
            }
            if wins and not fg_known:
                res["foreground_unavailable"] = True
                res["foreground_note"] = (
                    "GNOME Wayland does not expose active window focus over AT-SPI2 or unprivileged D-Bus; "
                    "is_foreground may be false for all windows."
                )
            return res
        if action == "list_apps":
            apps = self.a11y.list_apps(blocked_apps=self.blocked_apps)
            return {"ok": True, "action": "list_apps", "count": len(apps), "apps": apps[:100]}
        if action == "current_target":
            win = self._session.selected_window
            return {"ok": True, "action": "current_target", "session_id": self._session.session_id, "window": win.to_dict() if win else None}
        if action == "frontmost_app":
            wins = self.a11y.list_windows(blocked_apps=self.blocked_apps, screen_size=(sw, sh))
            fg = next((w for w in wins if w.is_foreground), None)
            if fg is None:
                return {
                    "ok": True,
                    "action": "frontmost_app",
                    "window": wins[0].to_dict() if wins else None,
                    "foreground_unavailable": True,
                    "foreground_note": "GNOME Wayland does not expose active window focus to unprivileged clients.",
                }
            return {"ok": True, "action": "frontmost_app", "window": fg.to_dict()}
        if action == "cursor_position":
            px, py = self.portal.pointer_position
            return {"ok": True, "action": "cursor_position", "x": int(round(px)), "y": int(round(py))}
        if action == "open_app":
            app_name = str(args.get("app") or "").strip()
            url = args.get("url")
            if not app_name and not url:
                return {"ok": False, "error": "missing_arg", "message": "open_app requires app or url."}
            launched = self.a11y.open_app(app_name, url=str(url) if url else None, blocked_apps=self.blocked_apps)
            if not launched.get("ok"):
                return launched
            sid = self._session.start()
            time.sleep(0.5)
            wins = self.a11y.list_windows(app_filter=app_name or None, blocked_apps=self.blocked_apps, screen_size=(sw, sh))
            if not wins:
                wins = self.a11y.list_windows(blocked_apps=self.blocked_apps, screen_size=(sw, sh))
            win = wins[0]
            self._session.selected_window = win
            self.a11y.activate_window(win)
            snap, changes = self._observe_snapshot(win)
            return {
                "ok": True,
                "action": "open_app",
                "session_id": sid,
                "launched": launched,
                "window": win.to_dict(),
                "next_observation_id": snap.observation_id,
                "observation": {"observation_id": snap.observation_id, "elements": snap.lines, "element_count": len(snap.lines), "changes": changes},
            }
        if action == "activate":
            app_name = str(args.get("app") or "").strip()
            wid = str(args.get("window_id") or "").strip()
            wins = self.a11y.list_windows(blocked_apps=self.blocked_apps, screen_size=(sw, sh))
            chosen: WindowInfo | None = None
            if wid:
                chosen = next((w for w in wins if w.window_id == wid), None)
            if chosen is None and app_name:
                low = app_name.lower()
                chosen = next((w for w in wins if low in w.app.lower() or low in w.title.lower()), None)
            if chosen is None:
                chosen = wins[0]
            sid = self._session.start()
            self._session.selected_window = chosen
            self.a11y.activate_window(chosen)
            snap, changes = self._observe_snapshot(chosen)
            return {
                "ok": True,
                "action": "activate",
                "session_id": sid,
                "window": chosen.to_dict(),
                "next_observation_id": snap.observation_id,
                "observation": {"observation_id": snap.observation_id, "elements": snap.lines, "element_count": len(snap.lines), "changes": changes},
            }
        if action == "wait":
            dur = max(0.0, min(10.0, float(args.get("duration", 1.0))))
            time.sleep(dur)
            return {"ok": True, "action": "wait", "duration": dur, "next_observation_id": self._session.last_observation_id}

        win = self._session.selected_window
        if win is None:
            return {"ok": False, "error": "stale_observation", "message": "No target is selected. Select a window with open_app or activate."}

        if action == "describe":
            snap, changes = self._observe_snapshot(win)
            return {"ok": True, "action": "describe", "observation_id": snap.observation_id, "elements": snap.lines, "observation_tree": snap.tree, "changes": changes}
        if action == "inspect":
            obs = self._session.get_observation(args.get("observation_id"))
            num = args.get("element_number")
            if obs is None or num is None:
                return {"ok": False, "error": "stale_observation", "message": "Valid observation_id and element_number required."}
            el = obs.elements.get(int(num))
            if el is None:
                return {"ok": False, "error": "element_not_found", "message": f"element_number {num} not found"}
            return {"ok": True, "action": "inspect", "element_number": int(num), "observation_id": obs.observation_id, "tree": [el.to_tree_node()], "truncated": False}

        # Actuating input actions via GNOME Wayland RemoteDesktop portal
        mods = _parse_modifiers(args.get("modifiers"))
        if action in ("click", "click_element", "focus"):
            x, y = self._resolve_target_xy(args, win)
            button = str(args.get("button") or "left")
            count = int(args.get("click_count") or 1)
            self.portal.click(x, y, button=button, click_count=count, modifiers=mods)
        elif action == "move":
            x, y = self._resolve_target_xy(args, win)
            self.portal.move(x, y)
        elif action == "left_press":
            x, y = self._resolve_target_xy(args, win)
            dur = max(0.05, min(2.0, float(args.get("duration", 1.0))))
            self.portal.mouse_down(x, y, button="left")
            time.sleep(dur)
            self.portal.mouse_up(button="left")
        elif action == "left_mouse_down":
            x, y = self._resolve_target_xy(args, win) if ("coordinate" in args or "element_number" in args) else (None, None)
            self.portal.mouse_down(x, y, button="left")
        elif action == "left_mouse_up":
            x, y = self._resolve_target_xy(args, win) if ("coordinate" in args or "element_number" in args) else (None, None)
            self.portal.mouse_up(x, y, button="left")
        elif action == "drag":
            if "start_coordinate" not in args or "coordinate" not in args:
                return {"ok": False, "error": "invalid_params", "message": "drag needs start_coordinate and coordinate [x, y]."}
            x1, y1 = self._to_screen_xy(args["start_coordinate"], win)
            x2, y2 = self._to_screen_xy(args["coordinate"], win)
            steps = int(args.get("steps") or 12)
            dur = float(args.get("duration") or 0.35)
            self.portal.drag(x1, y1, x2, y2, steps=steps, duration=dur, modifiers=mods)
        elif action == "scroll":
            x, y = self._resolve_target_xy(args, win)
            direction = str(args.get("scroll_direction") or "down")
            amount = int(args.get("scroll_amount") or 3)
            self.portal.scroll(x, y, direction=direction, amount=amount)
        elif action in ("type", "fill"):
            if "element_number" in args or "element" in args or "coordinate" in args:
                x, y = self._resolve_target_xy(args, win)
                self.portal.click(x, y, button="left", click_count=1)
                time.sleep(0.05)
            if action == "fill":
                self.portal.press_key("a", modifiers=["control"])
                self.portal.press_key("backspace")
                time.sleep(0.03)
            self.portal.type_text(str(args.get("text") or ""))
        elif action == "paste":
            text = str(args.get("text") or "")
            if text:
                self.desktop.clipboard_write(text)
            self.portal.press_key("v", modifiers=["control"])
        elif action == "key":
            key_name = str(args.get("key") or "").strip()
            if not key_name:
                return {"ok": False, "error": "missing_arg", "message": "key action requires key."}
            self.portal.press_key(key_name, modifiers=mods)
        elif action == "hold_key":
            raw_keys = str(args.get("text") or args.get("key") or "")
            keys = [k.strip() for k in raw_keys.split("+") if k.strip()]
            self.portal.hold_key(keys)
        elif action == "release_key":
            raw_keys = str(args.get("text") or args.get("key") or "")
            keys = [k.strip() for k in raw_keys.split("+") if k.strip()]
            self.portal.release_key(keys)
        else:
            return {"ok": False, "error": "unsupported_action", "message": f"Unsupported action: {action}"}

        snap, changes = self._observe_snapshot(win)
        return {
            "ok": True,
            "action": action,
            "state": "observed",
            "side_effect": "dispatched",
            "next_observation_id": snap.observation_id,
            "observation": {
                "observation_id": snap.observation_id,
                "elements": snap.lines,
                "element_count": len(snap.lines),
                "changes": changes,
            },
        }

    def _cmd_screen_snap(self, _params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("computer.control")
        if gate is not None:
            return gate
        win = self._session.selected_window
        try:
            img_meta, files = self._capture_window_image(win)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        res: dict[str, Any] = {
            "ok": True,
            "target": "screen" if (win is None or img_meta.get("fell_back_to_fullscreen")) else "window",
            **img_meta,
            "_files": files,
        }
        if win is not None:
            snap, _ = self._observe_snapshot(win)
            res.update({
                "window": win.to_dict(),
                "observation_id": snap.observation_id,
                "elements": snap.lines,
                "element_count": len(snap.lines),
            })
        return res

    def _cmd_process_list(self, params: dict[str, Any]) -> dict[str, Any]:
        filt = str(params.get("filter") or "").strip().lower()
        procs: list[dict[str, Any]] = []
        proc_dir = Path("/proc")
        for entry in proc_dir.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
                if filt and filt not in comm.lower():
                    continue
                procs.append({"pid": int(entry.name), "name": comm})
            except OSError:
                continue
            if len(procs) >= 200:
                break
        return {"ok": True, "processes": procs}

    def _cmd_process_kill(self, params: dict[str, Any]) -> dict[str, Any]:
        pid = int(params["pid"])
        sig_name = str(params.get("signal") or "TERM").upper()
        sig = signal.SIGKILL if sig_name == "KILL" else signal.SIGTERM
        os.kill(pid, sig)
        return {"ok": True, "pid": pid, "signal": sig_name}

    def _cmd_system_run(self, params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("system.run")
        if gate is not None:
            return gate
        return self.shell.exec(
            str(params.get("command") or ""),
            cwd=params.get("cwd"),
            timeout=params.get("timeout"),
            background=bool(params.get("background", False)),
            env=params.get("env") if isinstance(params.get("env"), dict) else None,
        )

    def _cmd_shell_exec(self, params: dict[str, Any]) -> dict[str, Any]:
        return self._cmd_system_run(params)

    def _cmd_shell_poll(self, params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("system.run")
        if gate is not None:
            return gate
        job_id = str(params.get("job_id") or "")
        if not job_id:
            return {"ok": False, "error": "missing_arg", "message": "job_id is required"}
        return self.shell.poll(
            job_id,
            stdout_offset=int(params.get("stdout_offset") or 0),
            stderr_offset=int(params.get("stderr_offset") or 0),
            max_bytes=int(params.get("max_bytes") or 65536),
        )

    def _cmd_shell_kill(self, params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("system.run")
        if gate is not None:
            return gate
        job_id = str(params.get("job_id") or "")
        if not job_id:
            return {"ok": False, "error": "missing_arg", "message": "job_id is required"}
        return self.shell.kill(job_id, sig=str(params.get("signal") or "TERM"))

    def _cmd_shell_list(self, _params: dict[str, Any]) -> dict[str, Any]:
        gate = self._check_cua_gate("system.run")
        if gate is not None:
            return gate
        return self.shell.list_jobs()

    def invoke(self, command: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        params = args or {}
        try:
            if command == "computer.session":
                return self._cmd_computer_session(params)
            if command == "computer.observe":
                return self._cmd_computer_observe(params)
            if command == "computer.control":
                return self._cmd_computer_control(params)
            if command == "screen.snap":
                return self._cmd_screen_snap(params)
            if command == "files.list":
                return {"ok": True, "entries": self.files.list_dir(str(params["path"]))}
            if command == "files.read":
                return {"ok": True, "content": self.files.read_text(str(params["path"]))}
            if command == "files.write":
                return {"ok": True, **self.files.write_text(str(params["path"]), str(params.get("content", "")))}
            if command == "files.mkdir":
                return {"ok": True, **self.files.mkdir(str(params["path"]))}
            if command == "files.delete":
                return {"ok": True, **self.files.delete(str(params["path"]))}
            if command == "clipboard.read":
                return {"ok": True, "text": self.desktop.clipboard_read()}
            if command == "clipboard.write":
                return {"ok": self.desktop.clipboard_write(str(params.get("text", "")))}
            if command == "system.notify":
                return {"ok": self.desktop.notify(str(params.get("title", "Muse")), str(params.get("body", "")))}
            if command == "system.which":
                return {"ok": True, "path": self.desktop.which(str(params["name"]))}
            if command == "process.list":
                return self._cmd_process_list(params)
            if command == "process.kill":
                return self._cmd_process_kill(params)
            if command == "system.run":
                return self._cmd_system_run(params)
            if command == "shell.exec":
                return self._cmd_shell_exec(params)
            if command == "shell.poll":
                return self._cmd_shell_poll(params)
            if command == "shell.kill":
                return self._cmd_shell_kill(params)
            if command == "shell.list":
                return self._cmd_shell_list(params)
            return {"ok": False, "error": f"unknown_command: {command}"}
        except FileAccessDeniedError as exc:
            return {
                "ok": False,
                "error": "access_denied",
                "reason": getattr(exc, "code", "access_denied"),
                "message": str(exc),
                "allowed_folders": getattr(exc, "allowed_folders", []),
                "blocked_folders": getattr(exc, "blocked_folders", []),
                "settings_hint": "Settings → File system access (~/.config/muse-linux/state.json: allowed_folders)",
            }
        except ValueError as exc:
            return {"ok": False, "error": "invalid_params", "message": str(exc)}
        except Exception as exc:
            return {"ok": False, "error": "exception", "message": str(exc)}
