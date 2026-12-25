import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from muse_linux.ipc import parse_deep_link
from muse_linux.node.a11y import (
    ObservedElement,
    WindowInfo,
    _discover_wayland_gui_processes,
    _friendly_app_name,
)
from muse_linux.node.daemon import (
    DesktopNodeDaemon,
    build_invoke_result,
    build_register_params,
    normalize_control_args,
    parse_invoke_event,
)
from muse_linux.node.files import FileAccessDeniedError, FileAccessPolicy, ScopedFileService
from muse_linux.node.wayland_portal import CapturedFrame


class TestNodeAndIpc(unittest.TestCase):
    def test_file_access_policy_and_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "allowed"
            blocked = allowed / "private"
            allowed.mkdir()
            blocked.mkdir()
            policy = FileAccessPolicy([str(allowed)], [str(blocked)])
            svc = ScopedFileService(policy)

            ok_file = allowed / "note.txt"
            svc.write_text(str(ok_file), "hello linux")
            self.assertEqual(svc.read_text(str(ok_file)), "hello linux")
            self.assertEqual(len(svc.list_dir(str(allowed))), 2)

            with self.assertRaises(FileAccessDeniedError):
                svc.read_text(str(blocked / "secret.txt"))
            with self.assertRaises(FileAccessDeniedError):
                svc.read_text(str(root / "outside.txt"))

    def test_desktop_node_daemon_gating(self):
        with tempfile.TemporaryDirectory() as tmp:
            daemon = DesktopNodeDaemon(FileAccessPolicy([tmp]), cua_policy="ask")
            self.assertIn("files.read", daemon.capabilities())
            self.assertIn("computer.control", daemon.capabilities())
            res = daemon.invoke("screen.snap")
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "permission_required")
            res2 = daemon.invoke("system.which", {"name": "python3"})
            self.assertTrue(res2["ok"])
            self.assertIsNotNone(res2["path"])

    def test_computer_use_session_observe_control_and_snap(self):
        portal = MagicMock()
        portal.is_available.return_value = True
        portal.is_authorized = True
        portal.screen_size = (2000, 1000)
        portal.pointer_position = (500.0, 250.0)
        portal.capture_frame.return_value = CapturedFrame(
            data=b"\xff\xd8\xffdemo",
            mime_type="image/jpeg",
            width=1600,
            height=800,
            screen_width=2000,
            screen_height=1000,
        )

        win = WindowInfo(app="Firefox", pid=123, window_id="123:0:0", title="Test", x=200, y=100, width=1000, height=500, is_foreground=True)
        el = ObservedElement(
            number=1,
            id="n1",
            parent_id="n0",
            role="push button",
            label="Submit",
            value="",
            states=[],
            frame=[100, 200, 300, 400],
            abs_center=(400.0, 250.0),
        )
        a11y = MagicMock()
        a11y.list_windows.return_value = [win]
        a11y.observe_window.return_value = ([el], [el.format_line()], [el.to_tree_node()])

        daemon = DesktopNodeDaemon(
            portal=portal,
            a11y=a11y,
            cua_policy="alwaysAllow",
            cua_policies={"computer.control": "alwaysAllow", "system.run": "alwaysDeny"},
        )

        # Start session & activate window
        s_res = daemon.invoke("computer.session", {"action": "start", "task": "Click Submit"})
        self.assertTrue(s_res["ok"])
        self.assertEqual(s_res["state"], "started")

        a_res = daemon.invoke("computer.control", {"action": "activate", "app": "Firefox"})
        self.assertTrue(a_res["ok"])
        obs_id = a_res["next_observation_id"]

        # Observe
        o_res = daemon.invoke("computer.observe", {"view": "full"})
        self.assertTrue(o_res["ok"])
        self.assertEqual(o_res["element_count"], 1)
        self.assertEqual(len(o_res["observation_tree"]), 1)

        # Alias rewriting & normalized coordinate -> pixel conversion
        self.assertEqual(normalize_control_args({"action": "double_click", "x": 500, "y": 500})["click_count"], 2)
        c_res = daemon.invoke("computer.control", {"action": "click", "coordinate": [500, 500]})
        self.assertTrue(c_res["ok"])
        portal.click.assert_called_with(700.0, 350.0, button="left", click_count=1, modifiers=[])

        # Batch actions with element_number + type + drag + scroll + key + trailing screenshot
        b_res = daemon.invoke("computer.control", {
            "observation_id": obs_id,
            "actions": [
                {"action": "click_element", "element_number": 1},
                {"action": "type", "text": "hello"},
                {"action": "drag", "from_x": 0, "from_y": 0, "to_x": 1000, "to_y": 1000, "steps": 2, "duration": 0.01},
                {"action": "scroll", "direction": "down", "scroll_amount": 3},
                {"action": "key", "key": "return"},
                {"action": "screenshot"},
            ],
        })
        self.assertTrue(b_res["ok"])
        self.assertEqual(len(b_res["steps"]), 6)
        self.assertIn("_files", b_res)

        # Build invoke result separates _files into top-level `files`
        env = build_invoke_result("node-1", "inv-9", "computer.control", b_res)
        self.assertTrue(env["ok"])
        self.assertEqual(len(env["files"]), 1)
        self.assertEqual(env["files"][0]["mime_type"], "image/jpeg")
        parsed_payload = json.loads(env["payload_json"])
        self.assertNotIn("_files", parsed_payload)

        # End session
        e_res = daemon.invoke("computer.session", {"action": "end"})
        self.assertEqual(e_res["state"], "ended")

    def test_node_protocol_helpers(self):
        reg = build_register_params("n1", "Fedora", ["computer.control", "screen.snap"])
        self.assertEqual(reg["client_id"], "n1")
        self.assertEqual(reg["device_metadata"]["device_family"], "PC")
        self.assertIn("computer.control", reg["capabilities"]["device_commands"])
        self.assertEqual(reg["capabilities"]["device_commands"]["computer.control"]["optional"]["action"]["type"], 1)
        self.assertEqual(reg["capabilities"]["device_commands"]["computer.control"]["optional"]["actions"]["type"], 6)
        self.assertEqual(reg["capabilities"]["device_commands"]["screen.snap"]["optional"]["annotate"]["type"], 4)

        inv = parse_invoke_event({
            "event": "client.invoke",
            "payload": {"invoke_id": "i1", "command_id": "computer.control", "params_json": '{"action":"list_windows"}'},
        })
        self.assertIsNotNone(inv)
        self.assertEqual(inv["invoke_id"], "i1")
        self.assertEqual(inv["params"], {"action": "list_windows"})

        # Wrapped format sent by live /chat/subscribe NDJSON stream
        inv2 = parse_invoke_event({
            "type": "event",
            "event": "client.invoke",
            "seq": 42,
            "payload": {"invoke_id": "i2", "command_id": "system.which", "params": {"name": "python3"}},
        })
        self.assertIsNotNone(inv2)
        self.assertEqual(inv2["invoke_id"], "i2")
        self.assertEqual(inv2["command"], "system.which")
        self.assertEqual(inv2["params"], {"name": "python3"})

        err_env = build_invoke_result("n1", "i1", "screen.snap", {"ok": False, "error": "permission_required", "message": "ask"})
        self.assertFalse(err_env["ok"])
        self.assertEqual(err_env["error"]["code"], "permission_required")

    def test_file_access_policy_explain_and_structured_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "allowed"
            blocked = allowed / "private"
            allowed.mkdir()
            blocked.mkdir()

            empty_daemon = DesktopNodeDaemon(FileAccessPolicy())
            res_empty = empty_daemon.invoke("files.list", {"path": str(root)})
            self.assertFalse(res_empty["ok"])
            self.assertEqual(res_empty["error"], "access_denied")
            self.assertEqual(res_empty["reason"], "no_allowed_folders")
            self.assertIn("allowed_folders", res_empty["message"])

            daemon = DesktopNodeDaemon(FileAccessPolicy([str(allowed)], [str(blocked)]))
            res_out = daemon.invoke("files.list", {"path": str(root)})
            self.assertEqual(res_out["reason"], "outside_allowed_folders")
            self.assertEqual(res_out["allowed_folders"], [str(allowed.resolve())])

            res_blk = daemon.invoke("files.list", {"path": str(blocked)})
            self.assertEqual(res_blk["reason"], "blocked_folder")
            self.assertEqual(res_blk["blocked_folders"], [str(blocked.resolve())])

    def test_proc_wayland_discovery_and_foreground_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            # Fake Antigravity main process
            p_main = proc_root / "1001"
            p_main.mkdir()
            (p_main / "cmdline").write_bytes(b"/opt/Antigravity/antigravity-app\x00")
            (p_main / "comm").write_text("antigravity-app")
            # Fake renderer helper process (must be skipped)
            p_hlp = proc_root / "1002"
            p_hlp.mkdir()
            (p_hlp / "cmdline").write_bytes(b"/opt/Antigravity/antigravity-app\x00--type=renderer\x00")
            (p_hlp / "comm").write_text("antigravity-app")

            wins = _discover_wayland_gui_processes(
                desktop_index={"antigravity-app": "Antigravity"},
                seen_pids=set(),
                seen_apps=set(),
                blocked_apps=set(),
                screen_size=(1536, 960),
                proc_root=proc_root,
            )
            self.assertEqual(len(wins), 1)
            self.assertEqual(wins[0].app, "Antigravity")
            self.assertEqual(wins[0].window_id, "proc:1001")
            self.assertEqual(wins[0].source, "proc_wayland")

            a11y = MagicMock()
            a11y.list_windows.return_value = wins
            a11y.observe_window.return_value = ([], [], [])
            portal = MagicMock()
            portal.is_available.return_value = True
            portal.is_authorized = True
            portal.screen_size = (1536, 960)
            portal.capture_frame.return_value = CapturedFrame(
                data=b"\xff\xd8\xffok",
                mime_type="image/jpeg",
                width=1536,
                height=960,
                screen_width=3072,
                screen_height=1920,
            )
            daemon = DesktopNodeDaemon(portal=portal, a11y=a11y, cua_policy="alwaysAllow")
            lw = daemon.invoke("computer.control", {"action": "list_windows"})
            self.assertTrue(lw["ok"])
            self.assertTrue(lw["foreground_unavailable"])
            self.assertIn("GNOME Wayland", lw["foreground_note"])

            daemon.invoke("computer.control", {"action": "activate", "app": "Antigravity"})
            snap = daemon.invoke("screen.snap")
            self.assertTrue(snap["ok"])
            self.assertEqual(snap["target"], "screen")
            self.assertTrue(snap["fell_back_to_fullscreen"])
            self.assertIn("image_warning", snap)
            # Must pass crop_box=None for proc_wayland window
            self.assertIsNone(portal.capture_frame.call_args.kwargs.get("crop_box"))

    def test_shell_exec_gating_foreground_timeout_and_background_jobs(self):
        import time

        with tempfile.TemporaryDirectory() as tmp:
            # Gated as ask -> permission_required
            daemon_ask = DesktopNodeDaemon(cua_policy="ask", cua_policies={"system.run": "ask"})
            self.assertIn("shell.exec", daemon_ask.capabilities())
            r_ask = daemon_ask.invoke("shell.exec", {"command": "echo hi"})
            self.assertFalse(r_ask["ok"])
            self.assertEqual(r_ask["error"], "permission_required")

            # Gated as alwaysDeny -> permission_denied
            daemon_deny = DesktopNodeDaemon(cua_policy="alwaysAllow", cua_policies={"system.run": "alwaysDeny"})
            r_deny = daemon_deny.invoke("shell.exec", {"command": "echo hi"})
            self.assertFalse(r_deny["ok"])
            self.assertEqual(r_deny["error"], "permission_denied")

            # Allowed: foreground stdout/stderr/cwd/exit_code
            daemon = DesktopNodeDaemon(cua_policy="alwaysAllow", cua_policies={"system.run": "alwaysAllow"})
            r_ok = daemon.invoke("shell.exec", {
                "command": "pwd && echo out_msg && echo err_msg >&2",
                "cwd": tmp,
                "timeout": 5,
            })
            self.assertTrue(r_ok["ok"])
            self.assertEqual(r_ok["exit_code"], 0)
            self.assertIn(str(Path(tmp).resolve()), r_ok["stdout"])
            self.assertIn("out_msg", r_ok["stdout"])
            self.assertIn("err_msg", r_ok["stderr"])

            # Non-zero exit code
            r_nz = daemon.invoke("shell.exec", {"command": "exit 7", "timeout": 5})
            self.assertFalse(r_nz["ok"])
            self.assertEqual(r_nz["exit_code"], 7)

            # Timeout termination
            r_to = daemon.invoke("shell.exec", {"command": "sleep 5", "timeout": 0.4})
            self.assertFalse(r_to["ok"])
            self.assertEqual(r_to["error"], "timeout")
            self.assertTrue(r_to["timed_out"])

            # Background job with incremental poll
            r_bg = daemon.invoke("shell.exec", {
                "command": "echo step1; sleep 0.2; echo step2",
                "cwd": tmp,
                "background": True,
                "timeout": 10,
            })
            self.assertTrue(r_bg["ok"])
            self.assertEqual(r_bg["state"], "running")
            jid = r_bg["job_id"]
            listed = daemon.invoke("shell.list")
            self.assertTrue(any(j["job_id"] == jid for j in listed["jobs"]))
            out = ""
            offset = 0
            for _ in range(25):
                p = daemon.invoke("shell.poll", {"job_id": jid, "stdout_offset": offset})
                out += p["stdout"]
                offset = p["stdout_offset"]
                if p["state"] == "exited":
                    break
                time.sleep(0.05)
            self.assertIn("step1", out)
            self.assertIn("step2", out)

            # Background job kill
            r_long = daemon.invoke("shell.exec", {"command": "sleep 30", "background": True, "timeout": 60})
            jid2 = r_long["job_id"]
            k = daemon.invoke("shell.kill", {"job_id": jid2})
            self.assertTrue(k["ok"])
            self.assertEqual(k["state"], "killed")

    def test_deep_link_parser(self):
        self.assertEqual(parse_deep_link("hatch://").kind, "focus")
        cb = parse_deep_link("hatch://connectors/oauth-callback?code=123")
        self.assertEqual(cb.kind, "oauth_callback")
        self.assertEqual(cb.params["code"], "123")
        self.assertEqual(parse_deep_link("hatch://unknown/route").kind, "ignored")
        self.assertEqual(parse_deep_link("endo-window://main?tab=settings").kind, "window")


if __name__ == "__main__":
    unittest.main()
