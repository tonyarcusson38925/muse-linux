import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from muse_linux.auth import AuthSession, VmInfo
from muse_linux.bridge import HatchBridge
from muse_linux.config import AppState, SecretStore
from muse_linux.node.daemon import DesktopNodeDaemon
from muse_linux.node.files import FileAccessPolicy


class TestBridge(unittest.TestCase):
    def test_ready_triggers_init_and_capabilities(self):
        calls = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            daemon = DesktopNodeDaemon(FileAccessPolicy([tmp]))
            bridge = HatchBridge(
                state,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                daemon=daemon,
                eval_js=calls.append,
                offline_preview=True,
                async_dispatch=False,
            )
            bridge.session = AuthSession(
                access_token="tok",
                account_session="acct-1",
                vms=[VmInfo(vm_id="1", vm_name="vm1", gateway_url="https://vm1.metaaivm.com", auth_token="vtok")],
            )
            res = bridge.handle_message({"action": "ready", "generation": 1})
            self.assertTrue(res["ok"])
            self.assertTrue(bridge.ready_received)
            self.assertTrue(any("window.endoHatch.init(" in c for c in calls))
            self.assertTrue(any("window.endoHatch.setComputerControlGeneration(" in c for c in calls))
            self.assertTrue(any("window.endoHatch.setDaemonCapabilities(" in c for c in calls))

            payload = bridge.build_init_payload()
            self.assertEqual(payload["shortcutSettings"], {"rows": [], "notices": [], "reference": []})
            self.assertTrue(payload["cuaSettings"]["authorizationReady"])
            self.assertGreaterEqual(len(payload["cuaSettings"]["osPermissions"]), 2)
            self.assertGreaterEqual(len(payload["cuaSettings"]["permissionRows"]), 2)
            self.assertIn("apps", payload["blockedAppsSettings"])
            self.assertIn("fullDiskAccess", payload["fileSystemAccessSettings"])
            self.assertEqual(payload["dictationSettings"]["permissions"]["microphone"], True)
            self.assertIsInstance(payload["dictationSettings"]["inputDevice"]["options"], list)

    def test_settings_tab_bridge_handlers(self):
        calls = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            bridge = HatchBridge(
                state,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                async_dispatch=False,
            )
            bridge.handle_message({"action": "accountsCenterEntrypointRequest", "id": 1})
            bridge.handle_message({"action": "museWalletCardsRequest", "id": 2, "accountSession": "a1"})
            bridge.handle_message({"action": "setCuaPermissionPolicy", "policy": "alwaysAllow"})
            bridge.handle_message({"action": "setCuaKeepScreenAwake", "enabled": True})
            bridge.handle_message({"action": "setDictationInputDevice", "uid": "mic-1"})
            bridge.handle_message({"action": "setFullDiskAccessEnabled", "enabled": True})
            self.assertEqual(state.cua_permission_policy, "alwaysAllow")
            self.assertTrue(state.cua_keep_screen_awake)
            self.assertEqual(state.dictation_input_device, "mic-1")
            joined = "\n".join(calls)
            for m in (
                "provideAccountsCenterEntrypoint",
                "provideMuseWalletCards",
                "setCuaSettings",
                "setDictationSettings",
                "setFileSystemAccessSettings",
            ):
                self.assertIn(f"window.endoHatch.{m}(", joined)

    def test_interactive_settings_persist_and_resolve(self):
        from muse_linux.assets import default_bundle

        calls = []
        theme_events = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            mock_bundle = MagicMock()
            mock_bundle.load_i18n.return_value = {"zh_CN": {"4C3f5w": "语言"}}
            bridge = HatchBridge(
                state,
                bundle=mock_bundle,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                on_theme_changed=lambda pref, dark: theme_events.append((pref, dark)),
                async_dispatch=False,
            )
            bridge.desktop.set_autostart = lambda enabled: True  # type: ignore[method-assign]

            bridge.handle_message({"action": "setLanguagePreference", "id": 10, "locale": "zh_CN"})
            self.assertEqual(state.locale, "zh_CN")
            bridge.handle_message({"action": "setRunOnStartup", "enabled": True})
            bridge.handle_message({"action": "setKeepAwake", "enabled": True})
            bridge.handle_message({"action": "setNotificationsEnabled", "enabled": False})
            bridge.handle_message({"action": "setShowFloatingButton", "enabled": True})
            bridge.handle_message({"action": "setShowMenuBarItem", "enabled": False})
            bridge.handle_message({"action": "setDictationMuteCues", "enabled": True})
            bridge.handle_message({"action": "themeChanged", "preference": "light", "isDark": False})
            bridge.handle_message({"action": "grantFolderAccess", "requestId": 11, "path": "/tmp/a"})
            bridge.handle_message({"action": "requestFileSystemAccessPermission", "permission": "fullDiskAccess", "expectedAction": "grant"})
            bridge.handle_message({"action": "setCuaPermissionPolicy", "id": "system.run", "policy": "alwaysDeny"})
            bridge.handle_message({"action": "setCuaPermissionPolicy", "id": "computer.control", "policy": "alwaysAllow"})

            self.assertTrue(state.dictation_mute_cues)
            self.assertTrue(state.full_disk_access_enabled)
            self.assertEqual(state.cua_policies["system.run"], "alwaysDeny")
            self.assertEqual(state.cua_policies["computer.control"], "alwaysAllow")
            self.assertEqual(theme_events, [("light", False)])
            joined = "\n".join(calls)
            self.assertIn("window.__HATCH_I18N__", joined)
            self.assertIn("window.endoHatch.provideLanguagePreference(10,", joined)
            self.assertIn("window.endoHatch.provideFolderAccessGrant(11,", joined)
            self.assertIn("window.endoHatch.setAppBehaviorSettings(", joined)

    def test_auth_account_recovery_and_vm_actions(self):
        calls = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            mock_auth = MagicMock()
            mock_auth.refresh_access_token.return_value = {"access_token": "new-tok"}
            mock_auth.fetch_vms.return_value = [
                VmInfo(vm_id="1", vm_name="vm1", gateway_url="https://vm1.metaaivm.com", auth_token="vtok2", notary_token="ntok2")
            ]
            mock_auth.wake_vm.return_value = {"state": "STARTING"}
            mock_auth.cold_lease_cvm.return_value = {"ok": True, "status": 200, "body": {}}
            mock_auth.fetch_subscription.return_value = {"ok": True, "status": 200, "body": {"tier": "pro"}}
            mock_auth.fetch_viewer_name.return_value = {"ok": True, "status": 200, "body": {"required": False}}
            mock_auth.save_viewer_name.return_value = {"ok": True, "status": 200, "body": {}}

            bridge = HatchBridge(
                state,
                auth_client=mock_auth,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                async_dispatch=False,
            )
            bridge.session = AuthSession(
                access_token="tok",
                refresh_token="rtok",
                account_session="acct-1",
                vms=[VmInfo(vm_id="1", vm_name="vm1", gateway_url="https://vm1.metaaivm.com", auth_token="vtok")],
            )

            bridge.handle_message({"action": "refreshToken", "id": 1, "accountSession": "acct-1"})
            bridge.handle_message({"action": "requestVmToken", "id": 2, "vmName": "vm1"})
            bridge.handle_message({"action": "vmWake", "id": 3, "vmId": "1"})
            bridge.handle_message({"action": "leaseCvm", "id": 4})
            bridge.handle_message({"action": "requestSubscription", "id": 5})
            bridge.handle_message({"action": "requestNameRequirement", "id": 6})
            bridge.handle_message({"action": "saveViewerName", "id": 7, "firstName": "Ada"})
            bridge.handle_message({"action": "requestPasskeyEligibility", "id": 8, "accountSession": "acct-1"})
            bridge.handle_message({"action": "storeRecoverySecret", "id": 9, "ownerId": "o1", "secret": "my-secret"})
            bridge.handle_message({"action": "getRecoverySecret", "id": 10, "ownerId": "o1"})
            bridge.handle_message({"action": "deriveCvmKey", "id": 11, "ownerId": "o1", "envId": "e1"})
            bridge.handle_message({"action": "clearRecoverySecret", "ownerId": "o1"})
            bridge.handle_message({"action": "selectVm", "vmName": "vm1"})

            joined = "\n".join(calls)
            for method in (
                "provideTokenRefresh",
                "provideVmToken",
                "provideVmWake",
                "provideCvmLease",
                "provideSubscription",
                "provideNameRequirement",
                "provideViewerNameSave",
                "providePasskeyUpsellResult",
                "provideRecoverySecret",
                "provideCvmDerivedKey",
                "setVmList",
                "updateToken",
            ):
                self.assertIn(f"window.endoHatch.{method}(", joined)

    def test_cookie_based_refresh_and_vm_token(self):
        calls = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            mock_auth = MagicMock()
            mock_auth.fetch_vm_token_via_cookies.return_value = {"token": "fresh-tok", "notary_token": "fresh-notary"}
            bridge = HatchBridge(
                state,
                auth_client=mock_auth,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                async_dispatch=False,
            )
            bridge.session = AuthSession(
                account_session="viewer-1",
                cookie_session=True,
                cookie_header="hatch_sess=abc",
                vms=[VmInfo(vm_id="1", vm_name="vm1", gateway_url="https://vm1.metaaivm.com", endpoint_url="wss://vm1.metaaivm.com/")],
            )
            bridge.handle_message({"action": "refreshToken", "id": 1, "accountSession": "viewer-1"})
            bridge.handle_message({"action": "requestVmToken", "id": 2, "vmName": "vm1"})
            joined = "\n".join(calls)
            self.assertIn('"gatewayUrl": "https://vm1.metaaivm.com"', joined)
            self.assertIn('"vmAuthToken": "fresh-tok"', joined)
            self.assertIn('"noiseNotaryToken": "fresh-notary"', joined)

    def test_recover_account_and_gateway_no_popup_when_authenticated(self):
        calls = []
        opened = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            mock_auth = MagicMock()
            vm = VmInfo(vm_id="1", vm_name="vm1", gateway_url="https://vm1.metaaivm.com", endpoint_url="wss://vm1.metaaivm.com/", auth_token="vtok")
            mock_auth.bootstrap_from_cookies.return_value = AuthSession(
                account_session="viewer-1",
                cookie_session=True,
                cookie_header="hatch_sess=abc",
                vms=[vm],
                selected_vm=vm,
            )
            mock_auth.fetch_vm_token_via_cookies.return_value = {"token": "fresh-tok", "notary_token": "fresh-notary"}
            bridge = HatchBridge(
                state,
                auth_client=mock_auth,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                on_open_auth=lambda: opened.append(True),
                async_dispatch=False,
            )
            bridge.session = AuthSession(
                account_session="viewer-1",
                cookie_session=True,
                cookie_header="hatch_sess=abc",
                vms=[vm],
                selected_vm=vm,
            )
            bridge.handle_message({"action": "recoverAccountSession", "id": 7, "accountSession": "viewer-1"})
            self.assertEqual(opened, [])
            joined = "\n".join(calls)
            self.assertIn("window.endoHatch.provideSessionRecovery(7,", joined)
            self.assertIn('"outcome": "validated"', joined)

            bridge.handle_message({"action": "gatewayRecoveryNeeded", "id": 8, "accountSession": "viewer-1"})
            joined = "\n".join(calls)
            self.assertIn("window.endoHatch.provideGatewayRecovery(8,", joined)
            self.assertIn('"status": "refreshed"', joined)

            # On transient error, still must not pop up AuthWindow
            mock_auth.bootstrap_from_cookies.side_effect = RuntimeError("network blip")
            bridge.handle_message({"action": "recoverAccountSession", "id": 9, "accountSession": "viewer-1"})
            self.assertEqual(opened, [])
            self.assertIn('"outcome": "indeterminate"', "\n".join(calls))

    def test_local_user_message_submission_and_turn_started(self):
        import json

        calls = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            state.save = lambda p=None: None  # type: ignore[method-assign]
            bridge = HatchBridge(
                state,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                async_dispatch=False,
            )
            bridge.session = AuthSession(account_session="acct-1")

            bridge.handle_message({
                "action": "localUserMessageSubmitted",
                "id": 1,
                "generation": 2,
                "accountSession": "acct-1",
                "cancellationGeneration": "1",
            })
            self.assertEqual(len(calls), 1)
            self.assertIn("provideLocalUserSubmission(1,", calls[0])
            self.assertIn('"phase": "prepared"', calls[0])
            payload_str = calls[0].split("provideLocalUserSubmission(1, ", 1)[1].rsplit(");", 1)[0]
            permit = json.loads(payload_str)["permit"]
            self.assertTrue(permit)

            bridge.handle_message({
                "action": "confirmLocalUserSubmission",
                "id": 1,
                "generation": 2,
                "accountSession": "acct-1",
                "permit": permit,
            })
            self.assertIn('"phase": "committed"', calls[1])
            self.assertIn('"cancellationGeneration": "2"', calls[1])

            bridge.handle_message({
                "action": "chatTurnStarted",
                "id": 3,
                "accountSession": "acct-1",
                "gatewayUrl": "https://vm1.metaaivm.com",
            })
            self.assertIn("provideChatTurnStarted(3,", calls[2])
            self.assertIn('"ok": true', calls[2])
            self.assertIn('"accountSession": "acct-1"', calls[2])
            bridge.handle_message({"action": "chatTurnStopped"})

    def test_folder_and_fatal_tracking(self):
        calls = []
        state = AppState()
        with tempfile.TemporaryDirectory() as tmp:
            orig_save = state.save
            state.save = lambda p=None: orig_save(Path(tmp) / "state.json")  # type: ignore[method-assign]
            bridge = HatchBridge(
                state,
                secret_store=SecretStore(Path(tmp) / "s.json", use_keyring=False),
                eval_js=calls.append,
                async_dispatch=False,
            )
            bridge.handle_message({"action": "grantFolderAccess", "path": "/tmp/demo"})
            self.assertIn("/tmp/demo", state.allowed_folders)
            bridge.handle_message({"action": "addBlockedFolder", "path": "/tmp/demo/secret"})
            self.assertIn("/tmp/demo/secret", state.blocked_folders)
            bridge.handle_message({"action": "removeAllowedFolder", "path": "/tmp/demo"})
            self.assertNotIn("/tmp/demo", state.allowed_folders)
            bridge.handle_message({"action": "embedFatal", "errorKind": "window.error", "message": "boom"})
            self.assertEqual(len(bridge.fatal_errors), 1)


if __name__ == "__main__":
    unittest.main()
