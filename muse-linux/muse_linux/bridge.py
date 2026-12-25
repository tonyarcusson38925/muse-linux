"""Complete endoHatch WebView <-> Native bridge handler."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .assets import AssetBundle
from .auth import AuthSession, HatchAuthClient, VmInfo
from .config import AppState, SecretStore
from .cvm import derive_cvm_luks_key
from .dictation import DictationSession
from .node.daemon import DesktopNodeDaemon
from .node.desktop import LinuxDesktop

log = logging.getLogger("muse_linux.bridge")

_QUIET_ACTIONS = frozenset({
    "logMetaConfigExposure",
    "telemetryBatch",
    "onboardingEvent",
    "bootSkeletonVisible",
    "agentStatus",
    "windowDragRegions",
    "modelLockState",
    "registerDictationComposer",
    "unregisterDictationComposer",
    "chatThemeChanged",
    "clearReplyContext",
    "approvalStatus",
    "approvalSurfaceReady",
    "uiControlCommands",
    "settingsThemeChanged",
})


class HatchBridge:
    """Handles messages posted to `window.webkit.messageHandlers.endoHatch`
    and invokes methods on `window.endoHatch`.
    """

    def __init__(
        self,
        state: AppState,
        bundle: AssetBundle | None = None,
        *,
        auth_client: HatchAuthClient | None = None,
        secret_store: SecretStore | None = None,
        daemon: DesktopNodeDaemon | None = None,
        eval_js: Callable[[str], None] | None = None,
        on_open_auth: Callable[[], None] | None = None,
        on_logout: Callable[[], None] | None = None,
        on_theme_changed: Callable[..., None] | None = None,
        on_pick_folder: Callable[[Callable[[str | None], None]], None] | None = None,
        on_pick_app: Callable[[Callable[[str | None], None]], None] | None = None,
        on_ready: Callable[[dict[str, Any]], None] | None = None,
        on_connection_state: Callable[[str, str], None] | None = None,
        on_reload: Callable[[], None] | None = None,
        on_authorize_cua: Callable[[], None] | None = None,
        on_vm_session_ready: Callable[[AuthSession], None] | None = None,
        desktop: LinuxDesktop | None = None,
        offline_preview: bool = False,
        async_dispatch: bool = True,
    ) -> None:
        self.state = state
        self.bundle = bundle
        self.auth_client = auth_client
        self.secrets = secret_store or (auth_client.secrets if auth_client else SecretStore())
        self.daemon = daemon
        self.eval_js = eval_js or (lambda _js: None)
        self.on_open_auth = on_open_auth
        self.on_logout = on_logout
        self.on_theme_changed = on_theme_changed
        self.on_pick_folder = on_pick_folder
        self.on_pick_app = on_pick_app
        self.on_ready = on_ready
        self.on_connection_state = on_connection_state
        self.on_reload = on_reload
        self.on_authorize_cua = on_authorize_cua
        self.on_vm_session_ready = on_vm_session_ready
        self.desktop = desktop or LinuxDesktop()
        self.offline_preview = offline_preview
        self.async_dispatch = async_dispatch

        self.session: AuthSession | None = None
        self.ready_received = False
        self.defer_init = False
        self.fatal_errors: list[dict[str, Any]] = []
        self.debug_logs: list[str] = []
        self.action_counts: dict[str, int] = {}
        self._dictation: DictationSession | None = None
        self.boot_generation = 1
        self._cancellation_gen = 1
        self._pending_submissions: dict[str, int] = {}

    def _run_bg(self, fn: Callable[[], None]) -> None:
        if self.async_dispatch:
            threading.Thread(target=fn, daemon=True).start()
        else:
            fn()

    def _active_vm(self, sess: AuthSession | None = None) -> VmInfo | None:
        s = sess or self.session
        if not s:
            return None
        if s.selected_vm is not None:
            return s.selected_vm
        if self.state.selected_vm_name:
            for vm in s.vms:
                if vm.vm_name == self.state.selected_vm_name:
                    return vm
        return s.vms[0] if s.vms else None

    def _build_app_behavior_settings(self) -> dict[str, Any]:
        return {
            "runOnStartup": self.state.run_on_startup,
            "startupChangePending": False,
            "startupManaged": False,
            "keepAwake": self.state.keep_awake,
            "notificationsEnabled": self.state.notifications_enabled,
            "showFloatingButton": self.state.show_floating_button,
            "showMenuBarItem": self.state.show_menu_bar_item,
        }

    def _build_file_system_settings(self) -> dict[str, Any]:
        fda = self.state.full_disk_access_enabled
        return {
            "fullDiskAccess": {
                "available": True,
                "authorization": "granted" if fda else "denied",
                "usable": fda,
                "requiresRestart": False,
            },
            "appFolderGrants": False,
            "allowedFolders": [
                {"path": p, "name": Path(p).name or p, "displayPath": p, "iconDataUrl": ""}
                for p in self.state.allowed_folders
            ],
            "blockedFolders": [
                {"path": p, "name": Path(p).name or p, "displayPath": p, "iconDataUrl": ""}
                for p in self.state.blocked_folders
            ],
            "blockedFoldersLoading": False,
            "blockedFolderError": False,
        }

    def _sync_daemon_policy(self) -> None:
        if self.daemon is None:
            return
        from .node.files import FileAccessPolicy

        allowed = list(self.state.allowed_folders)
        if self.state.full_disk_access_enabled and "/" not in allowed:
            allowed.append("/")
        self.daemon.policy = FileAccessPolicy(allowed, self.state.blocked_folders)
        self.daemon.files.policy = self.daemon.policy
        self.daemon.blocked_apps = list(self.state.blocked_apps)
        self.daemon.cua_policy = self.state.cua_permission_policy
        self.daemon.cua_policies = dict(self.state.cua_policies)

    def _normalize_cua_policy(self, policy: str) -> str:
        if policy == "allow":
            return "alwaysAllow"
        if policy == "deny":
            return "alwaysDeny"
        if policy in ("ask", "alwaysAllow", "alwaysDeny"):
            return policy
        return "ask"

    def _build_cua_settings(self) -> dict[str, Any]:
        default_policy = self._normalize_cua_policy(self.state.cua_permission_policy)
        cc_policy = self._normalize_cua_policy(self.state.cua_policies.get("computer.control", default_policy))
        sr_policy = self._normalize_cua_policy(self.state.cua_policies.get("system.run", default_policy))
        portal_authorized = bool(self.daemon.portal.is_authorized) if self.daemon is not None else True
        portal_available = bool(self.daemon.portal.is_available()) if self.daemon is not None else True
        return {
            "authorizationReady": True,
            "keepScreenAwake": self.state.cua_keep_screen_awake,
            "osPermissions": [
                {
                    "id": "accessibility",
                    "granted": portal_authorized,
                    "isUsable": portal_authorized,
                    "isAvailable": portal_available,
                    "requiresRestart": False,
                },
                {
                    "id": "screenRecording",
                    "granted": portal_authorized,
                    "isUsable": portal_authorized,
                    "isAvailable": portal_available,
                    "requiresRestart": False,
                },
            ],
            "permissionRows": [
                {
                    "id": "computer.control",
                    "label": "Computer control",
                    "policy": cc_policy,
                    "policies": ["ask", "alwaysAllow", "alwaysDeny"],
                },
                {
                    "id": "system.run",
                    "label": "Run commands",
                    "policy": sr_policy,
                    "policies": ["ask", "alwaysAllow", "alwaysDeny"],
                },
            ],
            "alwaysAllowedApps": [],
        }

    def _build_blocked_apps_settings(self) -> dict[str, Any]:
        return {
            "apps": [
                {
                    "bundleID": a,
                    "name": Path(a).stem or a,
                    "displayFilename": Path(a).name or a,
                    "source": "user",
                    "iconDataUrl": "",
                }
                for a in self.state.blocked_apps
            ]
        }

    def _build_shortcut_settings(self) -> dict[str, Any]:
        return {
            "rows": [],
            "notices": [],
            "reference": [],
        }

    def _build_dictation_settings(self) -> dict[str, Any]:
        return {
            "permissions": {"microphone": True, "accessibility": True},
            "inputDevice": {
                "value": self.state.dictation_input_device or "",
                "options": self.desktop.list_audio_inputs(),
            },
            "autoSend": self.state.dictation_auto_send,
            "muteCues": self.state.dictation_mute_cues,
            "streaming": self.state.dictation_streaming,
            "voiceCommand": None,
        }

    def build_init_payload(self, session: AuthSession | None = None) -> dict[str, Any]:
        sess = session or self.session
        vm = self._active_vm(sess)

        mc_raw = self.bundle.load_metaconfig() if self.bundle else {}
        mc_values = mc_raw.get("values", {}) if isinstance(mc_raw, dict) else {}
        if not isinstance(mc_values, dict):
            mc_values = {}

        acct = sess.account_session if sess and sess.account_session else ("offline-preview" if self.offline_preview else None)
        viewer_key = (sess.owner_id or sess.account_session) if sess and (sess.owner_id or sess.account_session) else None
        return {
            "platform": "linux",
            "hostCapabilities": {
                "deviceNoun": "pc",
                "settingsApp": "systemSettings",
                "fileAccess": {
                    "grant": "inApp",
                    "appPermissions": False,
                    "blockedFoldersNeedAccess": False,
                },
                "replaceVm": True,
                "oauthCallbackClient": None,
                "scrollerRepaint": False,
                "accountLinkWindow": False,
            },
            "surface": "full-app",
            "nodeId": self.state.node_id,
            "displayName": self.state.display_name,
            "viewerLocale": self.state.locale,
            "accountSession": acct,
            "subscriptionViewerKey": viewer_key,
            "layoutViewerKey": viewer_key,
            "ownerId": sess.owner_id if sess else None,
            "telemetryOwnerId": sess.owner_id if sess else None,
            "cookieSession": bool(sess.cookie_session) if sess else False,
            "gatewayUrl": vm.gateway_url if vm else "https://hatch.metaaivm.com",
            "vmName": vm.vm_name if vm else "",
            "vmId": vm.vm_id if vm else None,
            "vmState": vm.vm_state if vm else "UNKNOWN",
            "vmAuthToken": vm.auth_token if vm else "",
            "authTokenExpiresAt": sess.expires_at if sess else None,
            "noiseNotaryToken": vm.notary_token if vm else None,
            "vms": [v.to_bridge_dict() for v in sess.vms] if sess else [],
            "metaConfig": {"values": mc_values, "hostFlags": {}},
            "appBehaviorSettings": self._build_app_behavior_settings(),
            "fileSystemAccessSettings": self._build_file_system_settings(),
            "cuaSettings": self._build_cua_settings(),
            "blockedAppsSettings": self._build_blocked_apps_settings(),
            "shortcutSettings": self._build_shortcut_settings(),
            "dictationSettings": self._build_dictation_settings(),
            "systemPermissions": None,
            "localConnectors": [],
            "updateStatus": {
                "appVersion": __version__,
                "appBuild": "linux-0.1.0",
                "state": "idle",
            },
            "durablePreferences": dict(self.state.durable_preferences),
            "durableCaches": dict(self.state.durable_caches),
            "nativeSettingsWindow": False,
            "nativeVoiceCall": {"status": "unavailable"},
            "attended": True,
            "present": True,
            "engaged": True,
            "automaticVmWakeAllowed": True,
        }

    def call_web(self, method: str, *args: Any) -> None:
        import json

        encoded = ", ".join(json.dumps(a, ensure_ascii=False) for a in args)
        js = f"window.endoHatch && typeof window.endoHatch.{method} === 'function' && window.endoHatch.{method}({encoded});"
        self.eval_js(js)

    def send_init(self, session: AuthSession | None = None) -> None:
        if session is not None:
            self.session = session
        payload = self.build_init_payload(self.session)
        self.call_web("init", payload)
        acct = payload.get("accountSession")
        if acct:
            self.call_web("setComputerControlGeneration", {
                "generation": self.boot_generation,
                "accountSession": acct,
                "cancellationGeneration": str(self._cancellation_gen),
            })
        self.publish_daemon_capabilities()

    def publish_daemon_capabilities(self) -> None:
        if not self.daemon:
            return
        sess = self.session
        acct = (sess.account_session if sess and sess.account_session else ("offline-preview" if self.offline_preview else ""))
        vm = self._active_vm(sess)
        if not acct or not vm:
            return
        self.call_web("setDaemonCapabilities", acct, vm.gateway_url, vm.vm_name, self.daemon.capabilities())

    def shutdown(self) -> None:
        if self._dictation is not None:
            self._dictation.cancel()
            self._dictation = None
        if self.daemon is not None:
            self.daemon.stop()

    def handle_message(self, raw_msg: dict[str, Any] | str) -> dict[str, Any]:
        import json

        msg = json.loads(raw_msg) if isinstance(raw_msg, str) else raw_msg
        if not isinstance(msg, dict):
            return {"ok": False, "error": "invalid_message"}

        action = str(msg.get("action") or "")
        self.action_counts[action] = self.action_counts.get(action, 0) + 1

        handler = getattr(self, f"_on_{action}", None)
        if handler is not None:
            return handler(msg)

        if action in _QUIET_ACTIONS:
            return {"ok": True}

        log.debug("Unhandled endoHatch action: %s keys=%s", action, list(msg.keys()))
        return {"ok": True, "unhandled": True}

    def _on_ready(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.ready_received = True
        gen = msg.get("generation")
        if isinstance(gen, int) and gen > 0:
            self.boot_generation = gen
        log.info("Frontend endoHatch ready (generation=%s, defer_init=%s)", gen, self.defer_init)
        if self.on_ready:
            self.on_ready(msg)
        if not self.defer_init:
            self.send_init(self.session)
        return {"ok": True}

    def _on_debugLog(self, msg: dict[str, Any]) -> dict[str, Any]:
        text = str(msg.get("message") or "")
        self.debug_logs.append(text)
        log.info("[web] %s", text)
        return {"ok": True}

    def _on_embedFatal(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.fatal_errors.append(dict(msg))
        log.error("[web FATAL] kind=%s type=%s msg=%s", msg.get("errorKind"), msg.get("errorType"), msg.get("message"))
        return {"ok": True}

    def _on_embedRootFailed(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.fatal_errors.append(dict(msg))
        log.error("[web ROOT FAILED] %s", msg)
        return {"ok": True}

    def _on_openLink(self, msg: dict[str, Any]) -> dict[str, Any]:
        url = str(msg.get("url") or msg.get("href") or "")
        if url.startswith(("https://", "http://")):
            self.desktop.open_url(url)
        return {"ok": True}

    def _on_openFile(self, msg: dict[str, Any]) -> dict[str, Any]:
        path = str(msg.get("path") or "")
        if path:
            self.desktop.open_url(path)
        return {"ok": True}

    def _on_logout(self, _msg: dict[str, Any]) -> dict[str, Any]:
        self.session = None
        if self.on_logout:
            self.on_logout()
        return {"ok": True}

    def _on_recoverAccountSession(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        acct = msg.get("accountSession") or (self.session.account_session if self.session else None)
        if self.session is not None and self.session.is_authenticated:
            def _work() -> None:
                assert self.session is not None
                outcome = "validated"
                try:
                    if self.auth_client is not None:
                        if self.session.cookie_header:
                            hydrated = self.auth_client.bootstrap_from_cookies(self.session.cookie_header)
                            self.session = hydrated
                            vm = self._active_vm(hydrated)
                            if vm is not None:
                                self.call_web("setVmList", [v.to_bridge_dict() for v in hydrated.vms])
                                self.call_web("updateToken", vm.auth_token, hydrated.expires_at, vm.notary_token)
                        elif self.session.refresh_token:
                            data = self.auth_client.refresh_access_token(self.session.refresh_token)
                            new_tok = str(data.get("access_token") or self.session.access_token)
                            self.session.access_token = new_tok
                            self.auth_client.save_session(self.session)
                            vms = self.auth_client.fetch_vms(new_tok)
                            if vms:
                                self.session.vms = vms
                                self.session.selected_vm = vms[0]
                                self.call_web("setVmList", [v.to_bridge_dict() for v in vms])
                                self.call_web("updateToken", vms[0].auth_token, self.session.expires_at, vms[0].notary_token)
                except Exception as exc:
                    log.warning("Silent session recovery failed: %s", exc)
                    outcome = "indeterminate"
                if req_id is not None:
                    self.call_web("provideSessionRecovery", req_id, {
                        "accountSession": acct,
                        "outcome": outcome,
                    })

            self._run_bg(_work)
            return {"ok": True}

        if req_id is not None:
            self.call_web("provideSessionRecovery", req_id, {
                "accountSession": acct,
                "outcome": "cancelled",
            })
        if self.on_open_auth:
            self.on_open_auth()
        return {"ok": True}

    def _on_gatewayRecoveryNeeded(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        acct = msg.get("accountSession") or (self.session.account_session if self.session else None)
        if not self.auth_client or not self.session or not self.session.is_authenticated:
            if req_id is not None:
                self.call_web("provideGatewayRecovery", req_id, {
                    "accountSession": acct,
                    "status": "unavailable",
                })
            return {"ok": True}

        def _work() -> None:
            assert self.auth_client is not None and self.session is not None
            status = "unavailable"
            try:
                if self.session.cookie_header:
                    vm = self._active_vm(self.session)
                    if vm is not None:
                        tok_data = self.auth_client.fetch_vm_token_via_cookies(
                            self.session.cookie_header,
                            vm.endpoint_url or vm.gateway_url,
                            vm.vm_name,
                            force_refresh=True,
                        )
                        vm.auth_token = str(tok_data.get("token") or "")
                        if tok_data.get("notary_token"):
                            vm.notary_token = str(tok_data["notary_token"])
                        self.call_web("updateToken", vm.auth_token, self.session.expires_at, vm.notary_token)
                        status = "refreshed"
                elif self.session.refresh_token:
                    data = self.auth_client.refresh_access_token(self.session.refresh_token)
                    new_tok = str(data.get("access_token") or self.session.access_token)
                    self.session.access_token = new_tok
                    self.auth_client.save_session(self.session)
                    vms = self.auth_client.fetch_vms(new_tok)
                    if vms:
                        self.session.vms = vms
                        self.session.selected_vm = vms[0]
                        self.call_web("updateToken", vms[0].auth_token, self.session.expires_at, vms[0].notary_token)
                        status = "refreshed"
            except Exception as exc:
                log.warning("Gateway recovery refresh failed: %s", exc)
                status = "failed"
            if req_id is not None:
                self.call_web("provideGatewayRecovery", req_id, {
                    "accountSession": acct,
                    "status": status,
                })

        self._run_bg(_work)
        return {"ok": True}

    def _on_revalidateAccount(self, msg: dict[str, Any]) -> dict[str, Any]:
        if not self.auth_client or not self.session:
            return {"ok": True, "reauth": False}
        if not self.session.refresh_token and not self.session.cookie_header:
            return {"ok": True, "reauth": False}
        acct = msg.get("accountSession") or self.session.account_session

        def _work() -> None:
            assert self.auth_client is not None and self.session is not None
            try:
                if self.session.cookie_header:
                    hydrated = self.auth_client.bootstrap_from_cookies(self.session.cookie_header)
                    self.session = hydrated
                    vm = self._active_vm(hydrated)
                    if vm is not None:
                        self.call_web("setVmList", [v.to_bridge_dict() for v in hydrated.vms])
                        self.call_web("updateToken", vm.auth_token, hydrated.expires_at, vm.notary_token)
                    return
                data = self.auth_client.refresh_access_token(self.session.refresh_token or "")
                new_tok = str(data.get("access_token") or self.session.access_token)
                self.session.access_token = new_tok
                self.auth_client.save_session(self.session)
                vms = self.auth_client.fetch_vms(new_tok)
                if vms:
                    self.session.vms = vms
                    self.session.selected_vm = vms[0]
                    self.call_web("setVmList", [v.to_bridge_dict() for v in vms])
                    self.call_web("updateToken", vms[0].auth_token, self.session.expires_at, vms[0].notary_token)
            except Exception as exc:
                log.warning("revalidateAccount failed for %s: %s", acct, exc)

        self._run_bg(_work)
        return {"ok": True}

    def _on_themeChanged(self, msg: dict[str, Any]) -> dict[str, Any]:
        pref = str(msg.get("preference") or msg.get("theme") or "system")
        is_dark = msg.get("isDark")
        self.state.theme = pref
        self.state.save()
        if self.on_theme_changed:
            try:
                self.on_theme_changed(pref, is_dark)
            except TypeError:
                self.on_theme_changed(pref)
        return {"ok": True}

    def _on_setDurablePreference(self, msg: dict[str, Any]) -> dict[str, Any]:
        key = msg.get("key")
        if isinstance(key, str) and key:
            self.state.durable_preferences[key] = msg.get("value")
            self.state.save()
        return {"ok": True}

    def _on_setDurableCache(self, msg: dict[str, Any]) -> dict[str, Any]:
        key = msg.get("key")
        if isinstance(key, str) and key:
            self.state.durable_caches[key] = msg.get("value")
            self.state.save()
        return {"ok": True}

    def _inject_i18n_locale(self, locale: str) -> None:
        if not self.bundle:
            return
        import json

        data = self.bundle.load_i18n(locale)
        norm = locale.replace("-", "_")
        payload = json.dumps(data, ensure_ascii=False)
        js = (
            "window.__HATCH_I18N__ = window.__HATCH_I18N__ || {};"
            f"window.__HATCH_I18N__[{json.dumps(locale)}] = {payload};"
            f"window.__HATCH_I18N__[{json.dumps(norm)}] = {payload};"
        )
        self.eval_js(js)

    def _on_setLanguagePreference(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        locale = msg.get("locale") or msg.get("language")
        changed = False
        if isinstance(locale, str) and locale:
            changed = locale != self.state.locale
            self.state.locale = locale
            self.state.save()
            self._inject_i18n_locale(locale)
        if req_id is not None:
            self.call_web("provideLanguagePreference", req_id, {"ok": True})
        if changed and self.on_reload:
            self.on_reload()
        return {"ok": True}

    def _on_setNotificationsEnabled(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.notifications_enabled = bool(msg.get("enabled", True))
        self.state.save()
        self.call_web("setAppBehaviorSettings", self._build_app_behavior_settings())
        return {"ok": True}

    def _on_setKeepAwake(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.keep_awake = bool(msg.get("enabled", False))
        self.state.save()
        self.call_web("setAppBehaviorSettings", self._build_app_behavior_settings())
        return {"ok": True}

    def _on_setRunOnStartup(self, msg: dict[str, Any]) -> dict[str, Any]:
        enabled = bool(msg.get("enabled", False))
        self.state.run_on_startup = enabled
        self.state.save()
        self.desktop.set_autostart(enabled)
        self.call_web("setAppBehaviorSettings", self._build_app_behavior_settings())
        return {"ok": True}

    def _on_setShowFloatingButton(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.show_floating_button = bool(msg.get("enabled", False))
        self.state.save()
        self.call_web("setAppBehaviorSettings", self._build_app_behavior_settings())
        return {"ok": True}

    def _on_setShowMenuBarItem(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.show_menu_bar_item = bool(msg.get("enabled", True))
        self.state.save()
        self.call_web("setAppBehaviorSettings", self._build_app_behavior_settings())
        return {"ok": True}

    def _on_grantFolderAccess(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("requestId") if msg.get("requestId") is not None else msg.get("id")
        path = msg.get("path")
        if isinstance(path, str) and path:
            if path not in self.state.allowed_folders:
                self.state.allowed_folders.append(path)
                self.state.save()
            self._sync_daemon_policy()
            self._push_file_settings()
            if req_id is not None:
                self.call_web("provideFolderAccessGrant", req_id, {
                    "status": "granted",
                    "path": path,
                    "name": Path(path).name or path,
                })
        elif self.on_pick_folder:
            def _picked(folder: str | None) -> None:
                if folder:
                    if folder not in self.state.allowed_folders:
                        self.state.allowed_folders.append(folder)
                        self.state.save()
                    self._sync_daemon_policy()
                    self._push_file_settings()
                    if req_id is not None:
                        self.call_web("provideFolderAccessGrant", req_id, {
                            "status": "granted",
                            "path": folder,
                            "name": Path(folder).name or folder,
                        })
                elif req_id is not None:
                    self.call_web("provideFolderAccessGrant", req_id, {"status": "cancelled"})
            self.on_pick_folder(_picked)
        elif req_id is not None:
            self.call_web("provideFolderAccessGrant", req_id, {"status": "unavailable"})
        return {"ok": True}

    def _on_removeAllowedFolder(self, msg: dict[str, Any]) -> dict[str, Any]:
        path = msg.get("path")
        if isinstance(path, str) and path in self.state.allowed_folders:
            self.state.allowed_folders.remove(path)
            self.state.save()
            self._sync_daemon_policy()
            self._push_file_settings()
        return {"ok": True}

    def _on_addBlockedFolder(self, msg: dict[str, Any]) -> dict[str, Any]:
        path = msg.get("path")
        if isinstance(path, str) and path:
            if path not in self.state.blocked_folders:
                self.state.blocked_folders.append(path)
                self.state.save()
            self._sync_daemon_policy()
            self._push_file_settings()
        elif self.on_pick_folder:
            def _picked(folder: str | None) -> None:
                if folder and folder not in self.state.blocked_folders:
                    self.state.blocked_folders.append(folder)
                    self.state.save()
                self._sync_daemon_policy()
                self._push_file_settings()
            self.on_pick_folder(_picked)
        return {"ok": True}

    def _on_removeBlockedFolder(self, msg: dict[str, Any]) -> dict[str, Any]:
        path = msg.get("path")
        if isinstance(path, str) and path in self.state.blocked_folders:
            self.state.blocked_folders.remove(path)
            self.state.save()
            self._sync_daemon_policy()
            self._push_file_settings()
        return {"ok": True}

    def _on_setFullDiskAccessEnabled(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.full_disk_access_enabled = bool(msg.get("enabled", False))
        self.state.save()
        self._sync_daemon_policy()
        self._push_file_settings()
        return {"ok": True}

    def _on_requestFileSystemAccessPermission(self, msg: dict[str, Any]) -> dict[str, Any]:
        perm = msg.get("permission")
        expected = msg.get("expectedAction")
        if perm == "fullDiskAccess":
            self.state.full_disk_access_enabled = (expected != "revoke")
            self.state.save()
            self._sync_daemon_policy()
            self._push_file_settings()
        return {"ok": True}

    def _on_setCuaPermissionPolicy(self, msg: dict[str, Any]) -> dict[str, Any]:
        policy = msg.get("policy")
        perm_id = msg.get("id")
        if isinstance(policy, str) and policy in ("ask", "alwaysAllow", "alwaysDeny", "allow", "deny"):
            norm = self._normalize_cua_policy(policy)
            if isinstance(perm_id, str) and perm_id:
                self.state.cua_policies[perm_id] = norm
            else:
                self.state.cua_permission_policy = norm
                self.state.cua_policies["computer.control"] = norm
                self.state.cua_policies["system.run"] = norm
            self.state.cua_permission_policy = self.state.cua_policies.get("computer.control", norm)
            self.state.save()
            self._sync_daemon_policy()
            self.call_web("setCuaSettings", self._build_cua_settings())
            if (
                self.state.cua_policies.get("computer.control") == "alwaysAllow"
                and self.on_authorize_cua is not None
                and self.daemon is not None
                and not self.daemon.portal.is_authorized
            ):
                self._run_bg(self.on_authorize_cua)
        return {"ok": True}

    def _on_openCuaSystemSettings(self, _msg: dict[str, Any]) -> dict[str, Any]:
        if self.on_authorize_cua is not None:
            self._run_bg(self.on_authorize_cua)
        return {"ok": True}

    def _on_openCuaSnapshotPreview(self, _msg: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True}

    def _on_restartForCuaPermission(self, _msg: dict[str, Any]) -> dict[str, Any]:
        if self.on_authorize_cua is not None:
            self._run_bg(self.on_authorize_cua)
        return {"ok": True}

    def _on_setCuaKeepScreenAwake(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.cua_keep_screen_awake = bool(msg.get("enabled", False))
        self.state.save()
        self.call_web("setCuaSettings", self._build_cua_settings())
        return {"ok": True}

    def _on_addBlockedApp(self, msg: dict[str, Any]) -> dict[str, Any]:
        app = msg.get("app") or msg.get("name") or msg.get("bundleID")
        if isinstance(app, str) and app:
            if app not in self.state.blocked_apps:
                self.state.blocked_apps.append(app)
                self.state.save()
                self._sync_daemon_policy()
                self.call_web("setBlockedAppsSettings", self._build_blocked_apps_settings())
        elif self.on_pick_app:
            def _picked(selected: str | None) -> None:
                if selected and selected not in self.state.blocked_apps:
                    self.state.blocked_apps.append(selected)
                    self.state.save()
                    self._sync_daemon_policy()
                    self.call_web("setBlockedAppsSettings", self._build_blocked_apps_settings())
            self.on_pick_app(_picked)
        return {"ok": True}

    def _on_removeBlockedApp(self, msg: dict[str, Any]) -> dict[str, Any]:
        app = msg.get("app") or msg.get("name") or msg.get("bundleID")
        if isinstance(app, str) and app in self.state.blocked_apps:
            self.state.blocked_apps.remove(app)
            self.state.save()
            self._sync_daemon_policy()
            self.call_web("setBlockedAppsSettings", self._build_blocked_apps_settings())
        return {"ok": True}

    def _on_setLocalBrowserEnabled(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.local_browser_enabled = bool(msg.get("enabled", False))
        self.state.save()
        return {"ok": True}

    def _on_setDictationAutoSend(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.dictation_auto_send = bool(msg.get("enabled", False))
        self.state.save()
        self.call_web("setDictationSettings", self._build_dictation_settings())
        return {"ok": True}

    def _on_setDictationStreaming(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.dictation_streaming = bool(msg.get("enabled", True))
        self.state.save()
        self.call_web("setDictationSettings", self._build_dictation_settings())
        return {"ok": True}

    def _on_setDictationInputDevice(self, msg: dict[str, Any]) -> dict[str, Any]:
        uid = msg.get("uid")
        self.state.dictation_input_device = str(uid) if uid else None
        self.state.save()
        self.call_web("setDictationSettings", self._build_dictation_settings())
        return {"ok": True}

    def _on_setDictationMuteCues(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.state.dictation_mute_cues = bool(msg.get("enabled", False))
        self.state.save()
        self.call_web("setDictationSettings", self._build_dictation_settings())
        return {"ok": True}

    def _on_refreshAppBehaviorSettings(self, _msg: dict[str, Any]) -> dict[str, Any]:
        self.call_web("setAppBehaviorSettings", self._build_app_behavior_settings())
        return {"ok": True}

    def _on_refreshDictationSettings(self, _msg: dict[str, Any]) -> dict[str, Any]:
        self.call_web("setDictationSettings", self._build_dictation_settings())
        return {"ok": True}

    def _on_refreshLocalConnectors(self, _msg: dict[str, Any]) -> dict[str, Any]:
        self.call_web("setLocalConnectors", [])
        return {"ok": True}

    def _on_checkForUpdates(self, _msg: dict[str, Any]) -> dict[str, Any]:
        self.call_web("setUpdateStatus", {
            "appVersion": __version__,
            "appBuild": "linux-0.1.0",
            "state": "idle",
        })
        return {"ok": True}

    def _on_accountsCenterEntrypointRequest(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is not None:
            self.call_web("provideAccountsCenterEntrypoint", req_id, {"ok": False, "error": "unavailable"})
        return {"ok": True}

    def _on_accountsCenterLinkRequest(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is not None:
            self.call_web("provideAccountsCenterLink", req_id, {"ok": False, "error": "unavailable"})
        return {"ok": True}

    def _on_museWalletCardsRequest(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is not None:
            acct = msg.get("accountSession") or (self.session.account_session if self.session else None)
            self.call_web("provideMuseWalletCards", req_id, {
                "requestSession": acct,
                "status": "not_needed",
            })
        return {"ok": True}

    # --- Auth, Token, VM & Account APIs ---

    def _on_requestPasskeyEligibility(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is not None:
            self.call_web("providePasskeyUpsellResult", req_id, {
                "accountSession": msg.get("accountSession"),
                "status": "unavailable",
            })
        return {"ok": True}

    def _on_createPasskey(self, msg: dict[str, Any]) -> dict[str, Any]:
        return self._on_requestPasskeyEligibility(msg)

    def _on_refreshToken(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        acct = msg.get("accountSession") or (self.session.account_session if self.session else None)
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or (not self.session.refresh_token and not self.session.cookie_header):
            self.call_web("provideTokenRefresh", req_id, {"accountSession": acct, "ok": False, "error": "no_refresh_token"})
            return {"ok": True}

        def _work() -> None:
            assert self.auth_client is not None and self.session is not None
            try:
                if self.session.cookie_header and not self.session.refresh_token:
                    vm = self._active_vm(self.session)
                    if vm is None:
                        self.call_web("provideTokenRefresh", req_id, {"accountSession": acct, "ok": False, "error": "no_vms"})
                        return
                    tok_data = self.auth_client.fetch_vm_token_via_cookies(
                        self.session.cookie_header,
                        vm.endpoint_url or vm.gateway_url,
                        vm.vm_name,
                        force_refresh=True,
                    )
                    vm.auth_token = str(tok_data.get("token") or "")
                    if tok_data.get("notary_token"):
                        vm.notary_token = str(tok_data["notary_token"])
                    self.call_web("provideTokenRefresh", req_id, {
                        "accountSession": acct,
                        "ok": True,
                        "gatewayUrl": vm.gateway_url,
                        "vmAuthToken": vm.auth_token,
                        "authTokenExpiresAt": self.session.expires_at,
                        "noiseNotaryToken": vm.notary_token,
                    })
                    return

                data = self.auth_client.refresh_access_token(self.session.refresh_token or "")
                new_tok = str(data.get("access_token") or self.session.access_token)
                self.session.access_token = new_tok
                self.auth_client.save_session(self.session)
                vms = self.auth_client.fetch_vms(new_tok)
                if vms:
                    self.session.vms = vms
                    vm = vms[0]
                    self.session.selected_vm = vm
                    self.call_web("provideTokenRefresh", req_id, {
                        "accountSession": acct,
                        "ok": True,
                        "gatewayUrl": vm.gateway_url,
                        "vmAuthToken": vm.auth_token,
                        "authTokenExpiresAt": self.session.expires_at,
                        "noiseNotaryToken": vm.notary_token,
                    })
                else:
                    self.call_web("provideTokenRefresh", req_id, {"accountSession": acct, "ok": False, "error": "no_vms"})
            except Exception as exc:
                self.call_web("provideTokenRefresh", req_id, {"accountSession": acct, "ok": False, "error": str(exc)})

        self._run_bg(_work)
        return {"ok": True}

    def _on_requestVmToken(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        vm_name = msg.get("vmName")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or (not self.session.access_token and not self.session.cookie_header):
            self.call_web("provideVmToken", req_id, {"ok": False, "error": "unauthenticated"})
            return {"ok": True}

        def _work() -> None:
            assert self.auth_client is not None and self.session is not None
            try:
                if self.session.cookie_header:
                    target = next((v for v in self.session.vms if v.vm_name == vm_name), self._active_vm(self.session))
                    if not target:
                        self.session = self.auth_client.bootstrap_from_cookies(self.session.cookie_header)
                        target = next((v for v in self.session.vms if v.vm_name == vm_name), self._active_vm(self.session))
                    if not target:
                        self.call_web("provideVmToken", req_id, {"ok": False, "error": "vm_not_found"})
                        return
                    tok_data = self.auth_client.fetch_vm_token_via_cookies(
                        self.session.cookie_header,
                        target.endpoint_url or target.gateway_url,
                        target.vm_name,
                    )
                    target.auth_token = str(tok_data.get("token") or "")
                    if tok_data.get("notary_token"):
                        target.notary_token = str(tok_data["notary_token"])
                    self.session.selected_vm = target
                    self.call_web("provideVmToken", req_id, {
                        "ok": True,
                        "gatewayUrl": target.gateway_url,
                        "vmAuthToken": target.auth_token,
                        "authTokenExpiresAt": self.session.expires_at,
                        "noiseNotaryToken": target.notary_token,
                    })
                    return

                vms = self.auth_client.fetch_vms(self.session.access_token, include_notary=True)
                self.session.vms = vms
                target = next((v for v in vms if v.vm_name == vm_name), vms[0] if vms else None)
                if not target:
                    self.call_web("provideVmToken", req_id, {"ok": False, "error": "vm_not_found"})
                    return
                self.session.selected_vm = target
                self.call_web("provideVmToken", req_id, {
                    "ok": True,
                    "gatewayUrl": target.gateway_url,
                    "vmAuthToken": target.auth_token,
                    "authTokenExpiresAt": self.session.expires_at,
                    "noiseNotaryToken": target.notary_token,
                })
            except Exception as exc:
                self.call_web("provideVmToken", req_id, {"ok": False, "error": str(exc)})

        self._run_bg(_work)
        return {"ok": True}

    def _on_vmWake(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        vm_id = str(msg.get("vmId") or msg.get("envId") or "")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideVmWake", req_id, {"ok": False, "error": "unauthenticated"})
            return {"ok": True}

        def _work() -> None:
            assert self.auth_client is not None and self.session is not None
            try:
                res = self.auth_client.wake_vm(self.session.access_token, vm_id)
                self.call_web("provideVmWake", req_id, {"ok": True, **res})
            except Exception as exc:
                self.call_web("provideVmWake", req_id, {"ok": False, "error": str(exc)})

        self._run_bg(_work)
        return {"ok": True}

    def _on_leaseCvm(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideCvmLease", req_id, {"ok": False, "error": "unauthenticated"})
            return {"ok": True}

        def _work() -> None:
            assert self.auth_client is not None and self.session is not None
            try:
                res = self.auth_client.cold_lease_cvm(self.session.access_token)
                self.call_web("provideCvmLease", req_id, res)
            except Exception as exc:
                self.call_web("provideCvmLease", req_id, {"ok": False, "error": str(exc)})

        self._run_bg(_work)
        return {"ok": True}

    def _on_selectVm(self, msg: dict[str, Any]) -> dict[str, Any]:
        vm_name = str(msg.get("vmName") or "")
        if self.session:
            for vm in self.session.vms:
                if vm.vm_name == vm_name:
                    self.session.selected_vm = vm
                    self.state.selected_vm_name = vm.vm_name
                    self.state.save()
                    self.call_web("setVmList", [v.to_bridge_dict() for v in self.session.vms])
                    self.call_web("updateToken", vm.auth_token, self.session.expires_at, vm.notary_token)
                    if self.on_vm_session_ready is not None:
                        self.on_vm_session_ready(self.session)
                    break
        return {"ok": True}

    def _on_requestSubscription(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideSubscription", req_id, {"ok": False, "error": "Account unavailable"})
            return {"ok": True}
        self._run_bg(lambda: self.call_web("provideSubscription", req_id, self.auth_client.fetch_subscription(self.session.access_token)))  # type: ignore[union-attr]
        return {"ok": True}

    def _on_requestNameRequirement(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideNameRequirement", req_id, {"ok": False, "error": "Account unavailable"})
            return {"ok": True}
        self._run_bg(lambda: self.call_web("provideNameRequirement", req_id, self.auth_client.fetch_viewer_name(self.session.access_token)))  # type: ignore[union-attr]
        return {"ok": True}

    def _on_saveViewerName(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideViewerNameSave", req_id, {"ok": False, "status": 401})
            return {"ok": True}
        first = str(msg.get("firstName") or msg.get("first_name") or "")
        last = str(msg.get("lastName") or msg.get("last_name") or "")
        self._run_bg(lambda: self.call_web("provideViewerNameSave", req_id, self.auth_client.save_viewer_name(self.session.access_token, first, last)))  # type: ignore[union-attr]
        return {"ok": True}

    def _on_cvmWaitlistRequest(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideCvmWaitlist", req_id, {"ok": False, "error": "Account unavailable"})
            return {"ok": True}
        join = bool(msg.get("join") or msg.get("method") == "POST")
        self._run_bg(lambda: self.call_web("provideCvmWaitlist", req_id, self.auth_client.cvm_waitlist(self.session.access_token, join=join)))  # type: ignore[union-attr]
        return {"ok": True}

    def _on_cvmValuePropsRequest(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideCvmValueProps", req_id, {"ok": False, "error": "Account unavailable"})
            return {"ok": True}
        self._run_bg(lambda: self.call_web("provideCvmValueProps", req_id, self.auth_client.cvm_value_props(self.session.access_token)))  # type: ignore[union-attr]
        return {"ok": True}

    def _on_subscriptionOfferRequest(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is None:
            return {"ok": False}
        if not self.auth_client or not self.session or not self.session.access_token:
            self.call_web("provideSubscriptionOffer", req_id, {"ok": False, "error": "Account unavailable"})
            return {"ok": True}
        self._run_bg(lambda: self.call_web("provideSubscriptionOffer", req_id, self.auth_client.subscription_catalog(self.session.access_token)))  # type: ignore[union-attr]
        return {"ok": True}

    # --- Recovery Secret & CVM Key Derivation ---

    def _on_getRecoverySecret(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        owner = str(msg.get("ownerId") or "default")
        val = self.secrets.get(f"recovery_secret:{owner}")
        if req_id is not None:
            self.call_web("provideRecoverySecret", req_id, {"ok": val is not None, "secret": val})
        return {"ok": True}

    def _on_storeRecoverySecret(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        owner = str(msg.get("ownerId") or "default")
        secret = msg.get("secret")
        if isinstance(secret, str) and secret:
            self.secrets.set(f"recovery_secret:{owner}", secret)
        if req_id is not None:
            self.call_web("provideRecoverySecret", req_id, {"ok": True})
        return {"ok": True}

    def _on_clearRecoverySecret(self, msg: dict[str, Any]) -> dict[str, Any]:
        owner = str(msg.get("ownerId") or "default")
        self.secrets.delete(f"recovery_secret:{owner}")
        return {"ok": True}

    def _on_deriveCvmKey(self, msg: dict[str, Any]) -> dict[str, Any]:
        import base64

        req_id = msg.get("id")
        owner = str(msg.get("ownerId") or "default")
        env_id = str(msg.get("envId") or "")
        secret_str = msg.get("secret") or self.secrets.get(f"recovery_secret:{owner}")
        if req_id is None:
            return {"ok": False}
        if not secret_str:
            self.call_web("provideCvmDerivedKey", req_id, {"status": "missing_secret"})
            return {"ok": True}
        key = derive_cvm_luks_key(str(secret_str).encode("utf-8"), env_id)
        self.call_web("provideCvmDerivedKey", req_id, {
            "status": "ok",
            "keyBase64": base64.b64encode(key).decode("ascii"),
        })
        return {"ok": True}

    # --- Clipboard & Audio Dictation ---

    def _on_requestClipboardFiles(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        if req_id is not None:
            files = self.desktop.clipboard_read_files()
            self.call_web("provideClipboardFiles", req_id, {"files": files})
        return {"ok": True}

    def _on_startDictation(self, msg: dict[str, Any]) -> dict[str, Any]:
        if self._dictation is not None:
            self._dictation.cancel()
        session = DictationSession(
            device=self.state.dictation_input_device,
            on_level=lambda lvl: self.call_web("setDictationMicLevel", round(lvl, 3)),
            on_finish=lambda ogg_bytes: self.call_web("onDictationUpdate", {
                "state": "idle",
                "audioBytes": len(ogg_bytes),
            }),
        )
        started = session.start()
        if started:
            self._dictation = session
            self.call_web("onDictationUpdate", {"state": "listening"})
        else:
            self.call_web("onDictationUpdate", {"state": "error", "error": "capture_unavailable"})
        return {"ok": started}

    def _on_stopDictation(self, _msg: dict[str, Any]) -> dict[str, Any]:
        if self._dictation is not None:
            self._dictation.stop()
            self._dictation = None
        self.call_web("onDictationUpdate", {"state": "processing"})
        return {"ok": True}

    def _on_cancelDictation(self, _msg: dict[str, Any]) -> dict[str, Any]:
        if self._dictation is not None:
            self._dictation.cancel()
            self._dictation = None
        self.call_web("onDictationUpdate", {"state": "cancelled"})
        return {"ok": True}

    def _on_unreadBadge(self, msg: dict[str, Any]) -> dict[str, Any]:
        log.debug("Unread badge update: %s", msg)
        return {"ok": True}

    def _on_connectionState(self, msg: dict[str, Any]) -> dict[str, Any]:
        vm_name = str(msg.get("vmName") or "")
        conn_state = str(msg.get("state") or "")
        log.info("Connection state: vm=%s state=%s", vm_name, conn_state)
        if self.on_connection_state:
            self.on_connection_state(vm_name, conn_state)
        return {"ok": True}

    def _on_localUserMessageSubmitted(self, msg: dict[str, Any]) -> dict[str, Any]:
        import uuid

        req_id = msg.get("id")
        gen = msg.get("generation")
        if req_id is None:
            return {"ok": False}
        raw_cg = msg.get("cancellationGeneration")
        if isinstance(raw_cg, str) and raw_cg.isdigit():
            self._cancellation_gen = max(self._cancellation_gen, int(raw_cg))
        permit = uuid.uuid4().hex
        self._pending_submissions[permit] = int(req_id)
        self.call_web("provideLocalUserSubmission", req_id, {
            "ok": True,
            "generation": gen,
            "phase": "prepared",
            "permit": permit,
        })
        return {"ok": True}

    def _on_confirmLocalUserSubmission(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        gen = msg.get("generation")
        permit = msg.get("permit")
        if isinstance(permit, str):
            self._pending_submissions.pop(permit, None)
        raw_cg = msg.get("cancellationGeneration")
        if isinstance(raw_cg, str) and raw_cg.isdigit():
            self._cancellation_gen = max(self._cancellation_gen, int(raw_cg))
        self._cancellation_gen += 1
        if req_id is not None:
            self.call_web("provideLocalUserSubmission", req_id, {
                "ok": True,
                "generation": gen,
                "phase": "committed",
                "cancellationGeneration": str(self._cancellation_gen),
            })
        return {"ok": True}

    def _on_cancelLocalUserSubmission(self, msg: dict[str, Any]) -> dict[str, Any]:
        permit = msg.get("permit")
        if isinstance(permit, str):
            self._pending_submissions.pop(permit, None)
        return {"ok": True}

    def _on_chatTurnStarted(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        acct = msg.get("accountSession") or (self.session.account_session if self.session else None)
        if req_id is not None:
            self.call_web("provideChatTurnStarted", req_id, {
                "ok": True,
                "accountSession": acct,
            })
        return {"ok": True}

    def _on_chatTurnStopped(self, _msg: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True}

    def _push_file_settings(self) -> None:
        self.call_web("setFileSystemAccessSettings", self._build_file_system_settings())
