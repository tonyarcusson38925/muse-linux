"""Gtk.Application lifecycle, IPC server, and smoke-test support."""

from __future__ import annotations

import logging
import sys

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from .. import APP_ID
from ..assets import AssetBundle
from ..auth import HatchAuthClient
from ..bridge import HatchBridge
from ..config import AppState
from ..ipc import DeepLinkAction, IpcServer
from ..node.a11y import LinuxAccessibilityObserver
from ..node.daemon import DesktopNodeDaemon
from ..node.files import FileAccessPolicy
from ..node.wayland_portal import WaylandRemoteDesktopPortal
from .main_window import MainWindow

log = logging.getLogger("muse_linux.app")


class MuseApplication(Gtk.Application):
    def __init__(
        self,
        bundle: AssetBundle,
        *,
        devtools: bool = False,
        offline_preview: bool = False,
        smoke_test: bool = False,
        smoke_timeout_sec: int = 8,
    ) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.bundle = bundle
        self.devtools = devtools
        self.offline_preview = offline_preview
        self.smoke_test = smoke_test
        self.smoke_timeout_sec = smoke_timeout_sec

        self.state = AppState.load()
        self.auth = HatchAuthClient()
        self.portal = WaylandRemoteDesktopPortal(
            restore_token=self.state.portal_restore_token,
            on_restore_token=self._save_portal_token,
        )
        self.a11y = LinuxAccessibilityObserver()
        initial_allowed = list(self.state.allowed_folders)
        if self.state.full_disk_access_enabled and "/" not in initial_allowed:
            initial_allowed.append("/")
        self.daemon = DesktopNodeDaemon(
            FileAccessPolicy(initial_allowed, self.state.blocked_folders),
            portal=self.portal,
            a11y=self.a11y,
            cua_policy=self.state.cua_permission_policy,
            cua_policies=self.state.cua_policies,
            blocked_apps=self.state.blocked_apps,
            on_registered=lambda _caps: GLib.idle_add(lambda: (self.bridge.publish_daemon_capabilities(), False)[1]),
        )
        self.bridge = HatchBridge(
            self.state,
            self.bundle,
            auth_client=self.auth,
            daemon=self.daemon,
            on_logout=self.auth.clear_saved_session,
            on_authorize_cua=self.authorize_cua,
            on_vm_session_ready=lambda _s: self.start_node_daemon(),
            offline_preview=offline_preview,
        )
        self.connection_states: list[str] = []
        self._hydrating = False
        if not offline_preview:
            saved = self.auth.load_saved_session()
            if saved is not None:
                self.bridge.session = saved
                if saved.cookie_header and not (saved.selected_vm and saved.selected_vm.auth_token):
                    self._start_cookie_hydration(saved.cookie_header)

        self.window: MainWindow | None = None
        self.ipc: IpcServer | None = None
        self.smoke_exit_code = 0

    def _save_portal_token(self, token: str | None) -> None:
        self.state.portal_restore_token = token
        self.state.save()

    def authorize_cua(self) -> None:
        import threading

        if self.window is not None:
            GLib.idle_add(lambda: (
                self.window.set_cua_authorizing() if self.window else None,
                False,
            )[1])

        def _work() -> None:
            ok = self.portal.ensure_session()
            log.info("GNOME Wayland CUA authorization result: ok=%s", ok)
            GLib.idle_add(lambda: (
                self.bridge.call_web("setCuaSettings", self.bridge._build_cua_settings()),
                self.window.update_cua_status(ok) if self.window else None,
                False,
            )[2])

        threading.Thread(target=_work, daemon=True, name="muse-cua-auth").start()

    def start_node_daemon(self) -> None:
        if self.offline_preview or self.smoke_test:
            return
        sess = self.bridge.session
        vm = self.bridge._active_vm(sess)
        if not sess or not vm or not vm.auth_token:
            return
        log.info("Starting DesktopNodeDaemon for vm=%s", vm.vm_name)
        self.daemon.start_background_loop(
            gateway_url=vm.gateway_url,
            auth_token=vm.auth_token,
            vm_name=vm.vm_name,
            notary_token=vm.notary_token,
            node_id=self.state.node_id,
            display_name=self.state.display_name,
        )

    def _start_cookie_hydration(self, cookie_header: str) -> None:
        import threading

        self._hydrating = True
        self.bridge.defer_init = True

        def _work() -> None:
            try:
                hydrated = self.auth.bootstrap_from_cookies(cookie_header)
                self.bridge.session = hydrated
                vm = self.bridge._active_vm(hydrated)
                log.info(
                    "Hydrated saved session: has_account=%s has_vm=%s vm_state=%s has_vm_token=%s",
                    bool(hydrated.account_session),
                    vm is not None,
                    vm.vm_state if vm else None,
                    bool(vm and vm.auth_token),
                )
                if vm is not None and vm.auth_token:
                    self.start_node_daemon()
                if self.window is not None and hydrated.is_authenticated:
                    GLib.idle_add(lambda: (
                        self.window.status_label.set_label("Signed in") if self.window else None,
                        self.window.sign_in_btn.set_label("Account") if self.window else None,
                        False,
                    )[2])
            except Exception as exc:
                log.warning("Failed to hydrate saved cookie session: %s", exc)
            finally:
                self._hydrating = False
                self.bridge.defer_init = False
                if self.bridge.ready_received:
                    self.bridge.send_init(self.bridge.session)

        threading.Thread(target=_work, daemon=True).start()

    def do_activate(self) -> None:
        Gtk.Window.set_default_icon_name(APP_ID)
        if self.window is None:
            self.window = MainWindow(
                self,
                self.bundle,
                self.bridge,
                devtools=self.devtools,
                offline_preview=self.offline_preview,
            )
            if not self.smoke_test:
                self.ipc = IpcServer(self._handle_deep_link)
                self.ipc.start()
        self.window.present()

        if self.smoke_test:
            GLib.timeout_add_seconds(self.smoke_timeout_sec, self._finish_smoke_test)

    def _handle_deep_link(self, action: DeepLinkAction) -> None:
        def _dispatch() -> bool:
            if self.window is not None:
                self.window.present()
            log.info("IPC deep link: kind=%s uri=%s", action.kind, action.uri)
            return False

        GLib.idle_add(_dispatch)

    def _finish_smoke_test(self) -> bool:
        ready = self.bridge.ready_received
        fatals = self.bridge.fatal_errors
        actions = dict(self.bridge.action_counts)
        conn_states = list(self.window.connection_states) if self.window else []
        log.info(
            "SMOKE_RESULT ready=%s fatal_count=%d conn_states=%s actions=%s",
            ready,
            len(fatals),
            conn_states,
            actions,
        )
        if fatals:
            for err in fatals:
                log.error("SMOKE_FATAL %s", err)
        if not ready or fatals:
            self.smoke_exit_code = 1
        elif not self.offline_preview and "connected" not in conn_states:
            self.smoke_exit_code = 1
        else:
            self.smoke_exit_code = 0
        self.quit()
        return False

    def do_shutdown(self) -> None:
        self.bridge.shutdown()
        if self.ipc is not None:
            self.ipc.stop()
            self.ipc = None
        Gtk.Application.do_shutdown(self)
