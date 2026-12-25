"""Main GTK 4 + WebKitGTK 6.0 window hosting the Muse Hatch SPA."""

from __future__ import annotations

import json
import logging

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import Gio, GLib, Gtk, WebKit  # noqa: E402

from ..assets import AssetBundle
from ..bridge import HatchBridge
from ..config import cache_dir, data_dir
from ..node.desktop import LinuxDesktop
from .auth_window import AuthWindow

log = logging.getLogger("muse_linux.ui")


def create_network_session() -> WebKit.NetworkSession:
    webkit_data = str(data_dir() / "webkit" / "data")
    webkit_cache = str(cache_dir() / "webkit" / "cache")
    return WebKit.NetworkSession.new(webkit_data, webkit_cache)


class MainWindow(Gtk.ApplicationWindow):
    def __init__(
        self,
        app: Gtk.Application,
        bundle: AssetBundle,
        bridge: HatchBridge,
        *,
        network_session: WebKit.NetworkSession | None = None,
        devtools: bool = False,
        offline_preview: bool = False,
    ) -> None:
        super().__init__(application=app, title="Muse")
        self.set_default_size(1200, 820)

        self.bundle = bundle
        self.bridge = bridge
        self.offline_preview = offline_preview
        self.network_session = network_session or create_network_session()
        self._desktop = LinuxDesktop()
        self._auth_window: AuthWindow | None = None
        self._boot_generation = 0

        # HeaderBar with Sign In / Reload controls
        header = Gtk.HeaderBar()
        self.sign_in_btn = Gtk.Button(label="Sign in")
        self.sign_in_btn.connect("clicked", lambda _b: self.open_auth_window())
        header.pack_end(self.sign_in_btn)

        self.cua_btn = Gtk.Button(label="Authorize CUA")
        self.cua_btn.set_tooltip_text("Authorize GNOME Wayland Computer Use (Screen & Input)")
        self.cua_btn.connect("clicked", lambda _b: getattr(app, "authorize_cua", lambda: None)())
        header.pack_end(self.cua_btn)
        if getattr(getattr(app, "portal", None), "is_authorized", False):
            self.update_cua_status(True)

        reload_btn = Gtk.Button.new_from_icon_name("view-refresh-symbolic")
        reload_btn.set_tooltip_text("Reload")
        reload_btn.connect("clicked", lambda _b: self.load_hatch())
        header.pack_start(reload_btn)

        self.status_label = Gtk.Label(label="Offline Preview" if offline_preview else "Muse")
        self.status_label.add_css_class("dim-label")
        header.pack_start(self.status_label)
        self.set_titlebar(header)

        # Configure UserContentManager & endoHatch bridge
        self.ucm = WebKit.UserContentManager()
        self.ucm.register_script_message_handler("endoHatch", None)
        self.ucm.connect("script-message-received::endoHatch", self._on_script_message)

        # WebView setup
        self.webview = WebKit.WebView(
            user_content_manager=self.ucm,
            network_session=self.network_session,
        )
        settings = self.webview.get_settings()
        settings.set_enable_javascript(True)
        settings.set_enable_developer_extras(devtools)
        settings.set_enable_webgl(True)
        settings.set_enable_webaudio(True)
        settings.set_enable_media_stream(True)
        settings.set_javascript_can_access_clipboard(True)
        settings.set_user_agent_with_application_details("HatchLinux", "7.19.0")

        self.webview.connect("decide-policy", self._on_decide_policy)
        self.webview.connect("create", self._on_create_window)

        self.bridge.eval_js = self.eval_js
        self.bridge.on_open_auth = self.open_auth_window
        self.bridge.on_pick_folder = self.pick_folder
        self.bridge.on_pick_app = self.pick_app
        self.bridge.on_theme_changed = self._on_theme_changed
        self.bridge.on_reload = lambda: GLib.idle_add(lambda: (self.load_hatch(), False)[1])
        self.connection_states: list[str] = []
        self.bridge.on_connection_state = self._on_connection_state

        self.set_child(self.webview)
        self.load_hatch()

    def _refresh_i18n_script(self) -> None:
        self.ucm.remove_all_scripts()
        self._boot_generation += 1
        self.bridge.boot_generation = self._boot_generation
        locale = self.bridge.state.locale
        norm = locale.replace("-", "_")
        i18n_data = self.bundle.load_i18n(locale)
        payload = json.dumps(i18n_data, ensure_ascii=False)
        bootstrap_js = (
            f'window.__endoBoot = {{ surface: "full-app", locale: {json.dumps(norm)}, generation: {self._boot_generation} }};\n'
            "window.__HATCH_I18N__ = window.__HATCH_I18N__ || {};\n"
            f"window.__HATCH_I18N__[{json.dumps(locale)}] = {payload};\n"
            f"window.__HATCH_I18N__[{json.dumps(norm)}] = {payload};\n"
        )
        script = WebKit.UserScript.new(
            bootstrap_js,
            WebKit.UserContentInjectedFrames.TOP_FRAME,
            WebKit.UserScriptInjectionTime.START,
            None,
            None,
        )
        self.ucm.add_script(script)

    def _on_theme_changed(self, _pref: str, is_dark: bool | None = None) -> None:
        if is_dark is None:
            return
        def _apply() -> bool:
            gtk_settings = Gtk.Settings.get_default()
            if gtk_settings is not None:
                gtk_settings.set_property("gtk-application-prefer-dark-theme", bool(is_dark))
            return False
        GLib.idle_add(_apply)

    def set_cua_authorizing(self) -> None:
        self.cua_btn.set_label("Authorizing…")
        self.cua_btn.set_sensitive(False)

    def update_cua_status(self, authorized: bool) -> None:
        self.cua_btn.set_sensitive(True)
        self.cua_btn.set_label("CUA Ready" if authorized else "Authorize CUA")
        if authorized:
            self.cua_btn.add_css_class("suggested-action")
        else:
            self.cua_btn.remove_css_class("suggested-action")

    def _on_connection_state(self, _vm_name: str, conn_state: str) -> None:
        self.connection_states.append(conn_state)
        labels = {
            "connected": "Connected",
            "connecting": "Connecting…",
            "disconnected": "Disconnected",
            "error": "Connection Error",
        }
        label = labels.get(conn_state, conn_state or "Muse")
        GLib.idle_add(lambda: (self.status_label.set_label(label), False)[1])

    def load_hatch(self) -> None:
        self._refresh_i18n_script()
        html = self.bundle.index_html.read_text(encoding="utf-8", errors="replace")
        log.info("Loading Hatch SPA (%d bytes) into WebKitGTK 6.0 at https://muse.ai/", len(html))
        self.webview.load_html(html, "https://muse.ai/")

    def eval_js(self, js: str) -> None:
        def _run() -> bool:
            self.webview.evaluate_javascript(js, len(js.encode("utf-8")), None, None, None, None, None)
            return False

        GLib.idle_add(_run)

    def _on_script_message(self, _ucm: WebKit.UserContentManager, js_val) -> None:
        try:
            raw = js_val.to_json(0)
            if raw:
                self.bridge.handle_message(raw)
        except Exception as exc:
            log.exception("Error handling endoHatch message: %s", exc)

    def _on_decide_policy(
        self,
        _view: WebKit.WebView,
        decision: WebKit.PolicyDecision,
        decision_type: WebKit.PolicyDecisionType,
    ) -> bool:
        if decision_type == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION:
            nav = decision.get_navigation_action()
            uri = nav.get_request().get_uri() or ""
            if uri.startswith(("https://", "http://")):
                self._desktop.open_url(uri)
            decision.ignore()
            return True
        if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
            nav = decision.get_navigation_action()
            uri = nav.get_request().get_uri() or ""
            if uri.startswith(("hatch://", "endo-window://")):
                decision.ignore()
                return True
        return False

    def _on_create_window(self, _view: WebKit.WebView, nav_action: WebKit.NavigationAction):
        uri = nav_action.get_request().get_uri() or ""
        if uri.startswith(("https://", "http://")):
            self._desktop.open_url(uri)
        return None

    def open_auth_window(self) -> None:
        def _open() -> bool:
            if self._auth_window is not None and self._auth_window.get_visible():
                self._auth_window.present()
                return False

            def _handle_cookies(cookies: dict[str, str]) -> None:
                import threading

                def _bootstrap() -> None:
                    if not self.bridge.auth_client:
                        return
                    try:
                        session = self.bridge.auth_client.bootstrap_from_cookies(cookies)
                        self.bridge.session = session
                        self.bridge.defer_init = False
                        vm = self.bridge._active_vm(session)
                        log.info(
                            "Signed in via cookies: has_account=%s has_vm=%s has_vm_token=%s",
                            bool(session.account_session),
                            vm is not None,
                            bool(vm and vm.auth_token),
                        )
                        if vm is not None and vm.auth_token and hasattr(self.get_application(), "start_node_daemon"):
                            self.get_application().start_node_daemon()  # type: ignore[union-attr]
                        GLib.idle_add(lambda: (
                            self.status_label.set_label("Signed in"),
                            self.sign_in_btn.set_label("Account"),
                            self.load_hatch(),
                            False,
                        )[3])
                    except Exception as exc:
                        log.warning("Cookie session bootstrap failed: %s", exc)

                threading.Thread(target=_bootstrap, daemon=True).start()

            win = AuthWindow(
                self,
                self.network_session,
                on_callback=lambda uri: log.info("Auth callback received: %s", uri),
                on_cookies=_handle_cookies,
            )

            def _on_close(_w: Gtk.Window) -> bool:
                self._auth_window = None
                return False

            win.connect("close-request", _on_close)
            self._auth_window = win
            win.present()
            return False

        GLib.idle_add(_open)

    def pick_folder(self, callback) -> None:
        dialog = Gtk.FileDialog()
        dialog.set_title("Allow Folder Access")

        def _done(dlg: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                folder = dlg.select_folder_finish(result)
                callback(folder.get_path() if folder else None)
            except GLib.Error:
                callback(None)

        dialog.select_folder(self, None, _done)

    def pick_app(self, callback) -> None:
        dialog = Gtk.FileDialog()
        dialog.set_title("Select Application to Block")

        def _done(dlg: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                file_obj = dlg.open_finish(result)
                callback(file_obj.get_path() if file_obj else None)
            except GLib.Error:
                callback(None)

        dialog.open(self, None, _done)
