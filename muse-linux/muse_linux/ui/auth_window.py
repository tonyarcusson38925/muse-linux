"""Interactive WebKitGTK 6.0 Meta OAuth / Login window with cookie capture."""

from __future__ import annotations

import logging
import urllib.parse
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import Gio, GLib, Gtk, WebKit  # noqa: E402

from ..auth import MUSE_OIDC_CALLBACK_URL, MUSE_WEB_LOGIN_URL, OIDC_REDIRECT_URI

log = logging.getLogger("muse_linux.auth_ui")


class AuthWindow(Gtk.Window):
    def __init__(
        self,
        parent: Gtk.Window | None,
        network_session: WebKit.NetworkSession,
        *,
        start_url: str = MUSE_WEB_LOGIN_URL,
        on_callback: Callable[[str], None] | None = None,
        on_cookies: Callable[[dict[str, str]], None] | None = None,
    ) -> None:
        super().__init__(title="Sign in to Muse")
        self.set_default_size(520, 740)
        if parent is not None:
            self.set_transient_for(parent)
            self.set_modal(True)

        self._on_callback = on_callback
        self._on_cookies = on_cookies
        self._network_session = network_session
        self._start_url = start_url
        self._completed = False

        header = Gtk.HeaderBar()
        self.set_titlebar(header)

        self.webview = WebKit.WebView(network_session=network_session)
        self.webview.connect("load-changed", self._on_load_changed)
        self.webview.connect("decide-policy", self._on_decide_policy)

        settings = self.webview.get_settings()
        settings.set_enable_javascript(True)
        settings.set_enable_developer_extras(False)

        self.set_child(self.webview)
        self.webview.load_uri(start_url)

    @property
    def start_url(self) -> str:
        return self._start_url

    def _finish_with_cookies(self, trigger_uri: str | None = None) -> None:
        if self._completed:
            return
        cookie_mgr = self._network_session.get_cookie_manager()

        def _got_cookies(mgr: WebKit.CookieManager, result: Gio.AsyncResult) -> None:
            cookies: dict[str, str] = {}
            try:
                soup_cookies = mgr.get_cookies_finish(result)
                for c in soup_cookies:
                    cookies[c.get_name()] = c.get_value()
            except GLib.Error as exc:
                log.warning("Could not read WebKit cookies: %s", exc)

            has_session = any(k in cookies for k in ("hatch_sess", "c_user", "xs"))
            if trigger_uri or has_session:
                self._completed = True
                if trigger_uri and self._on_callback:
                    self._on_callback(trigger_uri)
                if cookies and self._on_cookies:
                    self._on_cookies(cookies)
                self.close()

        cookie_mgr.get_cookies("https://muse.ai/", None, _got_cookies)

    def _check_callback(self, uri: str) -> bool:
        if uri.startswith((OIDC_REDIRECT_URI, MUSE_OIDC_CALLBACK_URL, "hatch://frl_login")):
            self._finish_with_cookies(uri)
            return True
        parsed = urllib.parse.urlparse(uri)
        if parsed.netloc == "muse.ai" and "hatch_aymh_complete=1" in parsed.query:
            self._finish_with_cookies(uri)
            return True
        return False

    def _on_load_changed(self, view: WebKit.WebView, event: WebKit.LoadEvent) -> None:
        if event in (WebKit.LoadEvent.STARTED, WebKit.LoadEvent.REDIRECTED, WebKit.LoadEvent.FINISHED):
            uri = view.get_uri() or ""
            if self._check_callback(uri):
                return
            if event == WebKit.LoadEvent.FINISHED and uri.startswith("https://muse.ai/"):
                self._finish_with_cookies(None)

    def _on_decide_policy(
        self,
        _view: WebKit.WebView,
        decision: WebKit.PolicyDecision,
        decision_type: WebKit.PolicyDecisionType,
    ) -> bool:
        if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
            nav = decision.get_navigation_action()
            uri = nav.get_request().get_uri() or ""
            if self._check_callback(uri):
                decision.ignore()
                return True
        return False
