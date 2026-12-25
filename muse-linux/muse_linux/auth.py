"""Meta / Muse OIDC authentication manager and Hatch Cloud API client."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Any

import httpx

from .config import SecretStore

# Endpoints verified from Muse.Auth.dll and macOS Muse 20.1 Mach-O binary
OIDC_AUTH_URL = "https://auth.meta.com/oidc"
OIDC_REDIRECT_URI = "https://auth.muse.ai/oidc/muse/"
MUSE_WEB_URL = "https://muse.ai/"
MUSE_WEB_LOGIN_URL = "https://muse.ai/?source=desktop_app"
MUSE_OIDC_CALLBACK_URL = "https://muse.ai/oidc/callback"
MUSE_SESSION_URL = "https://muse.ai/api/session"
MUSE_AUTH_CHECK_URL = "https://muse.ai/api/auth/check"
MUSE_HATCH_TOKEN_URL = "https://muse.ai/api/hatch/token"
SESSION_BOOTSTRAP_URL = "https://auth.meta.com/hatch/session/bootstrap/"
PROTON_LOGIN_URL = "https://api.meta.ai/proton/login"
METACONFIG_URL = "https://api.meta.ai/metaconfig/metaconfig"
METACONFIG_EXPOSURE_URL = "https://api.meta.ai/metaconfig/exposure"
HATCH_API_BASE = "https://hatch-api.meta.ai"

NATIVE_LOGIN_APP_ID = "1181158755084833"
FACEBOOK_APP_ID = "988919250660868"
CLIENT_VERSION = "7.19.0"
WEBKIT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"


def _normalize_gateway_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return "https://hatch.metaaivm.com"
    if raw.startswith("wss://"):
        raw = "https://" + raw[6:]
    elif raw.startswith("ws://"):
        raw = "http://" + raw[5:]
    return raw.rstrip("/")


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:
        return {"text": resp.text[:400]}


def _default_timezone() -> str:
    tz = os.environ.get("TZ")
    if tz:
        return tz
    try:
        localtime = os.path.realpath("/etc/localtime")
        if "/zoneinfo/" in localtime:
            return localtime.split("/zoneinfo/", 1)[1]
    except Exception:
        pass
    return "UTC"


def build_pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_oidc_login_url(
    *,
    code_challenge: str,
    state: str | None = None,
    app_id: str = NATIVE_LOGIN_APP_ID,
    redirect_uri: str = OIDC_REDIRECT_URI,
) -> str:
    params = {
        "app_id": app_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "code_challenge_method": "S256",
        "code_challenge": code_challenge,
    }
    if state:
        params["state"] = state
    return f"{OIDC_AUTH_URL}?{urllib.parse.urlencode(params)}"


@dataclass
class VmInfo:
    vm_id: str = ""
    vm_name: str = ""
    gateway_url: str = "https://hatch.metaaivm.com"
    endpoint_url: str = ""
    vm_state: str = "UNKNOWN"
    auth_token: str = ""
    notary_token: str | None = None
    vm_type: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> "VmInfo":
        raw_ep = str(
            data.get("endpoint_url")
            or data.get("gateway_url")
            or data.get("gatewayUrl")
            or ""
        )
        gw = _normalize_gateway_url(raw_ep)
        return cls(
            vm_id=str(data.get("vm_id") or data.get("id") or data.get("env_id") or ""),
            vm_name=str(data.get("vm_name") or data.get("name") or data.get("vmName") or ""),
            gateway_url=gw,
            endpoint_url=raw_ep or f"{gw}/",
            vm_state=str(data.get("vm_state") or data.get("state") or data.get("vmState") or "UNKNOWN"),
            auth_token=str(data.get("auth_token") or data.get("vm_auth_token") or data.get("token") or ""),
            notary_token=data.get("notary_token") or data.get("noiseNotaryToken"),
            vm_type=data.get("vm_type") or data.get("type"),
            raw=dict(data),
        )

    def to_bridge_dict(self) -> dict[str, Any]:
        out = dict(self.raw)
        out.update({
            "id": self.vm_id or self.vm_name,
            "vm_id": self.vm_id or None,
            "vmId": self.vm_id or None,
            "name": self.vm_name,
            "vmName": self.vm_name,
            "endpoint_url": self.endpoint_url or self.gateway_url,
            "gatewayUrl": self.gateway_url,
            "vm_state": self.vm_state,
            "state": self.vm_state,
            "vmState": self.vm_state,
            "vm_type": self.vm_type,
            "type": self.vm_type,
        })
        return out


@dataclass
class AuthSession:
    access_token: str = ""
    refresh_token: str | None = None
    account_session: str = ""
    owner_id: str | None = None
    abra_user_id: str | None = None
    session_binding_id: str | None = None
    cookie_header: str | None = None
    expires_at: int | None = None
    cookie_session: bool = False
    vms: list[VmInfo] = field(default_factory=list)
    selected_vm: VmInfo | None = None

    @property
    def is_authenticated(self) -> bool:
        return bool(self.access_token or self.cookie_session)


class HatchAuthClient:
    """HTTP client for Meta Hatch authentication and VM orchestration APIs."""

    def __init__(
        self,
        secret_store: SecretStore | None = None,
        *,
        user_agent: str | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.secrets = secret_store or SecretStore()
        self.user_agent = user_agent or f"HatchLinux/{CLIENT_VERSION} (Linux; x86_64) HatchWindows/{CLIENT_VERSION}"
        self.timeout = timeout

    def _headers(self, token: str | None = None) -> dict[str, str]:
        h = {
            "User-Agent": self.user_agent,
            "X-Hatch-Client-Timezone": _default_timezone(),
            "Accept": "application/json",
            "Origin": "https://muse.ai",
        }
        if token:
            h["Authorization"] = f"Bearer {token}"
        return h

    def save_session(self, session: AuthSession) -> None:
        if session.access_token:
            self.secrets.set("access_token", session.access_token)
        if session.refresh_token:
            self.secrets.set("refresh_token", session.refresh_token)
        if session.account_session:
            self.secrets.set("account_session", session.account_session)
        if session.owner_id:
            self.secrets.set("owner_id", session.owner_id)
        if session.abra_user_id:
            self.secrets.set("abra_user_id", session.abra_user_id)
        if session.expires_at is not None:
            self.secrets.set("expires_at", str(session.expires_at))

    def _web_cookie_headers(self, cookie_header: str) -> dict[str, str]:
        return {
            "Cookie": cookie_header,
            "User-Agent": WEBKIT_UA,
            "Accept": "*/*",
            "Content-Type": "application/json",
            "Origin": "https://muse.ai",
            "Referer": "https://muse.ai/",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
            "X-Hatch-Client-Timezone": _default_timezone(),
        }

    def load_saved_session(self) -> AuthSession | None:
        access = self.secrets.get("access_token")
        cookie_hdr = self.secrets.get("cookie_header")
        if not access and not cookie_hdr:
            return None
        exp_raw = self.secrets.get("expires_at")
        return AuthSession(
            access_token=access or "",
            refresh_token=self.secrets.get("refresh_token"),
            account_session=self.secrets.get("account_session") or "",
            owner_id=self.secrets.get("owner_id"),
            abra_user_id=self.secrets.get("abra_user_id"),
            cookie_header=cookie_hdr,
            expires_at=int(exp_raw) if exp_raw and exp_raw.isdigit() else None,
            cookie_session=bool(cookie_hdr),
        )

    def clear_saved_session(self) -> None:
        self.secrets.clear()

    def fetch_vm_token_via_cookies(
        self,
        cookie_header: str,
        vm_address: str,
        vm_name: str,
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"vmAddress": vm_address}
        if vm_name:
            payload["vmName"] = vm_name
        if force_refresh:
            payload["force_refresh"] = True
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                MUSE_HATCH_TOKEN_URL,
                headers=self._web_cookie_headers(cookie_header),
                json=payload,
            )
            resp.raise_for_status()
            return resp.json()

    def bootstrap_from_cookies(self, cookies: dict[str, str] | str) -> AuthSession:
        """Hydrates a full Muse session from WebKit `.muse.ai` cookies.

        Steps verified against live muse.ai:
          1. GET /api/session -> VM list, vm_id, vm_name, endpoint_url, vm_state
          2. POST /api/auth/check (same-origin headers) -> viewer_id, access_token, session_binding_id
          3. POST /api/hatch/token (same-origin headers) -> vmAuthToken, notary_token
        """
        if isinstance(cookies, str):
            cookie_header = cookies.strip()
        else:
            cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v)
        if not cookie_header:
            raise ValueError("No cookies provided for session bootstrap")

        headers = self._web_cookie_headers(cookie_header)
        with httpx.Client(timeout=self.timeout) as client:
            sess_resp = client.get(MUSE_SESSION_URL, headers=headers)
            sess_resp.raise_for_status()
            sess_data = sess_resp.json()

            session = self.parse_session_response(sess_data)
            session.cookie_session = True
            session.cookie_header = cookie_header

            # Step 2: validate session & obtain viewer_id + access_token
            chk_resp = client.post(MUSE_AUTH_CHECK_URL, headers=headers)
            if chk_resp.is_success:
                chk_data = _safe_json(chk_resp)
                if isinstance(chk_data, dict):
                    viewer_id = str(chk_data.get("viewer_id") or "")
                    binding_id = str(chk_data.get("session_binding_id") or "")
                    if chk_data.get("access_token"):
                        session.access_token = str(chk_data["access_token"])
                    if viewer_id:
                        session.owner_id = viewer_id
                        session.account_session = viewer_id
                    elif binding_id:
                        session.account_session = binding_id
                    if binding_id:
                        session.session_binding_id = binding_id

            # Step 3: mint Noise gateway auth token + notary token for the selected VM
            vm = session.selected_vm
            if vm is not None:
                tok_payload: dict[str, Any] = {
                    "vmAddress": vm.endpoint_url or vm.gateway_url,
                }
                if vm.vm_name:
                    tok_payload["vmName"] = vm.vm_name
                tok_resp = client.post(MUSE_HATCH_TOKEN_URL, headers=headers, json=tok_payload)
                if tok_resp.is_success:
                    tok_data = _safe_json(tok_resp)
                    if isinstance(tok_data, dict):
                        vm.auth_token = str(tok_data.get("token") or "")
                        if tok_data.get("notary_token"):
                            vm.notary_token = str(tok_data["notary_token"])

        self.secrets.set("cookie_header", cookie_header)
        self.save_session(session)
        return session

    @classmethod
    def parse_session_response(cls, data: dict[str, Any]) -> AuthSession:
        access = str(data.get("access_token") or data.get("auth_token") or data.get("token") or "")
        vms = cls.parse_vms_response(data)
        selected = vms[0] if vms else None
        if selected is None and (
            data.get("endpoint_url")
            or data.get("gateway_url")
            or data.get("gatewayUrl")
            or data.get("vm_name")
            or data.get("vmName")
        ):
            selected = VmInfo.from_api(data)
            vms = [selected]
        return AuthSession(
            access_token=access,
            refresh_token=data.get("refresh_token"),
            account_session=str(data.get("account_session") or data.get("user_id") or data.get("viewer_id") or ""),
            owner_id=str(data["owner_id"]) if data.get("owner_id") is not None else None,
            abra_user_id=str(data["abra_user_id"]) if data.get("abra_user_id") is not None else None,
            vms=vms,
            selected_vm=selected,
        )

    def fetch_subscription(self, access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{HATCH_API_BASE}/hatch/subscription?include=agreement",
                headers=self._headers(access_token),
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def fetch_viewer_name(self, access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{HATCH_API_BASE}/hatch/viewer/name",
                headers=self._headers(access_token),
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def save_viewer_name(self, access_token: str, first_name: str, last_name: str = "") -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{HATCH_API_BASE}/hatch/viewer/name",
                headers={**self._headers(access_token), "Content-Type": "application/json"},
                json={"first_name": first_name, "last_name": last_name},
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def cold_lease_cvm(self, access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{HATCH_API_BASE}/hatch/cold-lease-cvm",
                headers={**self._headers(access_token), "Content-Type": "application/json"},
                json={},
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def cvm_waitlist(self, access_token: str, *, join: bool = False) -> dict[str, Any]:
        url = f"{HATCH_API_BASE}/hatch/cvm/waitlist/join" if join else f"{HATCH_API_BASE}/hatch/cvm/waitlist"
        with httpx.Client(timeout=self.timeout) as client:
            resp = (
                client.post(url, headers={**self._headers(access_token), "Content-Type": "application/json"}, json={})
                if join
                else client.get(url, headers=self._headers(access_token))
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def cvm_value_props(self, access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{HATCH_API_BASE}/hatch/cvm_value_props",
                headers=self._headers(access_token),
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def subscription_catalog(self, access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{HATCH_API_BASE}/hatch/subscription/catalog",
                headers=self._headers(access_token),
            )
            return {"ok": resp.is_success, "status": resp.status_code, "body": _safe_json(resp)}

    def exchange_proton_login(self, frl_access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                PROTON_LOGIN_URL,
                headers={**self._headers(frl_access_token), "Content-Type": "application/json"},
                json={"frl_access_token": frl_access_token},
            )
            resp.raise_for_status()
            return resp.json()

    def hatch_login(self, token: str, extra: dict[str, Any] | None = None) -> AuthSession:
        payload = dict(extra or {})
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{HATCH_API_BASE}/hatch/login",
                headers={**self._headers(token), "Content-Type": "application/json"},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
        session = self.parse_login_response(data, fallback_token=token)
        self.save_session(session)
        return session

    @staticmethod
    def parse_login_response(data: dict[str, Any], *, fallback_token: str = "") -> AuthSession:
        access = str(data.get("access_token") or data.get("token") or fallback_token)
        expires_in = data.get("expires_in")
        expires_at = int(time.time() + int(expires_in)) if isinstance(expires_in, (int, float)) else None
        return AuthSession(
            access_token=access,
            refresh_token=data.get("refresh_token"),
            account_session=str(data.get("account_session") or data.get("user_id") or data.get("abra_user_id") or ""),
            owner_id=str(data["owner_id"]) if data.get("owner_id") is not None else None,
            abra_user_id=str(data["abra_user_id"]) if data.get("abra_user_id") is not None else None,
            expires_at=expires_at,
        )

    def refresh_access_token(self, refresh_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{HATCH_API_BASE}/hatch/refresh_access_token",
                headers={**self._headers(), "Content-Type": "application/json"},
                json={"refresh_token": refresh_token},
            )
            resp.raise_for_status()
            return resp.json()

    def fetch_vms(self, access_token: str, *, include_notary: bool = True) -> list[VmInfo]:
        flag = "true" if include_notary else "false"
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{HATCH_API_BASE}/hatch/fetch_vms?notary_token={flag}",
                headers=self._headers(access_token),
            )
            resp.raise_for_status()
            return self.parse_vms_response(resp.json())

    @staticmethod
    def parse_vms_response(data: Any) -> list[VmInfo]:
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("vms") or data.get("data") or []
            if not isinstance(items, list):
                items = [data] if ("vm_name" in data or "vm_id" in data or "gateway_url" in data) else []
        else:
            items = []
        return [VmInfo.from_api(item) for item in items if isinstance(item, dict)]

    def lease_vm(self, access_token: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{HATCH_API_BASE}/hatch/lease_vm",
                headers={**self._headers(access_token), "Content-Type": "application/json"},
                json={},
            )
            resp.raise_for_status()
            return resp.json()

    def wake_vm(self, access_token: str, vm_id: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{HATCH_API_BASE}/hatch/vm/wake",
                headers={**self._headers(access_token), "Content-Type": "application/json"},
                json={"vm_id": vm_id, "env_id": vm_id},
            )
            resp.raise_for_status()
            data = _safe_json(resp)
            return data if isinstance(data, dict) else {"status": resp.status_code}

    def fetch_metaconfig(self, access_token: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                METACONFIG_URL,
                headers={**self._headers(access_token), "Content-Type": "application/json"},
                json=params or {},
            )
            resp.raise_for_status()
            return resp.json()

    def logout(self, access_token: str) -> None:
        try:
            with httpx.Client(timeout=self.timeout) as client:
                client.post(f"{HATCH_API_BASE}/hatch/logout", headers=self._headers(access_token))
        finally:
            self.clear_saved_session()
