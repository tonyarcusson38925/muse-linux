import os
import stat
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from muse_linux.auth import (
    AuthSession,
    HatchAuthClient,
    OIDC_REDIRECT_URI,
    build_oidc_login_url,
    build_pkce_pair,
)
from muse_linux.config import SecretStore


class TestAuth(unittest.TestCase):
    def test_pkce_and_oidc_url(self):
        verifier, challenge = build_pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertGreaterEqual(len(challenge), 43)
        url = build_oidc_login_url(code_challenge=challenge, state="xyz")
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        self.assertEqual(parsed.netloc, "auth.meta.com")
        self.assertEqual(parsed.path, "/oidc")
        self.assertEqual(qs["redirect_uri"], [OIDC_REDIRECT_URI])
        self.assertEqual(qs["code_challenge_method"], ["S256"])
        self.assertEqual(qs["code_challenge"], [challenge])
        self.assertEqual(qs["state"], ["xyz"])

    def test_parse_login_and_vms(self):
        sess = HatchAuthClient.parse_login_response({
            "access_token": "abc",
            "refresh_token": "ref",
            "abra_user_id": "12345",
            "expires_in": 3600,
        })
        self.assertEqual(sess.access_token, "abc")
        self.assertEqual(sess.refresh_token, "ref")
        self.assertEqual(sess.account_session, "12345")
        self.assertIsNotNone(sess.expires_at)

        vms = HatchAuthClient.parse_vms_response({
            "vms": [
                {
                    "vm_id": "env-1",
                    "vm_name": "my-vm",
                    "gateway_url": "https://my-vm.metaaivm.com",
                    "vm_state": "RUNNING",
                    "auth_token": "vmtok",
                    "notary_token": "ntok",
                }
            ]
        })
        self.assertEqual(len(vms), 1)
        self.assertEqual(vms[0].vm_name, "my-vm")
        self.assertEqual(vms[0].to_bridge_dict()["gatewayUrl"], "https://my-vm.metaaivm.com")

    def test_parse_session_response(self):
        sess = HatchAuthClient.parse_session_response({
            "access_token": "s-tok",
            "user_id": "u-1",
            "vms": [{
                "vm_id": "e-1",
                "vm_name": "vm-one",
                "endpoint_url": "wss://vm-one.metaaivm.com/",
                "vm_state": "RUNNING",
                "auth_token": "vtok",
            }],
        })
        self.assertEqual(sess.access_token, "s-tok")
        self.assertEqual(sess.account_session, "u-1")
        self.assertEqual(len(sess.vms), 1)
        self.assertIsNotNone(sess.selected_vm)
        self.assertEqual(sess.selected_vm.gateway_url, "https://vm-one.metaaivm.com")
        self.assertEqual(sess.selected_vm.endpoint_url, "wss://vm-one.metaaivm.com/")
        self.assertEqual(sess.selected_vm.to_bridge_dict()["endpoint_url"], "wss://vm-one.metaaivm.com/")

    def test_bootstrap_from_cookies_full_flow(self):
        from unittest.mock import patch, MagicMock

        with tempfile.TemporaryDirectory() as tmp:
            store = SecretStore(Path(tmp) / "secrets.json", use_keyring=False)
            client = HatchAuthClient(secret_store=store)

            def fake_get(url, headers=None):
                m = MagicMock()
                m.is_success = True
                m.raise_for_status = lambda: None
                m.json.return_value = {
                    "status": "assigned",
                    "vm_id": "vid-1",
                    "vm_name": "vm-1",
                    "endpoint_url": "wss://vm-1.metaaivm.com/",
                    "vms": [{"id": "vid-1", "vm_id": "vid-1", "name": "vm-1", "endpoint_url": "wss://vm-1.metaaivm.com/", "vm_state": "RUNNING"}],
                }
                return m

            def fake_post(url, headers=None, json=None):
                m = MagicMock()
                m.is_success = True
                m.raise_for_status = lambda: None
                if url.endswith("/api/auth/check"):
                    m.json.return_value = {"ok": True, "viewer_id": "viewer-99", "access_token": "acc-99", "session_binding_id": "bind-99"}
                elif url.endswith("/api/hatch/token"):
                    assert headers["Sec-Fetch-Site"] == "same-origin"
                    assert json["vmAddress"] == "wss://vm-1.metaaivm.com/"
                    m.json.return_value = {"token": "vm-tok-99", "notary_token": "notary-99"}
                return m

            with patch("muse_linux.auth.httpx.Client") as mock_cls:
                inst = mock_cls.return_value.__enter__.return_value
                inst.get.side_effect = fake_get
                inst.post.side_effect = fake_post
                sess = client.bootstrap_from_cookies({"hatch_sess": "cookie-val"})

            self.assertTrue(sess.cookie_session)
            self.assertEqual(sess.account_session, "viewer-99")
            self.assertEqual(sess.access_token, "acc-99")
            self.assertEqual(sess.selected_vm.auth_token, "vm-tok-99")
            self.assertEqual(sess.selected_vm.notary_token, "notary-99")
            self.assertEqual(sess.selected_vm.gateway_url, "https://vm-1.metaaivm.com")

    def test_secret_store_roundtrip_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "secrets.json"
            store = SecretStore(p, use_keyring=False)
            self.assertEqual(store.backend, "file-0600")
            client = HatchAuthClient(secret_store=store)
            client.save_session(AuthSession(access_token="tok", refresh_token="ref", account_session="acc"))
            mode = stat.S_IMODE(os.stat(p).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = client.load_saved_session()
            assert loaded is not None
            self.assertEqual(loaded.access_token, "tok")
            self.assertEqual(loaded.refresh_token, "ref")
            client.clear_saved_session()
            self.assertIsNone(client.load_saved_session())


if __name__ == "__main__":
    unittest.main()
