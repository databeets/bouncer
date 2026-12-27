"""v0.1.3 fixes: a registered OAuth client is reused only on its own redirect URI, and a `stdio`
provider's `secret_env` gets a stored record's access token, never the record's JSON text.

Every server here binds 127.0.0.1 on a random port, every path is in a private temp folder, and no
test runs the real `security` tool or touches the Keychain.
"""

from __future__ import annotations

import json
import shutil
import unittest
from types import SimpleNamespace
from typing import Any

from bouncer.oauth import (
    FileTokenStore,
    InMemoryTokenStore,
    OAuthStoreError,
    OAuthTokenRecord,
    start_oauth_flow,
)
from bouncer.server import BouncerCore
from tests.test_r4_cred import FakeAS, _priv_dir

CLI_URI = "http://127.0.0.1:51234/callback"
UI_URI = "http://127.0.0.1:8090/oauth/callback"


class _NoRegistrationAS(FakeAS):
    """An authorization server without dynamic client registration."""

    def meta(self) -> dict[str, Any]:
        d = super().meta()
        del d["registration_endpoint"]
        return d


class RegisteredClientRedirectUriTests(unittest.TestCase):
    def fake_as(self, cls: type[FakeAS] = FakeAS) -> FakeAS:
        fas = cls()
        self.addCleanup(fas.close)
        return fas

    @staticmethod
    def record(fas: FakeAS, redirect_uri: str | None) -> OAuthTokenRecord:
        return OAuthTokenRecord(
            mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE", client_id="stored-client", issuer=fas.B,
            token_endpoint=f"{fas.B}/token", redirect_uri=redirect_uri,
        )

    def start(self, fas: FakeAS, rec: OAuthTokenRecord, redirect_uri: str) -> Any:
        _, flow = start_oauth_flow("p", f"{fas.B}/mcp", redirect_uri=redirect_uri, registered_client=rec, timeout=10)
        return flow

    def test_client_is_reused_on_the_redirect_uri_it_was_registered_for(self) -> None:
        fas = self.fake_as()
        flow = self.start(fas, self.record(fas, UI_URI), UI_URI)
        self.assertEqual(flow.client_id, "stored-client")
        self.assertEqual(fas.registrations, 0)

    def test_client_of_a_cli_login_is_not_reused_for_the_web_ui_callback(self) -> None:
        # The reported case: `bouncer auth login` on its own port, then a sign-in from the Web UI.
        fas = self.fake_as()
        flow = self.start(fas, self.record(fas, CLI_URI), UI_URI)
        self.assertNotEqual(flow.client_id, "stored-client")
        self.assertEqual(flow.redirect_uri, UI_URI)
        self.assertEqual(fas.registrations, 1)

    def test_record_without_a_redirect_uri_gets_a_new_registration(self) -> None:
        # A record written by v0.1.2 or earlier: which redirect URI its client has is unknown.
        fas = self.fake_as()
        flow = self.start(fas, self.record(fas, None), UI_URI)
        self.assertNotEqual(flow.client_id, "stored-client")
        self.assertEqual(fas.registrations, 1)

    def test_without_dynamic_registration_the_stored_client_is_still_tried(self) -> None:
        fas = self.fake_as(_NoRegistrationAS)
        for stored in (CLI_URI, None, UI_URI):
            with self.subTest(stored=stored):
                flow = self.start(fas, self.record(fas, stored), UI_URI)
                self.assertEqual(flow.client_id, "stored-client")
        self.assertEqual(fas.registrations, 0)

    def test_redirect_uri_is_stored_with_the_record_and_survives_old_payloads(self) -> None:
        rec = OAuthTokenRecord(mcp_url="https://mcp.example.com/mcp", access_token="AT_FAKE", redirect_uri=UI_URI)
        payload = rec.to_dict()
        self.assertEqual(payload["redirect_uri"], UI_URI)
        self.assertEqual(OAuthTokenRecord.from_dict(payload).redirect_uri, UI_URI)
        del payload["redirect_uri"]
        self.assertIsNone(OAuthTokenRecord.from_dict(payload).redirect_uri)


class _KeychainLikeStore:
    """Holds one text per account, as the Keychain does: `load_raw_secret` returns that text whatever
    it is, and `load` reads it as a token record."""

    backend_name = "keychain-like"

    def __init__(self, items: dict[str, str]) -> None:
        self.items = items

    def load_raw_secret(self, account: str) -> str | None:
        return self.items.get(account)

    def load(self, account: str) -> OAuthTokenRecord | None:
        text = self.items.get(account)
        if text is None:
            return None
        try:
            payload = json.loads(text)
        except ValueError:
            raise OAuthStoreError("failed to decode stored Keychain token (JSONDecodeError)") from None
        return OAuthTokenRecord.from_dict(payload)


def _resolve(store: Any, secret_env: dict[str, str], *, provider_store: Any = None) -> dict[str, str]:
    core = SimpleNamespace(_token_store=store)
    pcfg = SimpleNamespace(secret_env=secret_env, token_store=provider_store)
    return BouncerCore._resolve_stdio_store_secret_env(core, pcfg)  # type: ignore[arg-type]


class StdioSecretEnvTests(unittest.TestCase):
    KEY = "pd_FAKE_user_api_key_0123456789"

    def test_keychain_record_from_auth_set_gives_the_access_token_not_its_json(self) -> None:
        # The reported case: `bouncer auth set x-pagerduty`, then `secret_env` naming that account.
        rec = OAuthTokenRecord(mcp_url="", access_token=self.KEY)
        store = _KeychainLikeStore({"x-pagerduty": json.dumps({**rec.to_dict(), "version": 1})})
        self.assertEqual(
            _resolve(store, {"PAGERDUTY_USER_API_KEY": "x-pagerduty"}), {"PAGERDUTY_USER_API_KEY": self.KEY}
        )

    def test_plain_keychain_item_is_still_passed_as_it_is(self) -> None:
        for raw in (self.KEY, "12345678", '{"not":"a token record"}', "[1, 2]"):
            with self.subTest(raw=raw):
                self.assertEqual(_resolve(_KeychainLikeStore({"acct": raw}), {"API_KEY": "acct"}), {"API_KEY": raw})

    def test_missing_account_sets_nothing(self) -> None:
        self.assertEqual(_resolve(_KeychainLikeStore({}), {"API_KEY": "acct"}), {})

    def test_file_and_memory_stores_resolve_records_and_raw_secrets(self) -> None:
        d = _priv_dir("v013-")
        self.addCleanup(shutil.rmtree, d, True)
        for store in (FileTokenStore(d / "tok" / "tokens.json"), InMemoryTokenStore()):
            with self.subTest(store=type(store).__name__):
                store.save("rec", OAuthTokenRecord(mcp_url="", access_token=self.KEY))
                store.save_raw_secret("raw", "raw_FAKE_secret_value")
                self.assertEqual(
                    _resolve(store, {"RECORD_API_KEY": "rec", "RAW_API_KEY": "raw"}),
                    {"RECORD_API_KEY": self.KEY, "RAW_API_KEY": "raw_FAKE_secret_value"},
                )

    def test_provider_store_is_used_before_the_servers(self) -> None:
        own = _KeychainLikeStore({"acct": "own_FAKE_value"})
        shared = _KeychainLikeStore({"acct": "shared_FAKE_value"})
        self.assertEqual(_resolve(shared, {"API_KEY": "acct"}, provider_store=own), {"API_KEY": "own_FAKE_value"})


if __name__ == "__main__":
    unittest.main()
