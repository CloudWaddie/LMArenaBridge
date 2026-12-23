"""The userscript-proxy endpoints require a shared secret, provisioned on first start."""

from tests._stream_test_utils import BaseBridgeTest


class _FakeRequest:
    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = headers


class TestUserscriptProxySecret(BaseBridgeTest):
    async def test_startup_provisions_a_secret(self) -> None:
        cfg: dict = {}
        self.assertTrue(self.main._ensure_userscript_proxy_secret(cfg))
        self.assertTrue(str(cfg["userscript_proxy_secret"]).strip())
        # Existing secrets are kept as-is.
        self.assertFalse(
            self.main._ensure_userscript_proxy_secret({"userscript_proxy_secret": "existing"})
        )
        # A whitespace-only secret is treated as unset and replaced.
        self.assertTrue(
            self.main._ensure_userscript_proxy_secret({"userscript_proxy_secret": "  "})
        )
        self.assertTrue(self.main._ensure_userscript_proxy_secret({}))

    async def test_secret_is_checked_in_constant_time(self) -> None:
        from fastapi import HTTPException

        from src import transport

        self.setup_config({"userscript_proxy_secret": "s3cret-value"})
        with self.assertRaises(HTTPException) as missing:
            transport._userscript_proxy_check_secret(_FakeRequest({}))
        self.assertEqual(missing.exception.status_code, 401)
        with self.assertRaises(HTTPException) as wrong:
            transport._userscript_proxy_check_secret(_FakeRequest({"X-LMBridge-Secret": "nope"}))
        self.assertEqual(wrong.exception.status_code, 401)
        transport._userscript_proxy_check_secret(
            _FakeRequest({"X-LMBridge-Secret": "s3cret-value"})
        )
        # No configured secret keeps the historical open behaviour (startup
        # always provisions one, so runtime installs are protected).
        self.setup_config({"userscript_proxy_secret": ""})
        transport._userscript_proxy_check_secret(_FakeRequest({}))

    async def test_debug_report_shows_secret_status(self) -> None:
        from src import dashboard

        self.setup_config({"userscript_proxy_secret": "s3cret"})
        report = dashboard.build_debug_report(self.main)
        self.assertIn("userscript_proxy_secret_set: True", report)
        self.assertNotIn("s3cret", report)
