import httpx

from tests._stream_test_utils import BaseBridgeTest


class TestApiKeyAuth(BaseBridgeTest):
    async def _post(self, headers: dict | None = None) -> httpx.Response:
        transport = httpx.ASGITransport(app=self.main.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.post(
                "/api/v1/chat/completions",
                headers=headers or {},
                json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            )

    def _configure_keys(self, api_keys: list) -> None:
        self.setup_config({"api_keys": api_keys})

    async def test_configured_keys_reject_requests_without_a_key(self) -> None:
        self._configure_keys([{"name": "Primary", "key": "sk-live-primary", "rpm": 60}])

        response = await self._post()

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["detail"], "Missing API Key.")
        self.assertEqual(
            response.headers.get("www-authenticate"),
            "Bearer",
        )

    async def test_configured_keys_reject_unknown_key(self) -> None:
        self._configure_keys([{"name": "Primary", "key": "sk-live-primary", "rpm": 60}])

        response = await self._post({"Authorization": "Bearer sk-live-other"})

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["detail"], "Invalid API Key.")

    async def test_first_key_is_not_usable_without_sending_it(self) -> None:
        """Regression: unauthenticated calls used to fall back to api_keys[0]."""
        self._configure_keys(
            [
                {"name": "Primary", "key": "sk-live-primary", "rpm": 60},
                {"name": "Secondary", "key": "sk-live-secondary", "rpm": 60},
            ]
        )

        response = await self._post({"Authorization": "Bearer "})

        self.assertEqual(response.status_code, 401)
        self.assertNotIn("sk-live-primary", str(self.main.api_key_usage))

    async def test_known_key_passes_the_auth_dependency(self) -> None:
        self._configure_keys([{"name": "Primary", "key": "sk-live-primary", "rpm": 60}])

        key_data = await self.main.rate_limit_api_key("Bearer sk-live-primary")

        self.assertEqual(key_data["name"], "Primary")
        self.assertEqual(len(self.main.api_key_usage["sk-live-primary"]), 1)

    async def test_no_configured_keys_stays_anonymous(self) -> None:
        self._configure_keys([])

        key_data = await self.main.rate_limit_api_key(None)

        self.assertEqual(key_data["key"], "anonymous")

    async def test_rate_limit_is_still_enforced(self) -> None:
        self._configure_keys([{"name": "Tight", "key": "sk-live-tight", "rpm": 1}])

        await self.main.rate_limit_api_key("Bearer sk-live-tight")
        with self.assertRaises(self.main.HTTPException) as ctx:
            await self.main.rate_limit_api_key("Bearer sk-live-tight")

        self.assertEqual(ctx.exception.status_code, 429)


class TestConfigFilePermissions(BaseBridgeTest):
    async def test_save_config_restricts_file_permissions(self) -> None:
        self.setup_config({"password": "secret"})

        self.main.save_config(self.main.get_config())

        mode = self._config_path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)
