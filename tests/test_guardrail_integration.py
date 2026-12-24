from unittest.mock import patch

import httpx
from fastapi import HTTPException

from tests._stream_test_utils import BaseBridgeTest


class TestGuardrailIntegration(BaseBridgeTest):
    async def test_proxy_endpoints_require_a_configured_secret(self):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
        ) as client:
            for route in ["poll", "push"]:
                url = f"/api/v1/userscript/{route}"
                self.setup_config({"userscript_proxy_secret": ""})
                res = await client.post(url, json={"timeout_seconds": 0})
                self.assertEqual(res.status_code, 503)
                self.setup_config({"userscript_proxy_secret": "test-secret"})
                res = await client.post(url, json={"timeout_seconds": 0})
                self.assertEqual(res.status_code, 401)

    async def test_failed_write_does_not_replace_config_or_report_success(self):
        before = self._config_path.read_bytes()
        with (
            patch("src.config.os.replace", side_effect=OSError("write failed")),
            self.assertRaises(HTTPException) as caught,
        ):
            self.main._update_config(lambda cfg: cfg.update({"proxy_url": "changed"}))
        self.assertEqual(caught.exception.status_code, 500)
        self.assertEqual(self._config_path.read_bytes(), before)
        self.assertEqual(list(self._config_path.parent.iterdir()), [self._config_path])
