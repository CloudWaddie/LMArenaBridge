"""config.json writes are serialized and surfaced, and mutators can abort."""

import json

from tests._stream_test_utils import BaseBridgeTest


class TestConfigWriteLock(BaseBridgeTest):
    async def test_update_config_mutator_can_abort(self) -> None:
        before = self._config_path.read_text(encoding="utf-8")
        self.main._update_config(lambda cfg: False)
        self.assertEqual(self._config_path.read_text(encoding="utf-8"), before)

        self.main._update_config(lambda cfg: cfg.setdefault("marker", "written"))
        data = json.loads(self._config_path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("marker"), "written")

    async def test_update_config_is_a_single_read_modify_write(self) -> None:
        self.main._update_config(lambda cfg: cfg.update({"proxy_url": "socks5://p:1"}))
        data = json.loads(self._config_path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("proxy_url"), "socks5://p:1")

    async def test_config_module_save_reports_failure(self) -> None:
        from src import config as config_module

        self.assertTrue(config_module.save_config({"password": "x", "auth_tokens": []}))
        # A directory in place of the file cannot be written; save_config must
        # report False instead of swallowing it.
        import os
        import shutil
        import tempfile

        config_module._current_config_file = os.path.join(tempfile.mkdtemp(), "cfg.json")
        try:
            os.mkdir(config_module._current_config_file)
            self.assertFalse(config_module.save_config({"password": "x"}))
        finally:
            shutil.rmtree(config_module._current_config_file, ignore_errors=True)

    async def test_lock_is_reentrant(self) -> None:
        from src import config as config_module

        with config_module.CONFIG_IO_LOCK, config_module.CONFIG_IO_LOCK:
            pass  # no deadlock, no error
