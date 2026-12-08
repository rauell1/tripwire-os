from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tripwire.config import AppConfig, ConfigError, load_config, save_config


class ConfigTests(unittest.TestCase):
    def test_safe_defaults_and_atomic_roundtrip(self):
        config = AppConfig()
        self.assertFalse(config.camera.enabled)
        self.assertFalse(config.camera.allow_capture_without_external_storage)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            save_config(config, path)
            loaded = load_config(path)
            self.assertEqual(loaded.to_dict(), config.to_dict())
            self.assertTrue(path.exists())

    def test_unknown_key_is_rejected(self):
        with self.assertRaises(ConfigError):
            AppConfig.from_dict({"camera": {"hidden_capture": True}})

    def test_bad_off_hours_is_rejected(self):
        with self.assertRaises(ConfigError):
            AppConfig.from_dict({"agent": {"off_hours_start": "25:00"}})

    def test_invalid_vault_name_is_rejected(self):
        with self.assertRaises(ConfigError):
            AppConfig.from_dict({"storage": {"vault_name": "../unsafe"}})

    def test_zero_failed_login_window_disables_coalescing(self):
        config = AppConfig.from_dict({"agent": {"event_log_cooldown_seconds": 0}})
        self.assertEqual(config.agent.event_log_cooldown_seconds, 0)

    def test_non_integer_version_is_rejected(self):
        for version in (True, 1.0, "1"):
            with self.subTest(version=version), self.assertRaises(ConfigError):
                AppConfig.from_dict({"version": version})


if __name__ == "__main__":
    unittest.main()
