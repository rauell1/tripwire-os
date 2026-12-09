"""Fleet Server on a phone or home PC: plain http on the home network, the
connection test, the paste-able connect command and the phone layout."""

from __future__ import annotations

import ipaddress
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tripwire.config import AppConfig, ConfigError, ServerSettings
from tripwire.core import sync
from tripwire.core.sync import FleetSyncClient, parse_connect_command
from tripwire.server import create_fleet_server
from tripwire.server.dashboard import DASHBOARD_HTML, DASHBOARD_JS


def _client(url: str, **kwargs) -> FleetSyncClient:
    settings = ServerSettings(enabled=True, url=url, device_id="dev-1", device_token="tok", **kwargs)
    return FleetSyncClient(settings, tempfile.mkdtemp())


class HomeNetworkHttpTests(unittest.TestCase):
    def test_home_network_http_needs_the_laptops_consent(self):
        with self.assertRaisesRegex(ValueError, "allow-insecure-http"):
            _client("http://192.168.1.20:8787").check_transport()
        for url in ("http://192.168.1.20:8787", "http://10.0.0.5:8787", "http://172.20.1.2:8787",
                    "http://100.101.102.103:8787", "http://[fd00::5]:8787", "http://169.254.10.10:8787"):
            _client(url, allow_insecure_http=True).check_transport()

    def test_public_addresses_are_always_refused_over_http(self):
        for url in ("http://8.8.8.8:8787", "http://[2001:4860:4860::8888]:8787"):
            with self.assertRaisesRegex(ValueError, "public internet"):
                _client(url, allow_insecure_http=True).check_transport()

    def test_host_names_are_judged_by_the_addresses_they_point_to(self):
        private = [(None, None, None, None, ("192.168.1.30", 0))]
        public = [(None, None, None, None, ("93.184.216.34", 0))]
        with mock.patch.object(sync.socket, "getaddrinfo", return_value=private):
            _client("http://phone.local:8787", allow_insecure_http=True).check_transport()
        with mock.patch.object(sync.socket, "getaddrinfo", return_value=public):
            with self.assertRaisesRegex(ValueError, "public internet"):
                _client("http://fleet.example.com:8787", allow_insecure_http=True).check_transport()
        with mock.patch.object(sync.socket, "getaddrinfo", side_effect=sync.socket.gaierror("no such host")):
            with self.assertRaisesRegex(ValueError, "Could not find"):
                _client("http://missing.local:8787", allow_insecure_http=True).check_transport()

    def test_this_computer_never_needs_the_setting(self):
        _client("http://127.0.0.1:8787").check_transport()
        _client("http://localhost:8787").check_transport()

    def test_home_network_rule(self):
        self.assertTrue(sync._is_home_network(ipaddress.ip_address("100.64.0.1")))
        self.assertFalse(sync._is_home_network(ipaddress.ip_address("1.1.1.1")))
        self.assertFalse(sync._is_home_network(ipaddress.ip_address("0.0.0.0")))

    def test_missing_certificate_file_is_reported(self):
        client = _client("https://192.168.1.20:8787", ca_file="/nowhere/server.pem")
        with self.assertRaisesRegex(ValueError, "certificate file was not found"):
            client._ssl_context()

    def test_settings_are_checked_when_loaded(self):
        config = AppConfig.from_dict({"version": 1, "server": {"allow_insecure_http": True, "ca_file": "/tmp/c.pem"}})
        self.assertTrue(config.server.allow_insecure_http)
        with self.assertRaises(ConfigError):
            AppConfig.from_dict({"version": 1, "server": {"allow_insecure_http": "yes"}})


class ConnectCommandTests(unittest.TestCase):
    def test_reads_the_dashboard_command(self):
        text = ('tripwire server connect --url "http://192.168.1.20:8787/" --device-id "dev-abc" '
                '--token "tw_secret" --allow-remote-lock --allow-insecure-http\n')
        self.assertEqual(parse_connect_command(text), {
            "url": "http://192.168.1.20:8787", "device_id": "dev-abc", "token": "tw_secret",
            "allow_remote_lock": True, "allow_insecure_http": True,
        })

    def test_rejects_other_text(self):
        for text in ("", "hello", "tripwire server connect --url ftp://x --device-id a --token b",
                     "tripwire server connect --url https://x --device-id a", 'tripwire server connect --url "unclosed'):
            self.assertIsNone(parse_connect_command(text), text)


class ConnectionTestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.server = create_fleet_server("127.0.0.1", 0, Path(self._tmp.name) / "data", setup_code="code-1")
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.device = self.server.db.enroll_device("Phone test laptop")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _settings(self, token: str) -> ServerSettings:
        return ServerSettings(enabled=True, url=self.url, device_id=self.device["device_id"], device_token=token,
                              allow_remote_lock=True)

    def test_good_token_connects_and_leaves_commands_waiting(self):
        self.server.db.queue_command(self.device["device_id"], "LOCK_WORKSTATION", issued_by="admin", reason="test")
        locks = []
        client = FleetSyncClient(self._settings(self.device["device_token"]), tempfile.mkdtemp(),
                                 lock_fn=lambda: (locks.append(1) or True, "locked"))
        ok, message = client.test_connection()
        self.assertTrue(ok, message)
        self.assertEqual(locks, [])  # a test never locks the laptop
        self.assertEqual(len(self.server.db.pending_commands(self.device["device_id"])), 1)
        self.assertTrue(self.server.db.get_device(self.device["device_id"])["allow_remote_lock"])

    def test_wrong_token_says_so(self):
        ok, message = FleetSyncClient(self._settings("tw_wrong"), tempfile.mkdtemp()).test_connection()
        self.assertFalse(ok)
        self.assertIn("did not accept", message)

    def test_unreachable_server_says_so(self):
        settings = ServerSettings(enabled=True, url="http://127.0.0.1:9", device_id="d", device_token="t")
        ok, message = FleetSyncClient(settings, tempfile.mkdtemp()).test_connection()
        self.assertFalse(ok)
        self.assertIn("Could not reach", message)

    def test_certificate_problems_are_named(self):
        import ssl
        import urllib.error

        client = FleetSyncClient(self._settings("t"), tempfile.mkdtemp())
        error = urllib.error.URLError(ssl.SSLCertVerificationError(1, "self-signed certificate"))
        with mock.patch.object(client, "_post_json", side_effect=error):
            ok, message = client.test_connection()
        self.assertFalse(ok)
        self.assertIn("--ca-file", message)

    def test_unfilled_settings(self):
        ok, message = FleetSyncClient(ServerSettings(), tempfile.mkdtemp()).test_connection()
        self.assertFalse(ok)
        self.assertIn("Fill in", message)


class PhoneDashboardTests(unittest.TestCase):
    def test_tables_turn_into_cards_on_a_phone(self):
        self.assertIn("@media (max-width: 720px)", DASHBOARD_HTML)
        self.assertEqual(DASHBOARD_HTML.count('<table class="stack">'), 3)
        self.assertEqual(DASHBOARD_JS.count("labelCells(tbody);"), 3)

    def test_enroll_command_asks_for_home_network_http_only_when_needed(self):
        self.assertIn("--allow-insecure-http", DASHBOARD_JS)
        self.assertIn("window.location.protocol === 'http:' && !local", DASHBOARD_JS)

    def test_copy_works_without_the_clipboard_api(self):
        self.assertIn("window.isSecureContext", DASHBOARD_JS)
        self.assertIn("execCommand('copy')", DASHBOARD_JS)


class ServerStartTests(unittest.TestCase):
    def test_network_addresses_never_lists_loopback(self):
        from tripwire.server.app import network_addresses

        for address in network_addresses():
            self.assertFalse(address.startswith("127."), address)


if __name__ == "__main__":
    unittest.main()
