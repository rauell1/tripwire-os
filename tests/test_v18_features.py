"""v1.8.0: QR codes, two-step sign-in, pairing codes, remote alarm and message,
find my laptop, and alerts sent to the owner's phone."""

from __future__ import annotations

import email
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from unittest import mock

from tripwire.config import AppConfig, ConfigError, PhoneAlertSettings, ServerSettings
from tripwire.core import locate, totp
from tripwire.core.phone_alerts import (PhoneAlert, PhoneAlertSender, _header_text, describe_problem, new_ntfy_topic,
                                        telegram_chat_ids)
from tripwire.core.qr import QRCode, qr_svg
from tripwire.core.sync import FleetSyncClient, parse_connect_command
from tripwire.server import create_fleet_server

try:
    import cv2  # type: ignore
    import numpy as np  # type: ignore
except Exception:  # OpenCV is optional; structure checks still run
    cv2 = None


class QRCodeTests(unittest.TestCase):
    def test_structure(self):
        code = QRCode("hello")
        self.assertEqual(code.version, 1)
        self.assertEqual(code.size, 21)
        for x, y in ((0, 0), (code.size - 7, 0), (0, code.size - 7)):  # finder pattern corners are dark
            self.assertTrue(code.modules[y][x])
        self.assertTrue(code.modules[code.size - 8][8])  # the dark module
        self.assertIn("<svg", qr_svg("hello"))
        big = QRCode("tripwire://pair?url=http%3A%2F%2F192.168.1.20%3A8787&code=ABCD-EFGH" * 3)
        self.assertGreater(big.version, 5)
        self.assertEqual(big.size, 17 + 4 * big.version)

    def test_too_long_is_refused(self):
        with self.assertRaises(ValueError):
            QRCode("x" * 5000)

    @unittest.skipIf(cv2 is None, "needs OpenCV")
    def test_phone_cameras_can_read_it(self):
        for text in ("https://ntfy.sh/tripwire-abc123", "otpauth://totp/TripWire:admin?secret=JBSWY3DPEHPK3PXP",
                     "tripwire://pair?url=http%3A%2F%2F192.168.1.20%3A8787&code=K7QX-M2PW"):
            code = QRCode(text)
            scale, border = 8, 4
            side = (code.size + 2 * border) * scale
            image = np.full((side, side), 255, dtype=np.uint8)
            for y, row in enumerate(code.modules):
                for x, dark in enumerate(row):
                    if dark:
                        image[(y + border) * scale:(y + border + 1) * scale,
                              (x + border) * scale:(x + border + 1) * scale] = 0
            decoded = cv2.QRCodeDetector().detectAndDecode(image)[0]
            if not decoded and hasattr(cv2, "QRCodeDetectorAruco"):
                decoded = cv2.QRCodeDetectorAruco().detectAndDecode(image)[0]
            self.assertEqual(decoded, text)


class TotpTests(unittest.TestCase):
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 test key "12345678901234567890"

    def test_rfc_vector(self):
        self.assertEqual(totp.code_at(self.SECRET, totp.current_step(59)), "287082")
        self.assertEqual(totp.code_at(self.SECRET, totp.current_step(1111111109)), "081804")

    def test_window_and_replay(self):
        now = 1_700_000_000
        code = totp.code_at(self.SECRET, totp.current_step(now))
        step = totp.verify(self.SECRET, code, now=now)
        self.assertIsNotNone(step)
        self.assertIsNone(totp.verify(self.SECRET, code, last_step=step, now=now))  # used once only
        self.assertIsNotNone(totp.verify(self.SECRET, totp.code_at(self.SECRET, totp.current_step(now - 30)), now=now))
        self.assertIsNone(totp.verify(self.SECRET, totp.code_at(self.SECRET, totp.current_step(now - 120)), now=now))
        self.assertIsNone(totp.verify(self.SECRET, "abc", now=now))

    def test_setup_helpers(self):
        secret = totp.new_secret()
        self.assertIn("secret=" + secret, totp.provisioning_uri(secret, "admin"))
        codes = totp.new_recovery_codes()
        self.assertEqual(len(codes), 10)
        self.assertRegex(codes[0], r"^[A-Z0-9]{5}-[A-Z0-9]{5}$")


class _ServerCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.server = create_fleet_server("127.0.0.1", 0, Path(self._tmp.name) / "data", setup_code="code-1")
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        status, _ = self.req("POST", "/api/auth/setup", {"username": "admin", "password": "SuperSecretPassword123",
                                                         "setup_code": "code-1"})
        self.assertEqual(status, 201)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def req(self, method, path, body=None, opener=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.url + path, data=data, method=method,
                                         headers={"Content-Type": "application/json"} if data else {})
        try:
            with (opener or self.opener).open(request, timeout=5) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")


class TwoStepSignInTests(_ServerCase):
    def test_turn_on_sign_in_with_code_and_recovery(self):
        status, started = self.req("POST", "/api/auth/2fa/start", {"password": "wrong"})
        self.assertEqual(status, 403)
        status, started = self.req("POST", "/api/auth/2fa/start", {"password": "SuperSecretPassword123"})
        self.assertEqual(status, 200)
        self.assertIn("<svg", started["qr_svg"])
        secret = started["secret"].replace(" ", "")
        status, _ = self.req("POST", "/api/auth/2fa/enable", {"code": "000000"})
        self.assertEqual(status, 403)
        status, enabled = self.req("POST", "/api/auth/2fa/enable", {"code": totp.code_at(secret, totp.current_step())})
        self.assertEqual(status, 200)
        codes = enabled["recovery_codes"]
        self.assertTrue(self.req("GET", "/api/auth/me")[1]["user"]["two_step"])

        fresh = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        login = {"username": "admin", "password": "SuperSecretPassword123"}
        status, answer = self.req("POST", "/api/auth/login", login, opener=fresh)
        self.assertEqual((status, answer.get("needs_code")), (401, True))
        status, answer = self.req("POST", "/api/auth/login", {**login, "code": "123456"}, opener=fresh)
        self.assertEqual(status, 401)
        status, _ = self.req("POST", "/api/auth/login", {**login, "recovery_code": codes[0]}, opener=fresh)
        self.assertEqual(status, 200)
        other = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        status, _ = self.req("POST", "/api/auth/login", {**login, "recovery_code": codes[0]}, opener=other)
        self.assertEqual(status, 401)  # each recovery code works once


class PairingAndCommandTests(_ServerCase):
    def _pair(self, **flags):
        status, enrolled = self.req("POST", "/api/devices/enroll", {"name": "Home laptop"})
        self.assertEqual(status, 201)
        self.assertRegex(enrolled["pairing_code"], r"^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$")
        self.assertIn("tripwire://pair?", enrolled["pair_link"])
        settings = ServerSettings(enabled=False, url=self.url, **flags)
        client = FleetSyncClient(settings, tempfile.mkdtemp(), alert_fn=self.fake_alert,
                                 locate_fn=lambda: {"source": "test", "latitude": 52.1, "longitude": 4.3,
                                                    "accuracy_m": 30, "network": {"wifi": "HomeNet"}})
        ok, message = client.pair(enrolled["pairing_code"].replace("-", "").lower())
        self.assertTrue(ok, message)
        self.assertTrue(settings.enabled)
        self.assertEqual(settings.device_id, enrolled["device_id"])
        self.assertNotEqual(settings.device_token, enrolled["device_token"])  # pairing gives a new token
        ok, _ = client.pair(enrolled["pairing_code"])
        self.assertFalse(ok)  # a code works once
        return client, enrolled["device_id"]

    def fake_alert(self, message, *, sound, seconds):
        self.alerts.append((message, sound, seconds))
        return True, "shown"

    def setUp(self):
        super().setUp()
        self.alerts = []

    def _command(self, device_id, **body):
        return self.req("POST", f"/api/devices/{device_id}/command", body)

    def test_alarm_message_and_locate_when_allowed(self):
        client, device_id = self._pair(allow_remote_alarm=True, share_location=True)
        self.assertEqual(self._command(device_id, type="SOUND_ALARM", password="bad")[0], 403)
        self.assertEqual(self._command(device_id, type="SHOW_MESSAGE", password="SuperSecretPassword123")[0], 400)
        self.assertEqual(self._command(device_id, type="SOUND_ALARM", password="SuperSecretPassword123",
                                       seconds=9999)[0], 201)
        self.assertEqual(self._command(device_id, type="SHOW_MESSAGE", password="SuperSecretPassword123",
                                       message="Please call 0612345678")[0], 201)
        self.assertEqual(self._command(device_id, type="LOCATE")[0], 201)  # no password needed to look
        self.assertEqual(self._command(device_id, type="FORMAT_DISK")[0], 400)
        audit = []
        client.maybe_sync(record_audit_event=audit.append, force=True)
        self.assertEqual([sound for _m, sound, _s in self.alerts], [True, False])
        self.assertEqual(self.alerts[0][2], 300)  # clamped
        self.assertEqual(self.alerts[1][0], "Please call 0612345678")
        self.assertEqual({event.event_type for event in audit},
                         {"REMOTE_SOUND_ALARM", "REMOTE_SHOW_MESSAGE", "REMOTE_LOCATE"})
        status, locations = self.req("GET", f"/api/devices/{device_id}/locations")
        self.assertEqual(status, 200)
        self.assertEqual(locations["locations"][0]["network"]["wifi"], "HomeNet")
        device = next(d for d in self.req("GET", "/api/devices")[1]["devices"] if d["device_id"] == device_id)
        self.assertTrue(device["allow_remote_alarm"])
        self.assertIsNotNone(device["location"])

    def test_laptop_refuses_when_not_allowed(self):
        client, device_id = self._pair()
        self._command(device_id, type="SOUND_ALARM", password="SuperSecretPassword123")
        self._command(device_id, type="LOCATE")
        audit = []
        client.maybe_sync(record_audit_event=audit.append, force=True)
        self.assertEqual(self.alerts, [])
        self.assertEqual({event.event_type for event in audit}, {"REMOTE_SOUND_ALARM_DENIED", "REMOTE_LOCATE_DENIED"})

    def test_wrong_pairing_code(self):
        client = FleetSyncClient(ServerSettings(url=self.url), tempfile.mkdtemp())
        ok, message = client.pair("ZZZZ-ZZZZ")
        self.assertFalse(ok)
        self.assertIn("pairing code", message)


class ConnectPairingTextTests(unittest.TestCase):
    def test_pair_link_and_command(self):
        link = parse_connect_command("tripwire://pair?url=http%3A%2F%2F192.168.1.20%3A8787&code=K7QX-M2PW")
        self.assertEqual((link["url"], link["pairing_code"]), ("http://192.168.1.20:8787", "K7QX-M2PW"))
        command = parse_connect_command('tripwire server pair --url "http://192.168.1.20:8787" --code K7QX-M2PW '
                                        "--allow-remote-alarm --share-location --allow-insecure-http")
        self.assertEqual(command["pairing_code"], "K7QX-M2PW")
        self.assertTrue(command["allow_remote_alarm"] and command["share_location"] and command["allow_insecure_http"])


class LocateTests(unittest.TestCase):
    def test_parse_helpers(self):
        self.assertEqual(locate.parse_netsh_wlan("    SSID                   : Home Wifi\n    BSSID : aa")["wifi"], "Home Wifi")
        report = locate.parse_ipinfo({"loc": "52.37,4.89", "city": "Amsterdam", "country": "NL", "ip": "1.2.3.4"})
        self.assertAlmostEqual(report["latitude"], 52.37)
        self.assertIn("Amsterdam", locate.describe({**report, "source": "ip"}))

    def test_offline_lookup_can_be_switched_off(self):
        with mock.patch.object(locate, "device_position", return_value=None), \
                mock.patch.object(locate, "approximate_position") as online:
            report = locate.locate(allow_online_lookup=False)
        online.assert_not_called()
        self.assertIsInstance(report, dict)


class _FakeResponse:
    def __init__(self, body=b"{}"):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class PhoneAlertTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.requests = []
        self.photo = self.dir / "capture.jpg"
        self.photo.write_bytes(b"\xff\xd8\xff photo")

    def opener(self, request, timeout=None):
        self.requests.append(request)
        return _FakeResponse(b'{"ok": true}')

    def sender(self, **settings):
        return PhoneAlertSender(PhoneAlertSettings(enabled=True, **settings), self.dir, opener=self.opener,
                                hostname="laptop-1")

    def test_ntfy_text_and_photo(self):
        sender = self.sender(ntfy_topic="tripwire-abc")
        ok, _ = sender.send_now(PhoneAlert("Wrong password entered", "Someone typed a wrong password."))
        self.assertTrue(ok)
        request = self.requests[-1]
        self.assertEqual((request.get_method(), request.full_url), ("POST", "https://ntfy.sh/tripwire-abc"))
        self.assertEqual(request.get_header("Title"), "Wrong password entered")
        self.assertIn(b"laptop-1", request.data)
        sender.send_now(PhoneAlert("Photo", "Café visitor", str(self.photo)))
        request = self.requests[-1]
        self.assertEqual(request.get_method(), "PUT")
        self.assertEqual(request.data, self.photo.read_bytes())
        self.assertEqual(request.get_header("Filename"), "capture.jpg")
        self.assertTrue(request.get_header("Message").startswith("=?UTF-8?B?"))

    def test_photo_can_be_left_out(self):
        self.sender(ntfy_topic="t", include_photo=False).send_now(PhoneAlert("A", "B", str(self.photo)))
        self.assertEqual(self.requests[-1].get_method(), "POST")

    def test_telegram(self):
        sender = self.sender(service="telegram", telegram_bot_token="123:abc", telegram_chat_id="42")
        ok, _ = sender.send_now(PhoneAlert("Wrong password entered", "x"))
        self.assertTrue(ok)
        self.assertTrue(self.requests[-1].full_url.endswith("/bot123:abc/sendMessage"))
        self.assertEqual(json.loads(self.requests[-1].data)["chat_id"], "42")
        sender.send_now(PhoneAlert("Photo", "x", str(self.photo)))
        self.assertTrue(self.requests[-1].full_url.endswith("/sendPhoto"))
        self.assertIn(b'name="photo"; filename="capture.jpg"', self.requests[-1].data)

    def test_telegram_chat_lookup(self):
        updates = {"ok": True, "result": [{"message": {"chat": {"id": 42, "first_name": "Roy"}}}]}
        chats, _ = telegram_chat_ids("123:abc", opener=lambda *a, **k: _FakeResponse(json.dumps(updates).encode()))
        self.assertEqual(chats, [("42", "Roy")])
        chats, message = telegram_chat_ids("123:abc", opener=lambda *a, **k: _FakeResponse(b'{"ok":true,"result":[]}'))
        self.assertEqual(chats, [])
        self.assertIn("Start", message)

    def test_email_with_starttls_and_photo(self):
        sent = []

        class FakeSMTP:
            def __init__(self, host, port):
                self.calls = []

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def ehlo(self):
                pass

            def has_extn(self, name):
                return name == "starttls"

            def starttls(self, context=None):
                self.calls.append("starttls")

            def login(self, user, password):
                self.calls.append(("login", user, password))

            def send_message(self, message):
                sent.append((self.calls, message))

        sender = PhoneAlertSender(PhoneAlertSettings(enabled=True, service="email", email_smtp_host="smtp.example.com",
                                                     email_username="me@example.com", email_password="app-pass",
                                                     email_to="me@example.com"),
                                  self.dir, smtp_factory=FakeSMTP)
        ok, message = sender.send_now(PhoneAlert("Wrong password entered", "x", str(self.photo)))
        self.assertTrue(ok, message)
        calls, mail = sent[0]
        self.assertEqual(calls[0], "starttls")  # encryption before the password
        self.assertEqual(mail["Subject"], "TripWire: Wrong password entered")
        parsed = email.message_from_bytes(mail.as_bytes())
        self.assertIn("capture.jpg", [part.get_filename() for part in parsed.walk()])

    def test_missing_settings_are_explained(self):
        self.assertIn("topic", describe_problem(PhoneAlertSettings(enabled=True)))
        self.assertIn("chat ID", describe_problem(PhoneAlertSettings(service="telegram", telegram_bot_token="x")))
        self.assertIsNone(describe_problem(PhoneAlertSettings(ntfy_topic="abc")))
        sender = PhoneAlertSender(PhoneAlertSettings(enabled=True), self.dir, opener=self.opener)
        self.assertFalse(sender.is_configured)
        self.assertFalse(sender.send("a", "b"))

    def test_hourly_limit(self):
        clock = [1000.0]
        sender = PhoneAlertSender(PhoneAlertSettings(enabled=True, ntfy_topic="t", max_per_hour=2), self.dir,
                                  opener=self.opener, clock=lambda: clock[0])
        with mock.patch.object(sender, "_ensure_thread"):
            self.assertEqual([sender.send("a", "b") for _ in range(3)], [True, True, False])
            clock[0] += 3601
            self.assertTrue(sender.send("a", "b"))

    def test_offline_alerts_wait_and_are_sent_later(self):
        online = [False]

        def opener(request, timeout=None):
            if not online[0]:
                raise urllib.error.URLError("network is unreachable")
            self.requests.append(request)
            return _FakeResponse()

        sender = PhoneAlertSender(PhoneAlertSettings(enabled=True, ntfy_topic="t"), self.dir, opener=opener)
        self.assertTrue(sender.send("Wrong password entered", "first"))
        deadline = time.time() + 5
        while not sender.queue_path.exists() and time.time() < deadline:
            time.sleep(0.05)
        sender.stop()
        self.assertTrue(sender.queue_path.exists())
        online[0] = True
        self.assertEqual(sender.retry_queued(), 1)
        self.assertFalse(sender.queue_path.exists())
        self.assertIn(b"first", self.requests[0].data)

    def test_refused_token_is_explained(self):
        def opener(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, None)

        ok, message = PhoneAlertSender(PhoneAlertSettings(enabled=True, ntfy_topic="t"), self.dir,
                                       opener=opener).send_test()
        self.assertFalse(ok)
        self.assertIn("token", message)

    def test_helpers_and_config(self):
        topic = new_ntfy_topic()
        self.assertRegex(topic, r"^tripwire-[a-z0-9]{12,}$")
        self.assertEqual(_header_text("plain"), "plain")
        config = AppConfig.from_dict({"version": 1, "phone_alerts": {"enabled": True, "ntfy_topic": topic}})
        config.validate()
        self.assertEqual(config.to_dict()["phone_alerts"]["ntfy_topic"], topic)
        for bad in ({"service": "sms"}, {"ntfy_topic": "has space"}, {"max_per_hour": 0},
                    {"ntfy_server": "ftp://x"}):
            with self.assertRaises(ConfigError):
                AppConfig.from_dict({"version": 1, "phone_alerts": bad}).validate()


class EnginePhoneAlertTests(unittest.TestCase):
    def test_wrong_password_reaches_the_phone_with_photo(self):
        from datetime import datetime, timedelta, timezone

        from tripwire.config import StorageSettings
        from tripwire.core.engine import TripWireEngine
        from tripwire.models import TripWireEvent
        from tripwire.storage.vault import VaultStorage

        base = Path(tempfile.mkdtemp())
        config = AppConfig(storage=StorageSettings(mode="local", minimum_free_mb=0))
        storage = VaultStorage(config.storage, state_dir=base)

        class Phone:
            def __init__(self):
                self.sent = []

            def send(self, title, message, photo=None):
                self.sent.append((title, message, photo))
                return True

        phone = Phone()
        engine = TripWireEngine(config, [], storage, phone_alerts=phone)
        engine.started_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        event = TripWireEvent("LOGIN_FAILED", username="guest")
        engine.process_event(event)
        self.assertEqual(len(phone.sent), 1)
        self.assertEqual(phone.sent[0][0], "Wrong password entered")


if __name__ == "__main__":
    unittest.main()
