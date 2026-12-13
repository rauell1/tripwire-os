"""v1.9.0: the Fleet Console as an installable app with push notifications."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path

from tripwire.server import create_fleet_server
from tripwire.server import webpush

if webpush.CRYPTO_AVAILABLE:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _decrypt(body: bytes, ua_private, auth_secret: bytes) -> bytes:
    """What the phone does with a push message (RFC 8291), written out independently."""
    salt, rs, idlen = body[:16], int.from_bytes(body[16:20], "big"), body[20]
    as_public = body[21:21 + idlen]
    ciphertext = body[21 + idlen:]
    assert rs == 4096
    ua_public = ua_private.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.X962,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.UncompressedPoint)
    shared = ua_private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public))
    ikm = webpush._hkdf_expand(webpush._hkdf_extract(auth_secret, shared), b"WebPush: info\x00" + ua_public + as_public, 32)
    prk = webpush._hkdf_extract(salt, ikm)
    plain = AESGCM(webpush._hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)).decrypt(
        webpush._hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12), ciphertext, None)
    assert plain.endswith(b"\x02")
    return plain[:-1]


class _FakePhone:
    def __init__(self, host="fcm.googleapis.com"):
        from cryptography.hazmat.primitives import serialization

        self.key = ec.generate_private_key(ec.SECP256R1())
        self.auth = b"0123456789abcdef"
        self.endpoint = f"https://{host}/fcm/send/abc{id(self)}"
        public = self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                    serialization.PublicFormat.UncompressedPoint)
        self.subscription = {"endpoint": self.endpoint,
                             "keys": {"p256dh": webpush.b64url(public), "auth": webpush.b64url(self.auth)}}


class _Response:
    def __init__(self):
        pass

    def read(self):
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@unittest.skipUnless(webpush.CRYPTO_AVAILABLE, "needs the cryptography package")
class PushCryptoTests(unittest.TestCase):
    def test_rfc8291_example(self):
        as_key = ec.derive_private_key(int.from_bytes(webpush.b64url_decode(
            "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1())
        body = webpush.encrypt(b"When I grow up, I want to be a watermelon",
                               "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
                               "BTBZMqHH6r4Tts7J_aSIgg", sender_key=as_key,
                               salt=webpush.b64url_decode("DGv6ra1nlYgDCS1FRnbzlw"))
        self.assertEqual(webpush.b64url(body),
                         "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzA"
                         "C8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")

    def test_vapid_signature_checks_out(self):
        key = webpush.VapidKey(tempfile.mkdtemp())
        header = key.authorization("https://fcm.googleapis.com/fcm/send/x", subject="https://example.org")
        token = header.split("t=")[1].split(",")[0]
        signing_input, signature = token.rsplit(".", 1)
        claims = json.loads(webpush.b64url_decode(signing_input.split(".")[1]))
        self.assertEqual(claims["aud"], "https://fcm.googleapis.com")
        raw = webpush.b64url_decode(signature)
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), webpush.b64url_decode(key.public_key))
        public.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                      signing_input.encode(), ec.ECDSA(hashes.SHA256()))
        again = webpush.VapidKey(key_dir := Path(tempfile.mkdtemp()))
        self.assertEqual(webpush.VapidKey(key_dir).public_key, again.public_key)  # kept, not remade

    def test_only_real_push_services(self):
        for good in ("https://fcm.googleapis.com/fcm/send/x", "https://updates.push.services.mozilla.com/wpush/v2/x",
                     "https://web.push.apple.com/abc", "https://wns2-db5p.notify.windows.com/w/?token=x"):
            self.assertTrue(webpush.valid_endpoint(good), good)
        for bad in ("http://fcm.googleapis.com/x", "https://evil.example/fcm.googleapis.com", "https://127.0.0.1/x",
                    "https://googleapis.com.evil.net/x"):
            self.assertFalse(webpush.valid_endpoint(bad), bad)

    def test_which_events_notify(self):
        name = "Roy laptop"
        self.assertEqual(webpush.notification_for_event(name, {"event_type": "LOGIN_FAILED"}, None)[0], "wrong_password")
        self.assertIsNone(webpush.notification_for_event(name, {"event_type": "LOGIN_FAILED",
                                                                "details": {"event_log_coalesced": True}}, None))
        self.assertEqual(webpush.notification_for_event(
            name, {"event_type": "SESSION_UNLOCKED", "risk_flags": ["success_after_recent_failure"]}, None)[0],
            "risky_sign_in")
        self.assertIsNone(webpush.notification_for_event(name, {"event_type": "SESSION_UNLOCKED"}, None))
        self.assertEqual(webpush.notification_for_event(
            name, {"event_type": "USB_STORAGE_CONNECTED", "risk_flags": ["while_locked"]}, None)[0], "usb_while_locked")
        self.assertIsNone(webpush.notification_for_event(name, {"event_type": "USB_STORAGE_CONNECTED"}, None))


@unittest.skipUnless(webpush.CRYPTO_AVAILABLE, "needs the cryptography package")
class PushServerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.server = create_fleet_server("127.0.0.1", 0, Path(self._tmp.name) / "data", setup_code="code-1",
                                          android_fingerprints=["aa:bb"])
        self.sent = []
        self.server.push._open = self._fake_push_service
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        self.assertEqual(self.req("POST", "/api/auth/setup", {"username": "admin", "password": "SuperSecretPassword123",
                                                              "setup_code": "code-1"})[0], 201)
        self.device = self.server.db.enroll_device("Roy laptop")
        self.phone = _FakePhone()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _fake_push_service(self, request, timeout=None):
        if "gone" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 410, "Gone", {}, None)
        self.sent.append(request)
        return _Response()

    def req(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.url + path, data=data, method=method,
                                         headers={**({"Content-Type": "application/json"} if data else {}), **(headers or {})})
        try:
            with self.opener.open(request, timeout=5) as response:
                raw = response.read()
                return response.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def agent(self, path, body):
        return self.req("POST", path, body, headers={"Authorization": f"Bearer {self.device['device_token']}",
                                                     "X-TripWire-Device-Id": self.device["device_id"]})

    def messages(self):
        self.server.push.wait_idle()
        return [json.loads(_decrypt(r.data, self.phone.key, self.phone.auth)) for r in self.sent]

    def test_app_files(self):
        status, manifest = self.req("GET", "/manifest.webmanifest")
        self.assertEqual(status, 200)
        self.assertEqual(manifest["display"], "standalone")
        self.assertEqual({icon["sizes"] for icon in manifest["icons"]}, {"192x192", "512x512"})
        for icon in manifest["icons"] + [{"src": "/icons/badge-96.png"}, {"src": "/icons/apple-touch-180.png"}]:
            status, data = self.req("GET", icon["src"])
            self.assertEqual(status, 200)
            self.assertTrue(data.startswith(b"\x89PNG"))
        self.assertEqual(self.req("GET", "/icons/nope.png")[0], 404)
        status, worker = self.req("GET", "/sw.js")
        self.assertIn(b"showNotification", worker)
        status, links = self.req("GET", "/.well-known/assetlinks.json")
        self.assertEqual(links[0]["target"]["sha256_cert_fingerprints"], ["AA:BB"])
        html = self.req("GET", "/")[1]
        self.assertIn(b'rel="manifest"', html)

    def test_subscribe_get_alerts_and_choose_them(self):
        status, config = self.req("GET", "/api/push/config")
        self.assertTrue(config["available"])
        self.assertTrue(all(config["prefs"].values()))
        self.assertEqual(self.req("POST", "/api/push/subscribe", {"subscription": {
            "endpoint": "https://evil.example/x", "keys": self.phone.subscription["keys"]}})[0], 400)
        self.assertEqual(self.req("POST", "/api/push/subscribe",
                                  {"subscription": self.phone.subscription, "label": "Android app"})[0], 200)
        self.assertEqual(self.req("POST", "/api/push/test", {})[0], 200)
        self.assertEqual(self.messages()[-1]["kind"], "test")

        now = datetime.now(timezone.utc).isoformat()
        self.server.db.save_image(self.device["device_id"], "cap.jpg", b"\xff\xd8jpeg")
        self.agent("/api/agent/events", {"events": [
            {"record": {"event_id": "e1", "event_type": "LOGIN_FAILED", "timestamp": now, "username": "guest"},
             "image_base64": "/9j/anBlZw==", "image_name": "e1.jpg"},
            {"record": {"event_id": "e2", "event_type": "LOGIN_SUCCEEDED", "timestamp": now}},
            {"record": {"event_id": "e3", "event_type": "USB_STORAGE_CONNECTED", "timestamp": now,
                        "risk_flags": ["while_locked"]}},
            {"record": {"event_id": "old", "event_type": "LOGIN_FAILED",
                        "timestamp": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()}},
        ]})
        got = self.messages()[1:]
        self.assertEqual([m["kind"] for m in got], ["wrong_password", "usb_while_locked"])
        self.assertEqual(got[0]["title"], "Wrong password on Roy laptop")
        self.assertTrue(got[0]["image"].startswith(f"/api/images/{self.device['device_id']}/"))
        self.assertEqual(got[0]["device_id"], self.device["device_id"])
        # the photo link really works for the signed-in app
        self.assertEqual(self.req("GET", got[0]["image"])[0], 200)
        request = self.sent[-1]
        self.assertEqual(request.get_header("Content-encoding"), "aes128gcm")
        self.assertTrue(request.get_header("Authorization").startswith("vapid t="))

        self.req("POST", "/api/push/prefs", {"prefs": {"wrong_password": False}})
        before = len(self.sent)
        self.agent("/api/agent/events", {"events": [{"record": {"event_id": "e4", "event_type": "LOGIN_FAILED",
                                                                "timestamp": now}}]})
        self.server.push.wait_idle()
        self.assertEqual(len(self.sent), before)

    def test_agent_stopped_and_gone_quiet(self):
        self.req("POST", "/api/push/subscribe", {"subscription": self.phone.subscription})
        self.agent("/api/agent/heartbeat", {"status": {}})
        self.assertEqual(self.server.offline_watcher.check_once(), 0)
        self.agent("/api/agent/heartbeat", {"status": {"agent_stopping": True}})
        self.assertEqual(self.messages()[-1]["title"], "TripWire was stopped on Roy laptop")
        old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        self.server.db._conn.execute("UPDATE devices SET last_seen_at = ?", (old,))
        self.assertEqual(self.server.offline_watcher.check_once(), 0)  # already told when it stopped
        self.agent("/api/agent/heartbeat", {"status": {}})  # back again
        self.server.db._conn.execute("UPDATE devices SET last_seen_at = ?", (old,))
        self.assertEqual(self.server.offline_watcher.check_once(), 1)
        self.assertEqual(self.server.offline_watcher.check_once(), 0)  # once per quiet spell
        self.assertEqual(self.messages()[-1]["title"], "Roy laptop stopped reporting")

    def test_removed_phone_is_forgotten(self):
        gone = _FakePhone()
        gone.subscription["endpoint"] = "https://fcm.googleapis.com/fcm/send/gone"
        self.req("POST", "/api/push/subscribe", {"subscription": gone.subscription})
        self.assertEqual(self.req("POST", "/api/push/test", {})[0], 502)
        self.assertEqual(self.req("GET", "/api/push/config")[1]["phones"], [])

    def test_needs_sign_in(self):
        fresh = urllib.request.build_opener()
        request = urllib.request.Request(self.url + "/api/push/config")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            fresh.open(request, timeout=5)
        self.assertEqual(caught.exception.code, 401)


class PushWithoutCryptographyTests(unittest.TestCase):
    def test_server_still_runs_and_explains(self):
        tmp = tempfile.mkdtemp()
        original = webpush.CRYPTO_AVAILABLE
        webpush.CRYPTO_AVAILABLE = False
        try:
            sender = webpush.PushSender(object(), tmp)
        finally:
            webpush.CRYPTO_AVAILABLE = original
        self.assertFalse(sender.available)
        self.assertIn("pip install cryptography", sender.problem)
        self.assertEqual(sender.notify("wrong_password", {}), 0)


class AndroidAppProjectTests(unittest.TestCase):
    """The Android app is built in CI; these checks keep it in step with the server."""

    ROOT = Path(__file__).resolve().parents[1] / "android"

    def test_version_matches_the_package(self):
        import tripwire
        from tripwire.server.app import ANDROID_PACKAGE
        props = dict(line.split("=", 1) for line in (self.ROOT / "gradle.properties").read_text().splitlines()
                     if "=" in line and not line.startswith("#"))
        self.assertEqual(props["appVersionName"], tripwire.__version__)
        major, minor, patch = (int(n) for n in tripwire.__version__.split("."))
        self.assertEqual(int(props["appVersionCode"]), major * 10000 + minor * 100 + patch)
        gradle = (self.ROOT / "app" / "build.gradle").read_text()
        self.assertIn(f'applicationId "{ANDROID_PACKAGE}"', gradle)

    def test_manifest_and_icons(self):
        import xml.etree.ElementTree as ET
        manifest = ET.parse(self.ROOT / "app" / "src" / "main" / "AndroidManifest.xml").getroot()
        text = (self.ROOT / "app" / "src" / "main" / "AndroidManifest.xml").read_text()
        self.assertIn("android.permission.POST_NOTIFICATIONS", text)
        self.assertIn("trusted.DelegationService", text)
        self.assertIn('android:autoVerify="true"', text)
        self.assertEqual(manifest.tag, "manifest")
        res = self.ROOT / "app" / "src" / "main" / "res"
        for density in ("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"):
            self.assertTrue((res / f"mipmap-{density}" / "ic_launcher.png").is_file())
            self.assertTrue((res / f"drawable-{density}" / "ic_notification.png").is_file())


if __name__ == "__main__":
    unittest.main()
