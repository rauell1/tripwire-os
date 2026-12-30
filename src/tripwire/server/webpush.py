"""Push notifications from the Fleet Server to the admins' phones (Web Push).

A phone that installed the Fleet Console (or the Android app) and allowed
notifications gives the server a subscription: an address at the phone's
push service (Google, Apple, Mozilla or Microsoft) and two keys. The server
encrypts each notification for that phone only (RFC 8291) and signs the
request with its own key (VAPID, RFC 8292), so the push service can neither
read the message nor accept one from anyone else.

Needs the ``cryptography`` package on the server computer
(``pip install cryptography``). Without it the rest of the Fleet Server
works as before and the dashboard explains how to turn notifications on.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from ..logon import is_app_password_check

try:  # optional dependency
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.hmac import HMAC

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the server computer
    CRYPTO_AVAILABLE = False

INSTALL_HINT = "Phone notifications need one extra package on the server computer: run  pip install cryptography  and restart the server."
RECORD_SIZE = 4096
MAX_PAYLOAD = 3000
# Only real push services: the server never posts to an address an admin made up.
PUSH_SERVICE_SUFFIXES = (".googleapis.com", ".mozilla.com", ".mozaws.net", ".push.apple.com", ".notify.windows.com")
NOTIFICATION_TYPES = {
    "wrong_password": "A wrong password was typed",
    "risky_sign_in": "Someone signed in right after a wrong password",
    "usb_while_locked": "A USB drive was plugged in while the screen was locked",
    "untrusted_usb": "An untrusted USB drive or suspicious USB script was detected",
    "geofence_alert": "A laptop connected to an untrusted Wi-Fi or left its safe zone",
    "laptop_offline": "A laptop stopped reporting, or TripWire was stopped on it",
}
DEFAULT_PREFS = {key: True for key in NOTIFICATION_TYPES}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    text = str(text).strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def valid_endpoint(endpoint: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(str(endpoint))
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and any(host.endswith(suffix) or host == suffix[1:] for suffix in PUSH_SERVICE_SUFFIXES)


# ---- RFC 8291 encryption ------------------------------------------------

def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    mac = HMAC(salt, hashes.SHA256())
    mac.update(ikm)
    return mac.finalize()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    mac = HMAC(prk, hashes.SHA256())
    mac.update(info + b"\x01")
    return mac.finalize()[:length]


def _public_bytes(key: Any) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def encrypt(payload: bytes, p256dh: str, auth: str, *, sender_key: Any = None, salt: bytes | None = None) -> bytes:
    """The aes128gcm body for one phone. ``sender_key`` and ``salt`` are only given in tests."""
    ua_public = b64url_decode(p256dh)
    auth_secret = b64url_decode(auth)
    if len(ua_public) != 65 or len(auth_secret) < 16:
        raise ValueError("The phone's subscription keys are not valid.")
    sender_key = sender_key or ec.generate_private_key(ec.SECP256R1())
    salt = salt or os.urandom(16)
    as_public = _public_bytes(sender_key.public_key())
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    shared = sender_key.exchange(ec.ECDH(), peer)
    ikm = _hkdf_expand(_hkdf_extract(auth_secret, shared), b"WebPush: info\x00" + ua_public + as_public, 32)
    prk = _hkdf_extract(salt, ikm)
    cek = _hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12)
    ciphertext = AESGCM(cek).encrypt(nonce, payload + b"\x02", None)
    return salt + struct.pack(">IB", RECORD_SIZE, len(as_public)) + as_public + ciphertext


# ---- VAPID ---------------------------------------------------------------

class VapidKey:
    """The server's own signing key, made once and kept in the data folder."""

    def __init__(self, data_dir: str | Path) -> None:
        path = Path(data_dir) / "push-signing-key.pem"
        if path.exists():
            self._key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            self._key = ec.generate_private_key(ec.SECP256R1())
            pem = self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption())
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(pem)
        self.public_key = b64url(_public_bytes(self._key.public_key()))

    def authorization(self, endpoint: str, *, subject: str, now: float | None = None) -> str:
        parsed = urllib.parse.urlparse(endpoint)
        claims = {"aud": f"{parsed.scheme}://{parsed.netloc}", "exp": int((now or time.time()) + 12 * 3600),
                  "sub": subject}
        signing_input = (b64url(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode()) + "." +
                         b64url(json.dumps(claims, separators=(",", ":")).encode()))
        r, s = decode_dss_signature(self._key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))
        token = signing_input + "." + b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return f"vapid t={token}, k={self.public_key}"


# ---- What to send --------------------------------------------------------

def notification_for_event(device_name: str, record: dict[str, Any], image_url: str | None) -> tuple[str, dict[str, Any]] | None:
    """(type, message) for an event worth a notification, or None."""
    kind = str(record.get("event_type") or "").upper()
    flags = record.get("risk_flags") or []
    details = record.get("details") if isinstance(record.get("details"), dict) else {}
    user = record.get("username")
    who = f" as {user}" if user else ""
    quick_actions = [
        {"action": "lock", "title": "Lock Laptop"},
        {"action": "alarm", "title": "Sound Alarm"},
    ]
    if kind == "LOGIN_FAILED":
        # The second check covers laptops whose agent is older than this server.
        if details.get("event_log_coalesced") or is_app_password_check(details):
            return None
        return "wrong_password", {"title": f"Wrong password on {device_name}",
                                  "body": f"Someone typed a wrong password{who}.", "image": image_url,
                                  "actions": quick_actions}
    if kind == "EVENT_BURST_SUMMARY":
        total = details.get("total_in_window_including_first_record")
        count = f"{total} wrong passwords" if isinstance(total, int) and total > 1 else "Several wrong passwords"
        return "wrong_password", {"title": f"Repeated wrong passwords on {device_name}",
                                  "body": f"{count} were typed in quick succession.",
                                  "actions": quick_actions}
    if kind in {"LOGIN_SUCCEEDED", "SESSION_UNLOCKED"} and "success_after_recent_failure" in flags:
        return "risky_sign_in", {"title": f"Sign-in on {device_name} after a wrong password",
                                 "body": f"The laptop was unlocked{who} shortly after a wrong password.",
                                 "image": image_url, "actions": quick_actions}
    if kind in {"USB_STORAGE_CONNECTED", "EXTERNAL_MOUNT_ADDED"} and "suspicious_usb_files" in flags:
        files = details.get("suspicious_files") or []
        sample = ", ".join(str(f) for f in files[:3])
        return "untrusted_usb", {"title": f"Suspicious USB script on {device_name}",
                                 "body": f"Found suspicious files on USB: {sample or 'script/executable'}.",
                                 "image": image_url, "actions": quick_actions}
    if kind in {"USB_STORAGE_CONNECTED", "EXTERNAL_MOUNT_ADDED"} and "untrusted_usb" in flags:
        locked_note = " Laptop was auto-locked." if "auto_locked" in flags else ""
        return "untrusted_usb", {"title": f"Untrusted USB drive on {device_name}",
                                 "body": f"An untrusted USB drive was plugged in.{locked_note}",
                                 "image": image_url, "actions": quick_actions}
    if kind == "USB_STORAGE_CONNECTED" and "while_locked" in flags:
        return "usb_while_locked", {"title": f"USB drive plugged into {device_name}",
                                    "body": "A USB drive was connected while the screen was locked.",
                                    "image": image_url, "actions": quick_actions}
    if kind == "GEOFENCE_ALERT" or "outside_geofence" in flags or "untrusted_wifi" in flags:
        reasons = []
        if "untrusted_wifi" in flags:
            wifi = details.get("wifi")
            reasons.append(f"untrusted Wi-Fi ({wifi})" if wifi else "untrusted Wi-Fi")
        if "outside_geofence" in flags:
            dist = details.get("distance_km")
            reasons.append(f"{dist} km from safe zone" if dist is not None else "outside safe zone")
        return "geofence_alert", {"title": f"Location/Wi-Fi alert on {device_name}",
                                  "body": "Detected: " + " and ".join(reasons) + ".",
                                  "actions": quick_actions}
    return None


class PushSender:
    """Sends notifications on a background thread so the laptops are never kept waiting."""

    def __init__(self, db: Any, data_dir: str | Path, *, subject: str = "https://github.com/rauell1/tripwire-os",
                 opener: Callable[..., Any] = urllib.request.urlopen, max_per_hour: int = 60) -> None:
        self.db = db
        self.subject = subject
        self._open = opener
        self.max_per_hour = max_per_hour
        self.logger = logging.getLogger("tripwire.server")
        self.available = CRYPTO_AVAILABLE
        self.vapid: VapidKey | None = None
        self.problem: str | None = None if CRYPTO_AVAILABLE else INSTALL_HINT
        if CRYPTO_AVAILABLE:
            try:
                self.vapid = VapidKey(data_dir)
            except (OSError, ValueError) as exc:
                self.available, self.problem = False, f"Could not read or make the push signing key: {exc}"
        self._sent: dict[int, list[float]] = {}
        self._lock = threading.Lock()
        self._work: queue.Queue[tuple[int, str, dict[str, Any]] | None] = queue.Queue()
        self._thread: threading.Thread | None = None

    @property
    def public_key(self) -> str | None:
        return self.vapid.public_key if self.vapid else None

    def notify(self, kind: str, message: dict[str, Any]) -> int:
        """Queue a notification for every admin who wants this kind. Returns how many admins."""
        if not self.available:
            return 0
        users = [user_id for user_id, prefs in self.db.push_users() if prefs.get(kind, DEFAULT_PREFS.get(kind, True))]
        for user_id in users:
            self.queue(user_id, kind, message)
        return len(users)

    def queue(self, user_id: int, kind: str, message: dict[str, Any]) -> None:
        with self._lock:
            now = time.time()
            stamps = [stamp for stamp in self._sent.get(user_id, []) if now - stamp < 3600]
            if kind != "test" and len(stamps) >= self.max_per_hour:
                self._sent[user_id] = stamps
                return
            self._sent[user_id] = stamps + [now]
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="tripwire-push", daemon=True)
                self._thread.start()
        self._work.put((user_id, kind, message))

    def stop(self) -> None:
        if self._thread and self._thread.is_alive():
            self._work.put(None)
            self._thread.join(timeout=5)

    def wait_idle(self, timeout: float = 5.0) -> None:
        """For tests: wait until the queue is empty."""
        deadline = time.time() + timeout
        while time.time() < deadline and self._work.unfinished_tasks:
            time.sleep(0.02)

    def _run(self) -> None:
        while True:
            item = self._work.get()
            try:
                if item is None:
                    return
                user_id, kind, message = item
                for subscription in self.db.push_subscriptions(user_id):
                    self.send_to(subscription, {**message, "kind": kind})
            except Exception as exc:  # a failed push must never stop the server
                self.logger.warning("Push notification failed: %s", exc)
            finally:
                self._work.task_done()

    def send_to(self, subscription: dict[str, Any], message: dict[str, Any]) -> tuple[bool, str]:
        if not self.vapid:
            return False, self.problem or INSTALL_HINT
        endpoint = subscription["endpoint"]
        if not valid_endpoint(endpoint):
            self.db.delete_push_subscription(endpoint)
            return False, "Not a known push service."
        payload = json.dumps({key: value for key, value in message.items() if value is not None},
                             ensure_ascii=False).encode("utf-8")[:MAX_PAYLOAD]
        body = encrypt(payload, subscription["p256dh"], subscription["auth"])
        request = urllib.request.Request(endpoint, data=body, method="POST", headers={
            "Authorization": self.vapid.authorization(endpoint, subject=self.subject),
            "Content-Encoding": "aes128gcm",
            "Content-Type": "application/octet-stream",
            "TTL": "86400",
            "Urgency": "high",
        })
        try:
            with self._open(request, timeout=15) as response:
                response.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                # The phone unsubscribed or the app was removed: forget it.
                self.db.delete_push_subscription(endpoint)
                return False, "That phone no longer accepts notifications; it was removed."
            return False, f"The push service answered {exc.code}."
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return False, f"Could not reach the push service: {getattr(exc, 'reason', exc)}"
        self.db.touch_push_subscription(endpoint)
        return True, "Sent."


class OfflineWatcher:
    """Notices laptops that stop reporting. One notification per quiet spell."""

    def __init__(self, db: Any, sender: PushSender, *, after_minutes: int = 30, every_seconds: float = 60.0) -> None:
        self.db = db
        self.sender = sender
        self.after_minutes = after_minutes
        self.every_seconds = every_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.sender.available and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="tripwire-offline-watch", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def check_once(self) -> int:
        count = 0
        for device in self.db.devices_gone_quiet(self.after_minutes):
            self.db.set_offline_notified(device["device_id"], True)
            self.sender.notify("laptop_offline", {
                "title": f"{device['name']} stopped reporting",
                "body": (f"TripWire on {device['name']} has not checked in for {self.after_minutes} minutes. "
                         "It may be switched off, offline or tampered with."),
                "device_id": device["device_id"]})
            count += 1
        return count

    def _run(self) -> None:
        while not self._stop.wait(self.every_seconds):
            try:
                self.check_once()
            except Exception as exc:
                logging.getLogger("tripwire.server").warning("Offline check failed: %s", exc)
