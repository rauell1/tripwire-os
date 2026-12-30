"""Zero-dependency HTTP Fleet Server & Web Dashboard for TripWire OS."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import logging
import secrets
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..core import totp
from ..core.qr import qr_svg
from . import webpush
from .dashboard import DASHBOARD_HTML, DASHBOARD_JS, SERVICE_WORKER_JS, app_icon_png, web_manifest
from .db import FleetDatabase, hash_token

# Commands an admin can send to a laptop, and whether the admin password is
# asked again first.
REMOTE_COMMANDS = {
    "LOCK_WORKSTATION": True,
    "SOUND_ALARM": True,
    "SHOW_MESSAGE": True,
    "LOST_MODE_ON": True,
    "LOST_MODE_OFF": True,
    "LOCATE": False,
}
MAX_MESSAGE_CHARS = 300

SESSION_COOKIE = "tripwire_session"
MAX_BODY_BYTES = 12 * 1024 * 1024  # 12 MB (allows batched events + JPEG images)


CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; worker-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; "
    "base-uri 'none'"
)
# The Android app's package name; its signing key fingerprint is given to `server start`.
ANDROID_PACKAGE = "io.github.rauell1.tripwire"
# Risky events older than this when they arrive (a laptop that was offline) are not pushed.
PUSH_MAX_EVENT_AGE_SECONDS = 6 * 3600


class AttemptThrottle:
    """Slows down password guessing: too many failures in a window means HTTP 429.

    Counted per (client address, account) and per client address, so one
    attacker cannot lock out the real admin from another address.
    """

    def __init__(self, *, per_key: int = 5, per_client: int = 20, window_seconds: float = 900.0,
                 clock=time.monotonic) -> None:
        self.per_key = per_key
        self.per_client = per_client
        self.window = window_seconds
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        items = [stamp for stamp in self._failures.get(key, []) if now - stamp < self.window]
        if items:
            self._failures[key] = items
        else:
            self._failures.pop(key, None)
        return items

    def retry_after(self, client: str, account: str) -> int:
        """Seconds to wait, or 0 when another attempt is allowed."""
        now = self._clock()
        with self._lock:
            keyed = self._recent(f"{client}|{account}", now)
            general = self._recent(client, now)
            blocked = [items for items, limit in ((keyed, self.per_key), (general, self.per_client)) if len(items) >= limit]
            if not blocked:
                return 0
            oldest = min(items[-limit] for items, limit in ((keyed, self.per_key), (general, self.per_client))
                         if len(items) >= limit)
            return max(1, int(self.window - (now - oldest)) + 1)

    def failure(self, client: str, account: str) -> None:
        now = self._clock()
        with self._lock:
            for key in (f"{client}|{account}", client):
                self._failures.setdefault(key, []).append(now)

    def success(self, client: str, account: str) -> None:
        with self._lock:
            self._failures.pop(f"{client}|{account}", None)


class FleetServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding the shared FleetDatabase instance."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], db: FleetDatabase, *, secure_cookies: bool = False,
                 ssl_context: ssl.SSLContext | None = None, setup_code: str | None = None,
                 android_fingerprints: list[str] | None = None, offline_after_minutes: int = 30) -> None:
        self.db = db
        self.android_fingerprints = [fp.strip().upper() for fp in (android_fingerprints or []) if fp.strip()]
        self.push = webpush.PushSender(db, db.data_dir)
        self.offline_watcher = webpush.OfflineWatcher(db, self.push, after_minutes=offline_after_minutes)
        self.secure_cookies = secure_cookies or ssl_context is not None
        self.throttle = AttemptThrottle()
        # Until an admin exists, creating one needs this one-time code, which is
        # only shown in the server's own window. Otherwise whoever reached the
        # page first could make themselves admin.
        self.setup_code: str | None = None
        if not db.has_users():
            self.setup_code = setup_code or secrets.token_urlsafe(9)
        super().__init__(server_address, _FleetRequestHandler)
        if ssl_context is not None:
            # The handshake runs in each connection's own thread (with its
            # timeout), so one slow client cannot hold up everyone else.
            self.socket = ssl_context.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        self.offline_watcher.start()

    def server_close(self) -> None:
        self.offline_watcher.stop()
        self.push.stop()
        super().server_close()


class _FleetRequestHandler(BaseHTTPRequestHandler):
    server: FleetServer  # type: ignore[assignment]
    # A client that opens a connection and then sends nothing is dropped.
    timeout = 30

    def _client(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _throttled(self, account: str) -> bool:
        wait = self.server.throttle.retry_after(self._client(), account.casefold())
        if wait:
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS,
                            {"error": f"Too many wrong attempts. Try again in {max(1, wait // 60)} minute(s)."},
                            extra_headers={"Retry-After": str(wait)})
            return True
        return False

    def _same_origin(self) -> bool:
        """Refuse browser requests sent from another web site (cross-site request forgery)."""
        if (self.headers.get("Sec-Fetch-Site") or "").lower() in {"cross-site", "same-site"}:
            return False
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return origin != "null"
        host = self.headers.get("Host", "")
        return urllib.parse.urlparse(origin).netloc.lower() == host.lower()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logging.getLogger("tripwire.server").info("%s - %s", self.address_string(), format % args)

    def _send_security_headers(self, cache: str | None = None) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", cache or "no-store")
        self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        if self.server.secure_cookies:
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _send_json(self, status: int, payload: dict[str, Any], *, set_cookie: str | None = None,
                   extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if set_cookie is not None:
            self.send_header("Set-Cookie", set_cookie)
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str, content_type: str = "text/html; charset=utf-8") -> None:
        body = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data: bytes, content_type: str, *, cache: str | None = None,
                    extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self._send_security_headers(cache=cache)
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len) if raw_len else 0
        except ValueError:
            raise ValueError("Invalid Content-Length header.") from None
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds limit ({MAX_BODY_BYTES} bytes).")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON payload: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object.")
        return parsed

    def _cookie_token(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _require_admin(self) -> dict[str, Any] | None:
        user = self.server.db.get_session_user(self._cookie_token())
        if not user:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required."})
            return None
        return user

    def _require_admin_role(self) -> dict[str, Any] | None:
        user = self._require_admin()
        if not user:
            return None
        if str(user.get("role") or "").lower() != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Administrator role required for this action."})
            return None
        return user

    def _require_device(self) -> dict[str, Any] | None:
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else None
        device_id = self.headers.get("X-TripWire-Device-Id")
        device = self.server.db.authenticate_device(device_id, token)
        if not device:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid device credentials."})
            return None
        return device

    def _push_for_event(self, device: dict[str, Any], record: dict[str, Any], image_filename: str | None) -> None:
        if not self.server.push.available:
            return
        try:
            stamp = datetime.fromisoformat(str(record.get("timestamp", "")).replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - stamp).total_seconds() > PUSH_MAX_EVENT_AGE_SECONDS:
                return
        except ValueError:
            pass
        image_url = None
        if image_filename:
            image_url = (f"/api/images/{urllib.parse.quote(device['device_id'], safe='')}/"
                         f"{urllib.parse.quote(image_filename, safe='')}")
        found = webpush.notification_for_event(device["name"], record, image_url)
        if found:
            kind, message = found
            self.server.push.notify(kind, {**message, "device_id": device["device_id"],
                                           "event_id": str(record.get("event_id") or "")})

    def _origin(self) -> str:
        scheme = "https" if self.server.secure_cookies else "http"
        host = (self.headers.get("Host") or "").strip() or f"127.0.0.1:{self.server.server_address[1]}"
        return f"{scheme}://{host}"

    def _pairing_payload(self, device_id: str) -> dict[str, Any]:
        """A pairing code plus the link and QR code that carry it."""
        pairing = self.server.db.create_pairing_code(device_id)
        origin = self._origin()
        link = "tripwire://pair?" + urllib.parse.urlencode({"url": origin, "code": pairing["pairing_code"]})
        pairing.update({"server_url": origin, "pair_link": link, "pair_qr_svg": qr_svg(link)})
        return pairing

    def _check_second_step(self, user: dict[str, Any], body: dict[str, Any]) -> str | None:
        """None when the code (or a recovery code) is right; otherwise the reason."""
        state = self.server.db.totp_state(user["id"])
        secret = state.get("secret")
        if not secret:
            return None
        code = str(body.get("code", "")).strip()
        recovery = str(body.get("recovery_code", "")).strip()
        if recovery:
            return None if self.server.db.use_recovery_code(user["id"], recovery) else "That recovery code is not valid."
        if not code:
            return "needs_code"
        step = totp.verify(secret, code, last_step=state.get("last_step", 0))
        if step is None:
            return "Wrong or expired code. Use the newest 6-digit code from your authenticator app."
        self.server.db.set_totp_last_step(user["id"], step)
        return None

    def _session_cookie_header(self, token: str, *, clear: bool = False) -> str:
        secure = "; Secure" if self.server.secure_cookies else ""
        if clear:
            return f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
        return f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{secure}"

    # ---- HTTP Verbs ----

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in {"/", "/index.html"}:
            self._send_html(DASHBOARD_HTML)
            return

        if path == "/app.js":
            self._send_html(DASHBOARD_JS, "text/javascript; charset=utf-8")
            return

        if path == "/manifest.webmanifest":
            self._send_bytes(json.dumps(web_manifest()).encode("utf-8"), "application/manifest+json",
                             cache="public, max-age=3600")
            return

        if path == "/sw.js":
            # no-store so a new server version replaces the old worker on the next visit
            self._send_bytes(SERVICE_WORKER_JS.encode("utf-8"), "text/javascript; charset=utf-8")
            return

        if path.startswith("/icons/") and path.endswith(".png"):
            name = path[len("/icons/"):-len(".png")]
            data = app_icon_png(name)
            if data is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return
            self._send_bytes(data, "image/png", cache="public, max-age=86400")
            return

        if path == "/.well-known/assetlinks.json":
            # Lets the Android app open this server full screen, without a browser address bar.
            links = [{"relation": ["delegate_permission/common.handle_all_urls"],
                      "target": {"namespace": "android_app", "package_name": ANDROID_PACKAGE,
                                 "sha256_cert_fingerprints": self.server.android_fingerprints}}]
            self._send_bytes(json.dumps(links if self.server.android_fingerprints else []).encode("utf-8"),
                             "application/json", cache="public, max-age=3600")
            return

        if path == "/api/push/config":
            user = self._require_admin()
            if not user:
                return
            push = self.server.push
            self._send_json(HTTPStatus.OK, {
                "available": push.available,
                "problem": push.problem,
                "public_key": push.public_key,
                "types": webpush.NOTIFICATION_TYPES,
                "prefs": {**webpush.DEFAULT_PREFS, **self.server.db.get_notify_prefs(user["id"])},
                "phones": [{"label": sub.get("label"), "created_at": sub.get("created_at"),
                            "last_sent_at": sub.get("last_sent_at"), "endpoint_hint": sub["endpoint"][-12:]}
                           for sub in self.server.db.push_subscriptions(user["id"])],
                "secure": self.server.secure_cookies,
            })
            return

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if path == "/api/auth/me":
            user = self.server.db.get_session_user(self._cookie_token())
            if user:
                user = {**user, "two_step": bool(self.server.db.totp_state(user["id"]).get("secret"))}
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": user is not None,
                    "needs_setup": not self.server.db.has_users(),
                    "user": user,
                },
            )
            return

        if path == "/api/devices":
            if not self._require_admin():
                return
            devices = self.server.db.list_devices()
            latest = self.server.db.latest_locations()
            for device in devices:
                device["location"] = latest.get(device["device_id"])
            self._send_json(HTTPStatus.OK, {"devices": devices})
            return

        if path.startswith("/api/devices/") and path.endswith("/locations"):
            if not self._require_admin():
                return
            device_id = urllib.parse.unquote(path[len("/api/devices/"):-len("/locations")])
            if not self.server.db.get_device(device_id):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            self._send_json(HTTPStatus.OK, {"locations": self.server.db.list_locations(device_id)})
            return

        if path == "/api/events":
            if not self._require_admin():
                return
            device_id = (query.get("device_id") or [None])[0] or None
            event_type = (query.get("event_type") or [None])[0] or None
            risky_only = (query.get("risky_only") or ["0"])[0] in {"1", "true", "yes"}
            try:
                limit = int((query.get("limit") or ["200"])[0])
            except ValueError:
                limit = 200
            events = self.server.db.list_events(
                device_id=device_id, event_type=event_type, risky_only=risky_only, limit=limit
            )
            self._send_json(HTTPStatus.OK, {"events": events})
            return

        if path == "/api/commands":
            if not self._require_admin():
                return
            device_id = (query.get("device_id") or [None])[0] or None
            self._send_json(HTTPStatus.OK, {"commands": self.server.db.list_commands(device_id=device_id)})
            return

        if path.startswith("/api/images/"):
            if not self._require_admin():
                return
            parts = path[len("/api/images/"):].split("/", 1)
            if len(parts) != 2:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid image path."})
                return
            img_path = self.server.db.resolve_image(urllib.parse.unquote(parts[0]), urllib.parse.unquote(parts[1]))
            if not img_path:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Image not found."})
                return
            data = img_path.read_bytes()
            ctype = "image/png" if img_path.suffix.lower() == ".png" else "image/jpeg"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/users":
            if not self._require_admin_role():
                return
            self._send_json(HTTPStatus.OK, {"users": self.server.db.list_users()})
            return

        if path == "/api/policies":
            if not self._require_admin():
                return
            self._send_json(HTTPStatus.OK, {"policies": self.server.db.list_policies()})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        # Every cookie-authenticated request must come from the dashboard itself.
        if not path.startswith("/api/agent/") and not self._same_origin():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Request refused: it did not come from this dashboard."})
            return

        # ---- Auth ----
        if path == "/api/auth/setup":
            if self.server.db.has_users():
                self._send_json(HTTPStatus.CONFLICT, {"error": "Admin account already exists. Please sign in."})
                return
            if self._throttled("setup"):
                return
            expected = self.server.setup_code or ""
            given = str(body.get("setup_code", ""))
            if not expected or not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
                self.server.throttle.failure(self._client(), "setup")
                self._send_json(HTTPStatus.FORBIDDEN,
                                {"error": "Wrong setup code. It is printed in the window where the server was started."})
                return
            try:
                user = self.server.db.create_user(str(body.get("username", "")), str(body.get("password", "")))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.setup_code = None
            token = self.server.db.create_session(user["id"])
            self._send_json(HTTPStatus.CREATED, {"user": user}, set_cookie=self._session_cookie_header(token))
            return

        if path == "/api/auth/login":
            username = str(body.get("username", ""))
            if self._throttled(username):
                return
            user = self.server.db.authenticate_user(username, str(body.get("password", "")))
            if not user:
                self.server.throttle.failure(self._client(), username.casefold())
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid username or password."})
                return
            problem = self._check_second_step(user, body)
            if problem == "needs_code":
                self._send_json(HTTPStatus.UNAUTHORIZED, {
                    "needs_code": True, "error": "Enter the 6-digit code from your authenticator app."})
                return
            if problem:
                self.server.throttle.failure(self._client(), username.casefold())
                self._send_json(HTTPStatus.UNAUTHORIZED, {"needs_code": True, "error": problem})
                return
            self.server.throttle.success(self._client(), username.casefold())
            token = self.server.db.create_session(user["id"])
            self._send_json(HTTPStatus.OK, {"user": user}, set_cookie=self._session_cookie_header(token))
            return

        if path == "/api/auth/logout":
            self.server.db.delete_session(self._cookie_token())
            self._send_json(HTTPStatus.OK, {"ok": True}, set_cookie=self._session_cookie_header("", clear=True))
            return

        # ---- Two-step sign-in ----
        if path in {"/api/auth/2fa/start", "/api/auth/2fa/enable", "/api/auth/2fa/disable"}:
            user = self._require_admin()
            if not user:
                return
            account = "2fa:" + user["username"].casefold()
            if self._throttled(account):
                return
            if path == "/api/auth/2fa/start":
                if not self.server.db.verify_user_password(user["id"], str(body.get("password", ""))):
                    self.server.throttle.failure(self._client(), account)
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Incorrect password."})
                    return
                secret = totp.new_secret()
                self.server.db.set_totp_pending(user["id"], secret)
                uri = totp.provisioning_uri(secret, user["username"])
                self._send_json(HTTPStatus.OK, {"secret": totp.group_secret(secret), "otpauth_uri": uri,
                                                "qr_svg": qr_svg(uri)})
                return
            if path == "/api/auth/2fa/enable":
                pending = self.server.db.totp_state(user["id"]).get("pending")
                if not pending:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Start the setup again."})
                    return
                step = totp.verify(pending, str(body.get("code", "")))
                if step is None:
                    self.server.throttle.failure(self._client(), account)
                    self._send_json(HTTPStatus.FORBIDDEN, {
                        "error": "That code did not match. Check the phone's clock is right and try the newest code."})
                    return
                codes = totp.new_recovery_codes()
                self.server.db.enable_totp(user["id"], pending, step,
                                           [hash_token(code.replace("-", "")) for code in codes])
                self.server.db.delete_sessions_for(user["id"], keep_token=self._cookie_token())
                self._send_json(HTTPStatus.OK, {"ok": True, "recovery_codes": codes})
                return
            # disable
            if not self.server.db.verify_user_password(user["id"], str(body.get("password", ""))):
                self.server.throttle.failure(self._client(), account)
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Incorrect password."})
                return
            problem = self._check_second_step(user, body)
            if problem:
                self.server.throttle.failure(self._client(), account)
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Enter a current 6-digit code or a recovery code."
                                                       if problem == "needs_code" else problem})
                return
            self.server.db.disable_totp(user["id"])
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        # ---- Admin Device Management & Remote Commands ----
        if path == "/api/devices/enroll":
            if not self._require_admin():
                return
            try:
                enrolled = self.server.db.enroll_device(str(body.get("name", "")))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            enrolled.update(self._pairing_payload(enrolled["device_id"]))
            self._send_json(HTTPStatus.CREATED, enrolled)
            return

        if path.startswith("/api/devices/") and path.endswith("/pair"):
            if not self._require_admin():
                return
            device_id = urllib.parse.unquote(path[len("/api/devices/"):-len("/pair")])
            if not self.server.db.get_device(device_id):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            self._send_json(HTTPStatus.CREATED, {"device_id": device_id, **self._pairing_payload(device_id)})
            return

        if path.startswith("/api/devices/") and path.endswith("/command"):
            user = self._require_admin()
            if not user:
                return
            device_id = urllib.parse.unquote(path[len("/api/devices/"):-len("/command")])
            device = self.server.db.get_device(device_id)
            if not device:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            command_type = str(body.get("type", "")).upper()
            if command_type not in REMOTE_COMMANDS:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unknown command."})
                return
            if REMOTE_COMMANDS[command_type]:
                if self._throttled("lock:" + user["username"]):
                    return
                if not self.server.db.verify_user_password(user["id"], str(body.get("password", ""))):
                    self.server.throttle.failure(self._client(), ("lock:" + user["username"]).casefold())
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Incorrect password. Nothing was sent."})
                    return
            payload: dict[str, Any] = {}
            if command_type == "LOST_MODE_ON":
                message = " ".join(str(body.get("message", "")).split())[:MAX_MESSAGE_CHARS]
                payload["message"] = message or "This laptop has been reported lost or stolen. Please return it to its owner."
                payload["sound"] = bool(body.get("sound", True))
                payload["lock_workstation"] = bool(body.get("lock_workstation", True))
                raw_pin = str(body.get("unlock_pin") or "").strip()
                if raw_pin:
                    from ..core.lost_mode import hash_unlock_pin
                    try:
                        payload["unlock_pin_hash"] = hash_unlock_pin(raw_pin)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
            if command_type == "SHOW_MESSAGE":
                message = " ".join(str(body.get("message", "")).split())[:MAX_MESSAGE_CHARS]
                if not message:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Type the message to show."})
                    return
                payload["message"] = message
                payload["sound"] = bool(body.get("sound", False))
            if command_type in {"SOUND_ALARM", "SHOW_MESSAGE"}:
                try:
                    seconds = int(body.get("seconds", 60))
                except (TypeError, ValueError):
                    seconds = 60
                payload["seconds"] = max(5, min(seconds, 300))
            cmd = self.server.db.queue_command(device_id, command_type, issued_by=user["username"],
                                               reason=str(body.get("reason", "")), payload=payload)
            self._send_json(HTTPStatus.CREATED, {"command": cmd})
            return

        if path.startswith("/api/devices/") and path.endswith("/lock"):
            user = self._require_admin()
            if not user:
                return
            device_id = urllib.parse.unquote(path[len("/api/devices/"):-len("/lock")])
            device = self.server.db.get_device(device_id)
            if not device:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            password = str(body.get("password", ""))
            if self._throttled("lock:" + user["username"]):
                return
            if not self.server.db.verify_user_password(user["id"], password):
                self.server.throttle.failure(self._client(), ("lock:" + user["username"]).casefold())
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Incorrect password. Remote lock was not issued."})
                return
            cmd = self.server.db.queue_command(
                device_id,
                "LOCK_WORKSTATION",
                issued_by=user["username"],
                reason=str(body.get("reason", "")),
            )
            self._send_json(HTTPStatus.CREATED, {"command": cmd})
            return

        # ---- Agent Sync API ----
        if path in {"/api/push/subscribe", "/api/push/unsubscribe", "/api/push/prefs", "/api/push/test"}:
            user = self._require_admin()
            if not user:
                return
            push = self.server.push
            if path == "/api/push/prefs":
                prefs = body.get("prefs") if isinstance(body.get("prefs"), dict) else {}
                clean = {key: bool(prefs.get(key, True)) for key in webpush.NOTIFICATION_TYPES}
                self.server.db.set_notify_prefs(user["id"], clean)
                self._send_json(HTTPStatus.OK, {"ok": True, "prefs": clean})
                return
            if path == "/api/push/unsubscribe":
                self.server.db.delete_push_subscription(str(body.get("endpoint", "")), user["id"])
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            if not push.available:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": push.problem or webpush.INSTALL_HINT})
                return
            if path == "/api/push/subscribe":
                sub = body.get("subscription") if isinstance(body.get("subscription"), dict) else {}
                keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
                endpoint, p256dh, auth = str(sub.get("endpoint", "")), str(keys.get("p256dh", "")), str(keys.get("auth", ""))
                if not webpush.valid_endpoint(endpoint):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "This browser's push service is not supported."})
                    return
                try:
                    if len(webpush.b64url_decode(p256dh)) != 65 or len(webpush.b64url_decode(auth)) < 16:
                        raise ValueError
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "The browser sent incomplete keys. Try again."})
                    return
                self.server.db.add_push_subscription(user["id"], endpoint, p256dh, auth, str(body.get("label", "")))
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            # test
            phones = self.server.db.push_subscriptions(user["id"])
            if not phones:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Turn on notifications on this phone first."})
                return
            results = [push.send_to(phone, {"kind": "test", "title": "TripWire test notification",
                                            "body": "Notifications from your Fleet Server are working."})
                       for phone in phones]
            sent = sum(1 for ok, _ in results if ok)
            if not sent:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": results[0][1]})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "sent": sent})
            return

        if path == "/api/agent/pair":
            if self._throttled("pair"):
                return
            paired = self.server.db.redeem_pairing_code(str(body.get("code", "")))
            if not paired:
                self.server.throttle.failure(self._client(), "pair")
                self._send_json(HTTPStatus.FORBIDDEN, {
                    "error": "That pairing code is wrong, already used, or older than 15 minutes. "
                             "Make a new one in the Fleet Console."})
                return
            self._send_json(HTTPStatus.OK, paired)
            return

        if path == "/api/agent/heartbeat":
            device = self._require_device()
            if not device:
                return
            self.server.db.update_device_heartbeat(
                device["device_id"],
                hostname=body.get("hostname"),
                os_info=body.get("os_info"),
                username=body.get("username"),
                agent_version=body.get("agent_version"),
                allow_remote_lock=bool(body.get("allow_remote_lock", False)),
                allow_remote_alarm=bool(body.get("allow_remote_alarm", False)),
                allow_location=bool(body.get("allow_location", False)),
                last_ip=self.client_address[0] if self.client_address else None,
                status=body.get("status") if isinstance(body.get("status"), dict) else {},
            )
            if body.get("policy_version") is not None:
                try:
                    self.server.db.update_device_policy_version(device["device_id"], int(body["policy_version"]))
                except (TypeError, ValueError):
                    pass
            self.server.db.update_device_lost_mode(
                device["device_id"],
                active=bool(body.get("lost_mode_active", False)),
                allow_lost_mode=bool(body.get("allow_lost_mode", body.get("allow_remote_alarm", False))),
            )
            if isinstance(body.get("location"), dict):
                self.server.db.record_location(device["device_id"], body["location"], seen_from_ip=self._client())
            if isinstance(body.get("status"), dict) and body["status"].get("agent_stopping"):
                # A clean stop is told straight away, and the quiet spell that follows is not told again.
                self.server.db.set_offline_notified(device["device_id"], True)
                self.server.push.notify("laptop_offline", {
                    "title": f"TripWire was stopped on {device['name']}",
                    "body": "The agent was stopped, so this laptop is not watched until it starts again.",
                    "device_id": device["device_id"]})
            pending = self.server.db.pending_commands(device["device_id"])
            resp: dict[str, Any] = {"ok": True, "commands": pending}
            try:
                cur_pv = int(body.get("policy_version") or 0)
            except (TypeError, ValueError):
                cur_pv = 0
            pending_policy = self.server.db.pending_policy_for_device(device["device_id"], cur_pv)
            if pending_policy is not None:
                resp["policy"] = pending_policy
            self._send_json(HTTPStatus.OK, resp)
            return

        if path == "/api/agent/events":
            device = self._require_device()
            if not device:
                return
            raw_events = body.get("events")
            if not isinstance(raw_events, list):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'events' must be a list."})
                return
            accepted = 0
            for item in raw_events:
                if not isinstance(item, dict):
                    continue
                record = item.get("record") if isinstance(item.get("record"), dict) else item
                image_filename: str | None = None
                image_b64 = item.get("image_base64")
                if isinstance(image_b64, str) and image_b64:
                    try:
                        img_bytes = base64.b64decode(image_b64, validate=True)
                        if len(img_bytes) <= 8 * 1024 * 1024:
                            suggested = str(item.get("image_name") or f"{record.get('event_id', 'capture')}.jpg")
                            image_filename = self.server.db.save_image(device["device_id"], suggested, img_bytes)
                    except (ValueError, OSError):
                        image_filename = None
                if self.server.db.ingest_event(device["device_id"], record, image_filename=image_filename):
                    accepted += 1
                    self._push_for_event(device, record, image_filename)
            self._send_json(HTTPStatus.OK, {"ok": True, "accepted": accepted})
            return

        if path.startswith("/api/agent/commands/") and path.endswith("/ack"):
            device = self._require_device()
            if not device:
                return
            command_id = urllib.parse.unquote(path[len("/api/agent/commands/"):-len("/ack")])
            ok = self.server.db.acknowledge_command(
                device["device_id"],
                command_id,
                status=str(body.get("status", "failed")),
                result_message=str(body.get("message", "")),
            )
            if not ok:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Command not found for this device."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/users":
            if not self._require_admin_role():
                return
            role = str(body.get("role") or "viewer").strip().lower()
            if role not in {"admin", "viewer"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Role must be 'admin' or 'viewer'."})
                return
            try:
                created = self.server.db.create_user(str(body.get("username", "")), str(body.get("password", "")), role=role)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.CREATED, {"user": created})
            return

        if path == "/api/backup":
            if not self._require_admin_role():
                return
            from .backup import create_server_backup
            try:
                info = create_server_backup(self.server.db.data_dir)
            except OSError as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Backup failed: {exc}"})
                return
            self._send_json(HTTPStatus.CREATED, {"backup": info})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._same_origin():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Request refused: it did not come from this dashboard."})
            return
        try:
            body = self._read_json()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        user = self._require_admin_role()
        if not user:
            return
        if path.startswith("/api/users/") and path.endswith("/role"):
            user_id = urllib.parse.unquote(path[len("/api/users/"):-len("/role")])
            try:
                updated = self.server.db.update_user_role(user_id, str(body.get("role", "")))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if not updated:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return
        if path.startswith("/api/devices/") and path.endswith("/group"):
            device_id = urllib.parse.unquote(path[len("/api/devices/"):-len("/group")])
            try:
                updated = self.server.db.set_device_group(device_id, str(body.get("group_name", "Default")))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if not updated:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return
        if path.startswith("/api/policies/"):
            group_name = urllib.parse.unquote(path[len("/api/policies/"):])
            settings = body.get("settings")
            if not isinstance(settings, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'settings' must be a JSON object."})
                return
            try:
                policy = self.server.db.upsert_policy(group_name, settings, updated_by=user["username"])
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"policy": policy})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/users/"):
            if not self._same_origin():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Request refused: it did not come from this dashboard."})
                return
            if not self._require_admin_role():
                return
            user_id = urllib.parse.unquote(path[len("/api/users/"):])
            try:
                deleted = self.server.db.delete_user(user_id)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return
        if path.startswith("/api/devices/"):
            if not self._same_origin():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Request refused: it did not come from this dashboard."})
                return
            if not self._require_admin_role():
                return
            device_id = urllib.parse.unquote(path[len("/api/devices/"):])
            deleted = self.server.db.delete_device(device_id)
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})


def _is_loopback(host: str) -> bool:
    if host in {"localhost", ""}:
        return host == "localhost"
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def build_ssl_context(cert_file: str | Path, key_file: str | Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_file), str(key_file))
    return context


def create_fleet_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    data_dir: str | Path = "tripwire-server-data",
    *,
    secure_cookies: bool = False,
    tls_cert: str | Path | None = None,
    tls_key: str | Path | None = None,
    setup_code: str | None = None,
    android_fingerprints: list[str] | None = None,
) -> FleetServer:
    """Create a configured FleetServer without blocking (useful for tests & embedding)."""
    context = None
    if tls_cert or tls_key:
        if not (tls_cert and tls_key):
            raise ValueError("Give both --tls-cert and --tls-key.")
        context = build_ssl_context(tls_cert, tls_key)
    db = FleetDatabase(data_dir)
    return FleetServer((host, port), db, secure_cookies=secure_cookies, ssl_context=context, setup_code=setup_code,
                       android_fingerprints=android_fingerprints)


def network_addresses() -> list[str]:
    """This machine's addresses on the local network, for the 'open it here' hint."""
    import socket

    found: list[str] = []
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Connecting a UDP socket sends nothing; it only picks the outgoing interface.
        probe.connect(("192.0.2.1", 9))
        found.append(probe.getsockname()[0])
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            address = str(info[4][0])
            if address not in found and not address.startswith("127."):
                found.append(address)
    except OSError:
        pass
    return found


def run_fleet_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    data_dir: str | Path = "tripwire-server-data",
    *,
    secure_cookies: bool = False,
    tls_cert: str | Path | None = None,
    tls_key: str | Path | None = None,
    allow_insecure_http: bool = False,
    android_fingerprints: list[str] | None = None,
) -> None:
    """Run the TripWire Fleet Server until Ctrl+C."""
    if not (tls_cert and tls_key) and not _is_loopback(host) and not allow_insecure_http and not secure_cookies:
        raise ValueError(
            "Refusing to serve the dashboard to the network over plain HTTP: passwords, tokens and photos would "
            "travel unencrypted. Use --tls-cert and --tls-key, run it behind an HTTPS proxy with --secure-cookies, "
            "or pass --allow-insecure-http on a network you fully trust."
        )
    server = create_fleet_server(host, port, data_dir, secure_cookies=secure_cookies, tls_cert=tls_cert, tls_key=tls_key,
                                 android_fingerprints=android_fingerprints)
    actual_host, actual_port = server.server_address[:2]
    scheme = "https" if tls_cert else "http"
    print(f"TripWire OS Fleet Server listening on {scheme}://{actual_host}:{actual_port}")
    if str(actual_host) in {"0.0.0.0", "::"}:
        for address in network_addresses():
            shown = f"[{address}]" if ":" in address else address
            print(f"Open it from a phone or laptop on this network: {scheme}://{shown}:{actual_port}")
    print(f"Data directory: {server.db.data_dir}")
    if server.push.available:
        print("Phone notifications: ready. Turn them on in the Fleet Console under Alerts.")
    else:
        print(f"Phone notifications: off. {server.push.problem}")
    if server.setup_code:
        print(f"First-time setup code: {server.setup_code}")
        print("Type it on the web page to create the admin account. It works once and only until this server stops.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down TripWire OS Fleet Server...")
    finally:
        server.server_close()
        server.db.close()
