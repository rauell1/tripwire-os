"""Zero-dependency HTTP Fleet Server & Web Dashboard for TripWire OS."""

from __future__ import annotations

import base64
import json
import logging
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .dashboard import DASHBOARD_HTML
from .db import FleetDatabase

SESSION_COOKIE = "tripwire_session"
MAX_BODY_BYTES = 12 * 1024 * 1024  # 12 MB (allows batched events + JPEG images)


class FleetServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding the shared FleetDatabase instance."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], db: FleetDatabase, *, secure_cookies: bool = False) -> None:
        self.db = db
        self.secure_cookies = secure_cookies
        super().__init__(server_address, _FleetRequestHandler)


class _FleetRequestHandler(BaseHTTPRequestHandler):
    server: FleetServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logging.getLogger("tripwire.server").info("%s - %s", self.address_string(), format % args)

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: dict[str, Any], *, set_cookie: str | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if set_cookie is not None:
            self.send_header("Set-Cookie", set_cookie)
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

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

    def _require_device(self) -> dict[str, Any] | None:
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else None
        device_id = self.headers.get("X-TripWire-Device-Id")
        device = self.server.db.authenticate_device(device_id, token)
        if not device:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid device credentials."})
            return None
        return device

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

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if path == "/api/auth/me":
            user = self.server.db.get_session_user(self._cookie_token())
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
            self._send_json(HTTPStatus.OK, {"devices": self.server.db.list_devices()})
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

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        # ---- Auth ----
        if path == "/api/auth/setup":
            if self.server.db.has_users():
                self._send_json(HTTPStatus.CONFLICT, {"error": "Admin account already exists. Please sign in."})
                return
            try:
                user = self.server.db.create_user(str(body.get("username", "")), str(body.get("password", "")))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            token = self.server.db.create_session(user["id"])
            self._send_json(HTTPStatus.CREATED, {"user": user}, set_cookie=self._session_cookie_header(token))
            return

        if path == "/api/auth/login":
            user = self.server.db.authenticate_user(str(body.get("username", "")), str(body.get("password", "")))
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid username or password."})
                return
            token = self.server.db.create_session(user["id"])
            self._send_json(HTTPStatus.OK, {"user": user}, set_cookie=self._session_cookie_header(token))
            return

        if path == "/api/auth/logout":
            self.server.db.delete_session(self._cookie_token())
            self._send_json(HTTPStatus.OK, {"ok": True}, set_cookie=self._session_cookie_header("", clear=True))
            return

        # ---- Admin Device Management & Remote Lock ----
        if path == "/api/devices/enroll":
            if not self._require_admin():
                return
            try:
                enrolled = self.server.db.enroll_device(str(body.get("name", "")))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.CREATED, enrolled)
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
            if not self.server.db.verify_user_password(user["id"], password):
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
                last_ip=self.client_address[0] if self.client_address else None,
                status=body.get("status") if isinstance(body.get("status"), dict) else {},
            )
            pending = self.server.db.pending_commands(device["device_id"])
            self._send_json(HTTPStatus.OK, {"ok": True, "commands": pending})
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

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/devices/"):
            if not self._require_admin():
                return
            device_id = urllib.parse.unquote(path[len("/api/devices/"):])
            deleted = self.server.db.delete_device(device_id)
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Device not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})


def create_fleet_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    data_dir: str | Path = "tripwire-server-data",
    *,
    secure_cookies: bool = False,
) -> FleetServer:
    """Create a configured FleetServer without blocking (useful for tests & embedding)."""
    db = FleetDatabase(data_dir)
    return FleetServer((host, port), db, secure_cookies=secure_cookies)


def run_fleet_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    data_dir: str | Path = "tripwire-server-data",
    *,
    secure_cookies: bool = False,
) -> None:
    """Run the TripWire Fleet Server until Ctrl+C."""
    server = create_fleet_server(host, port, data_dir, secure_cookies=secure_cookies)
    actual_host, actual_port = server.server_address
    print(f"TripWire OS Fleet Server listening on http://{actual_host}:{actual_port}")
    print(f"Data directory: {server.db.data_dir}")
    print("Open the URL above in your browser to create an admin account and enroll laptops. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down TripWire OS Fleet Server...")
    finally:
        server.server_close()
        server.db.close()
