"""Agent-side Fleet Server synchronization client with offline queue and remote lock execution."""

from __future__ import annotations

import base64
import getpass
import json
import logging
import os
import platform
import socket
import ssl
import threading
import time
import ipaddress
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from ..config import ServerSettings
from ..models import TripWireEvent
from .remote_lock import lock_workstation


def parse_connect_command(text: str) -> dict[str, Any] | None:
    """Read the 'tripwire server connect ...' command the Fleet Console shows after enrolling."""
    import shlex

    text = (text or "").strip()
    if "server" not in text or "connect" not in text:
        return None
    try:
        words = shlex.split(text.replace("\r", " ").replace("\n", " "))
    except ValueError:
        return None
    values: dict[str, str] = {}
    flags: set[str] = set()
    index = 0
    while index < len(words):
        word = words[index]
        if word in ("--url", "--device-id", "--token") and index + 1 < len(words):
            values[word] = words[index + 1].strip()
            index += 2
            continue
        if word.startswith("--"):
            flags.add(word)
        index += 1
    url, device_id, token = values.get("--url", ""), values.get("--device-id", ""), values.get("--token", "")
    if not (url.startswith(("http://", "https://")) and device_id and token):
        return None
    return {
        "url": url.rstrip("/"),
        "device_id": device_id,
        "token": token,
        "allow_remote_lock": "--allow-remote-lock" in flags,
        "allow_insecure_http": "--allow-insecure-http" in flags,
    }


_CGNAT = ipaddress.ip_network("100.64.0.0/10")  # Tailscale and carrier-grade NAT


def _resolve_addresses(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """The IP addresses a host name points to (the name itself if it is an address)."""
    if not host:
        return []
    try:
        return [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    found = []
    for info in infos:
        try:
            found.append(ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]))
        except ValueError:
            continue
    return found


def _is_home_network(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for addresses that stay inside a home or office network (or a Tailscale tailnet)."""
    if address.is_loopback or address.is_link_local:
        return True
    if isinstance(address, ipaddress.IPv4Address) and address in _CGNAT:
        return True
    return address.is_private and not address.is_unspecified and not address.is_multicast


class FleetSyncClient:
    """Push heartbeats, events, and captured images to a TripWire Fleet Server."""

    def __init__(
        self,
        settings: ServerSettings,
        state_dir: str | Path,
        *,
        logger: logging.Logger | None = None,
        lock_fn: Callable[[], tuple[bool, str]] = lock_workstation,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.state_dir = Path(state_dir).expanduser()
        self.queue_path = self.state_dir / "sync-queue.jsonl"
        self.logger = logger or logging.getLogger("tripwire.agent")
        self._lock_fn = lock_fn
        self._clock = clock
        self._file_lock = threading.Lock()
        self._last_sync_monotonic: float = 0.0
        self.last_error: str | None = None
        # Commands already carried out, so a repeated heartbeat answer (for
        # example after a lost acknowledgement) never locks the laptop twice.
        self._handled_commands: list[str] = []
        self._warned_tls = False
        self._warned_http = False

    @property
    def is_configured(self) -> bool:
        return bool(self.settings.enabled and self.settings.url and self.settings.device_token)

    def _base_url(self) -> str:
        return str(self.settings.url or "").rstrip("/")

    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self._base_url().startswith("https://"):
            return None
        if self.settings.verify_tls:
            ca_file = (self.settings.ca_file or "").strip()
            if ca_file:
                path = Path(ca_file).expanduser()
                if not path.is_file():
                    raise ValueError(f"The Fleet Server certificate file was not found: {path}")
                return ssl.create_default_context(cafile=str(path))
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def check_transport(self) -> None:
        """Refuse to send the device token unencrypted over a network."""
        parsed = urllib.parse.urlparse(self._base_url())
        if parsed.scheme == "https":
            if not self.settings.verify_tls and not self._warned_tls:
                self._warned_tls = True
                self.logger.warning("Fleet Server certificate checks are OFF; anyone on the network could pretend to "
                                    "be the server. Turn verify_tls back on once the server has a real certificate.")
            return
        if parsed.scheme != "http":
            raise ValueError("The Fleet Server URL must start with https://")
        host = (parsed.hostname or "").lower()
        addresses = _resolve_addresses(host)
        if host == "localhost" or (addresses and all(address.is_loopback for address in addresses)):
            return
        if not self.settings.allow_insecure_http:
            raise ValueError("Refusing to sync over plain http:// to another computer: the device token and photos "
                             "would travel unencrypted. Use an https:// server URL, or, for a server on your own "
                             "home network (such as a phone), turn on 'Allow plain http:// on my home network' "
                             "(tripwire server connect ... --allow-insecure-http).")
        if not addresses:
            raise ValueError(f"Could not find the Fleet Server '{host}' on the network. Check the address and that "
                             "both devices are on the same Wi-Fi.")
        if not all(_is_home_network(address) for address in addresses):
            raise ValueError(f"Refusing plain http:// to '{host}': it is a public internet address, and the device "
                             "token and photos would cross the internet unencrypted. Use https:// for that server.")
        if not self._warned_http:
            self._warned_http = True
            self.logger.warning("Syncing to the Fleet Server over plain http:// on the local network. Anyone on the "
                                "same Wi-Fi could read the traffic; use https:// when you can.")

    def _post_json(self, path: str, payload: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        self.check_transport()
        url = f"{self._base_url()}{path}"
        data = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.settings.device_token}",
            "User-Agent": f"TripWireOS/{__version__}",
        }
        if self.settings.device_id:
            headers["X-TripWire-Device-Id"] = self.settings.device_id
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=timeout, context=self._ssl_context()) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    def test_connection(self) -> tuple[bool, str]:
        """Send one heartbeat to check the address and token. Pending commands are left for the agent."""
        if not self.is_configured:
            return False, "Fill in the server address, device ID and device token first."
        try:
            self._post_json("/api/agent/heartbeat", {
                "hostname": socket.gethostname(),
                "os_info": platform.platform(),
                "username": getpass.getuser(),
                "agent_version": __version__,
                "allow_remote_lock": bool(self.settings.allow_remote_lock),
                "status": {},
            }, timeout=10.0)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                return False, "The server did not accept this device ID and token. Enroll the laptop again and copy the new command."
            return False, f"The server answered with an error ({exc.code})."
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError):
                detail = getattr(reason, "verify_message", None) or str(reason)
                return False, (f"The server's certificate could not be checked ({detail}). For a self-signed "
                               "certificate, copy its cert.pem to this laptop and give it with --ca-file.")
            return False, f"Could not reach the server: {reason}. Check the address, and that both devices are on the same network."
        except ValueError as exc:
            return False, str(exc)
        return True, "Connected. The server accepted this laptop."

    def enqueue(self, event: TripWireEvent) -> None:
        """Persist an event in the local outbound queue so offline events sync later."""
        if not self.is_configured:
            return
        with self._file_lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            line = json.dumps(event.to_record(), ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
            with self.queue_path.open("a", encoding="utf-8", newline="") as handle:
                handle.write(line)
                handle.flush()

    def maybe_sync(
        self,
        *,
        resolve_capture: Callable[[str | None], Path | None] | None = None,
        status_info: dict[str, Any] | None = None,
        record_audit_event: Callable[[TripWireEvent], None] | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Flush queued events, send a heartbeat, and handle any pending remote commands."""
        if not self.is_configured:
            return {"synced": False, "reason": "not_configured"}
        now = self._clock()
        if not force and self._last_sync_monotonic > 0 and (now - self._last_sync_monotonic) < self.settings.sync_interval_seconds:
            return {"synced": False, "reason": "interval"}
        self._last_sync_monotonic = now

        uploaded = 0
        commands_handled = 0
        try:
            uploaded = self._flush_queue(resolve_capture=resolve_capture)
            hb = self._post_json(
                "/api/agent/heartbeat",
                {
                    "hostname": socket.gethostname(),
                    "os_info": platform.platform(),
                    "username": getpass.getuser(),
                    "agent_version": __version__,
                    "allow_remote_lock": bool(self.settings.allow_remote_lock),
                    "status": status_info or {},
                },
            )
            commands = hb.get("commands") if isinstance(hb, dict) else None
            if isinstance(commands, list):
                for cmd in commands:
                    if isinstance(cmd, dict):
                        self._handle_command(cmd, record_audit_event=record_audit_event)
                        commands_handled += 1
            if commands_handled:
                # Flush any audit events generated by remote commands immediately.
                uploaded += self._flush_queue(resolve_capture=resolve_capture)
            self.last_error = None
            return {"synced": True, "uploaded": uploaded, "commands_handled": commands_handled}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            self.last_error = str(exc)
            self.logger.debug("Fleet sync failed (will retry): %s", exc)
            return {"synced": False, "error": str(exc)}

    def _flush_queue(self, *, resolve_capture: Callable[[str | None], Path | None] | None = None) -> int:
        with self._file_lock:
            if not self.queue_path.exists():
                return 0
            try:
                lines = [ln for ln in self.queue_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            except OSError:
                return 0
        if not lines:
            return 0

        batch: list[dict[str, Any]] = []
        valid_lines: list[str] = []
        for line in lines[:50]:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            item: dict[str, Any] = {"record": record}
            if self.settings.upload_images and resolve_capture and record.get("file_path"):
                img_path = resolve_capture(record.get("file_path"))
                if img_path and img_path.is_file():
                    try:
                        img_bytes = img_path.read_bytes()
                        if len(img_bytes) <= 8 * 1024 * 1024:
                            item["image_name"] = img_path.name
                            item["image_base64"] = base64.b64encode(img_bytes).decode("ascii")
                    except OSError:
                        pass
            batch.append(item)
            valid_lines.append(line)

        if batch:
            self._post_json("/api/agent/events", {"events": batch}, timeout=30.0)

        remaining = lines[len(valid_lines):]
        with self._file_lock:
            if remaining:
                temp = self.queue_path.with_suffix(".jsonl.tmp")
                temp.write_text("\n".join(remaining) + "\n", encoding="utf-8")
                os.replace(temp, self.queue_path)
            else:
                self.queue_path.unlink(missing_ok=True)
        return len(batch)

    def _handle_command(
        self,
        cmd: dict[str, Any],
        *,
        record_audit_event: Callable[[TripWireEvent], None] | None = None,
    ) -> None:
        command_id = str(cmd.get("command_id") or "")
        command_type = str(cmd.get("command_type") or "").upper()
        issued_by = str(cmd.get("issued_by") or "admin")
        reason = cmd.get("reason")
        if not command_id:
            return
        ack_path = f"/api/agent/commands/{urllib.parse.quote(command_id, safe='')}/ack"
        if command_id in self._handled_commands:
            try:
                self._post_json(ack_path, {"status": "completed", "message": "Already carried out."})
            except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                pass
            return
        self._handled_commands = (self._handled_commands + [command_id])[-200:]

        if command_type == "LOCK_WORKSTATION":
            if not self.settings.allow_remote_lock:
                status = "denied"
                message = "Remote lock is disabled on this device (server.allow_remote_lock is false)."
                audit_type = "REMOTE_LOCK_DENIED"
            else:
                ok, message = self._lock_fn()
                status = "completed" if ok else "failed"
                audit_type = "REMOTE_LOCK_EXECUTED" if ok else "REMOTE_LOCK_FAILED"
            if record_audit_event is not None:
                audit = TripWireEvent(
                    event_type=audit_type,
                    source="TripWire fleet remote command",
                    username=getpass.getuser(),
                    details={
                        "command_id": command_id,
                        "issued_by": issued_by,
                        "reason": reason,
                        "result": message,
                    },
                )
                record_audit_event(audit)
            try:
                self._post_json(
                    ack_path,
                    {"status": status, "message": message},
                )
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                self.logger.warning("Failed to acknowledge remote command %s: %s", command_id, exc)
            return

        try:
            self._post_json(
                ack_path,
                {"status": "denied", "message": f"Unsupported command type: {command_type}"},
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            pass
