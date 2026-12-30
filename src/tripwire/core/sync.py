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

LOCATION_INTERVAL_SECONDS = 15 * 60


def parse_connect_command(text: str) -> dict[str, Any] | None:
    """Read the 'tripwire server connect ...' command the Fleet Console shows after enrolling."""
    import shlex

    text = (text or "").strip()
    if text.startswith("tripwire://pair"):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(text).query)
        url = (query.get("url") or [""])[0].strip()
        code = (query.get("code") or [""])[0].strip()
        if url.startswith(("http://", "https://")) and code:
            return {"url": url.rstrip("/"), "pairing_code": code, "device_id": "", "token": "",
                    "allow_remote_lock": False, "allow_insecure_http": url.startswith("http://")}
        return None
    if "server" not in text or ("connect" not in text and "pair" not in text):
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
        if word in ("--url", "--device-id", "--token", "--code") and index + 1 < len(words):
            values[word] = words[index + 1].strip()
            index += 2
            continue
        if word.startswith("--"):
            flags.add(word)
        index += 1
    url, device_id, token = values.get("--url", ""), values.get("--device-id", ""), values.get("--token", "")
    code = values.get("--code", "")
    if not url.startswith(("http://", "https://")) or not ((device_id and token) or code):
        return None
    result = {
        "url": url.rstrip("/"),
        "device_id": device_id,
        "token": token,
        "allow_remote_lock": "--allow-remote-lock" in flags,
        "allow_insecure_http": "--allow-insecure-http" in flags,
    }
    if code:
        result.update({"pairing_code": code, "allow_remote_alarm": "--allow-remote-alarm" in flags,
                       "share_location": "--share-location" in flags})
    return result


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
        change_lock_screen: bool = False,
        clock: Callable[[], float] = time.monotonic,
        alert_fn: Callable[..., tuple[bool, str]] | None = None,
        locate_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.settings = settings
        self.state_dir = Path(state_dir).expanduser()
        self.queue_path = self.state_dir / "sync-queue.jsonl"
        self.logger = logger or logging.getLogger("tripwire.agent")
        self._lock_fn = lock_fn
        self.change_lock_screen = change_lock_screen
        self._clock = clock
        self._file_lock = threading.Lock()
        self._last_sync_monotonic: float = 0.0
        self.last_error: str | None = None
        # Commands already carried out, so a repeated heartbeat answer (for
        # example after a lost acknowledgement) never locks the laptop twice.
        self._handled_commands: list[str] = []
        self._warned_tls = False
        self._warned_http = False
        if alert_fn is None:
            from .remote_alert import launch_remote_alert as alert_fn
        if locate_fn is None:
            from .locate import locate as locate_fn
        self._alert_fn = alert_fn
        self._locate_fn = locate_fn
        # Location is read in the background (it can take seconds) and sent
        # with the next heartbeat.
        self._location_lock = threading.Lock()
        self._pending_location: dict[str, Any] | None = None
        self._last_location_monotonic: float | None = None
        self._locating = False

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

    def _heartbeat_body(self, status_info: dict[str, Any] | None = None,
                        location: dict[str, Any] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {
            "hostname": socket.gethostname(),
            "os_info": platform.platform(),
            "username": getpass.getuser(),
            "agent_version": __version__,
            "allow_remote_lock": bool(self.settings.allow_remote_lock),
            "allow_remote_alarm": bool(self.settings.allow_remote_alarm),
            "allow_lost_mode": bool(self.settings.allow_lost_mode),
            "allow_location": bool(self.settings.share_location),
            "policy_version": int(self.settings.policy_version),
            "lost_mode_active": self._lost_mode_is_active(),
            "status": status_info or {},
        }
        if location is not None and self.settings.share_location:
            body["location"] = location
        return body

    def _lost_mode_is_active(self) -> bool:
        from .lost_mode import is_lost_mode_active

        return is_lost_mode_active(self.state_dir)

    def send_goodbye(self) -> bool:
        """Tell the Fleet Server this agent is stopping, so the owner hears about it straight away."""
        if not self.is_configured:
            return False
        try:
            self._post_json("/api/agent/heartbeat", self._heartbeat_body({"agent_stopping": True}), timeout=5.0)
            return True
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            self.logger.info("Could not tell the Fleet Server that the agent is stopping: %s", exc)
            return False

    def _take_location(self) -> dict[str, Any] | None:
        """A freshly read location to send, starting a background read when one is due."""
        if not self.settings.share_location:
            return None
        with self._location_lock:
            ready, self._pending_location = self._pending_location, None
            now = self._clock()
            due = self._last_location_monotonic is None or now - self._last_location_monotonic >= LOCATION_INTERVAL_SECONDS
            if due and not self._locating:
                self._locating = True
                self._last_location_monotonic = now
                threading.Thread(target=self._read_location, name="tripwire-locate", daemon=True).start()
        return ready

    def _read_location(self) -> None:
        try:
            report = self._locate_fn()
        except Exception as exc:  # a location problem must never stop syncing
            self.logger.debug("Could not read the location: %s", exc)
            report = None
        with self._location_lock:
            if report:
                self._pending_location = report
            self._locating = False

    def pair(self, code: str) -> tuple[bool, str]:
        """Swap a pairing code from the Fleet Console for this laptop's device ID and token."""
        if not self.settings.url:
            return False, "Fill in the server address first."
        try:
            self.check_transport()
            data = json.dumps({"code": code}).encode("utf-8")
            request = urllib.request.Request(f"{self._base_url()}/api/agent/pair", data=data, method="POST",
                                             headers={"Content-Type": "application/json",
                                                      "User-Agent": f"TripWireOS/{__version__}"})
            with urllib.request.urlopen(request, timeout=15, context=self._ssl_context()) as response:
                answer = json.loads(response.read().decode("utf-8", errors="replace") or "{}")
        except urllib.error.HTTPError as exc:
            try:
                reason = json.loads(exc.read().decode("utf-8", errors="replace")).get("error")
            except (ValueError, OSError, AttributeError):
                reason = None
            if exc.code == 429:
                return False, reason or "Too many wrong codes. Wait a few minutes and try again."
            return False, reason or f"The server refused the code ({exc.code})."
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return False, f"Could not reach the server: {getattr(exc, 'reason', exc)}."
        except ValueError as exc:
            return False, str(exc)
        device_id, token = answer.get("device_id"), answer.get("device_token")
        if not (isinstance(device_id, str) and isinstance(token, str) and device_id and token):
            return False, "The server gave an unexpected answer."
        self.settings.device_id = device_id
        self.settings.device_token = token
        self.settings.enabled = True
        name = answer.get("name") or device_id
        return True, f"Paired as '{name}'."

    def test_connection(self) -> tuple[bool, str]:
        """Send one heartbeat to check the address and token. Pending commands are left for the agent."""
        if not self.is_configured:
            return False, "Fill in the server address, device ID and device token first."
        try:
            self._post_json("/api/agent/heartbeat", self._heartbeat_body(), timeout=10.0)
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
        geofence: Any | None = None,
        apply_policy: Callable[[dict[str, Any]], bool] | None = None,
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
        policy_applied = False
        try:
            uploaded = self._flush_queue(resolve_capture=resolve_capture)
            location = self._take_location()
            if location is not None and geofence is not None and record_audit_event is not None:
                from .geofence import evaluate_geofence
                g_flags, g_details = evaluate_geofence(geofence, location)
                if g_flags:
                    geo_event = TripWireEvent(
                        event_type="GEOFENCE_ALERT",
                        source="TripWire geofence monitor",
                        username=getpass.getuser(),
                        risk_flags=g_flags,
                        details={**g_details, "location": location},
                    )
                    record_audit_event(geo_event)
                    uploaded += self._flush_queue(resolve_capture=resolve_capture)
            try:
                hb = self._post_json("/api/agent/heartbeat", self._heartbeat_body(status_info, location))
            except Exception:
                if location is not None:
                    with self._location_lock:
                        self._pending_location = self._pending_location or location
                raise
            if (
                isinstance(hb, dict)
                and isinstance(hb.get("policy"), dict)
                and self.settings.allow_policy_push
                and apply_policy is not None
            ):
                if apply_policy(hb["policy"]):
                    policy_applied = True
            commands = hb.get("commands") if isinstance(hb, dict) else None
            if isinstance(commands, list):
                for cmd in commands:
                    if isinstance(cmd, dict):
                        self._handle_command(cmd, record_audit_event=record_audit_event)
                        commands_handled += 1
            if commands_handled:
                # Flush any audit events generated by remote commands immediately.
                uploaded += self._flush_queue(resolve_capture=resolve_capture)
            from .lost_mode import record_last_server_sync
            record_last_server_sync(self.state_dir)
            self.last_error = None
            return {
                "synced": True,
                "uploaded": uploaded,
                "commands_handled": commands_handled,
                "policy_applied": policy_applied,
            }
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

        if command_type in {"SOUND_ALARM", "SHOW_MESSAGE", "LOCATE"}:
            payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
            if command_type == "LOCATE":
                allowed = self.settings.share_location
                denied_message = "Find my laptop is turned off on this laptop (server.share_location is false)."
            else:
                allowed = self.settings.allow_remote_alarm
                denied_message = "Remote alarm and messages are turned off on this laptop (server.allow_remote_alarm is false)."
            if not allowed:
                status, message, audit_type = "denied", denied_message, f"REMOTE_{command_type}_DENIED"
            else:
                try:
                    if command_type == "LOCATE":
                        report = self._locate_fn()
                        self._post_json("/api/agent/heartbeat", self._heartbeat_body(location=report))
                        from .locate import describe

                        ok, message = True, describe(report)
                    else:
                        seconds = payload.get("seconds", 60)
                        ok, message = self._alert_fn(
                            str(payload.get("message") or ""),
                            sound=command_type == "SOUND_ALARM" or bool(payload.get("sound")),
                            seconds=int(seconds) if isinstance(seconds, (int, float)) else 60,
                        )
                except Exception as exc:
                    ok, message = False, f"Could not carry out {command_type}: {exc}"
                status = "completed" if ok else "failed"
                audit_type = f"REMOTE_{command_type}" + ("" if ok else "_FAILED")
            if record_audit_event is not None:
                record_audit_event(TripWireEvent(
                    event_type=audit_type,
                    source="TripWire fleet remote command",
                    username=getpass.getuser(),
                    details={"command_id": command_id, "issued_by": issued_by, "reason": reason, "result": message},
                ))
            try:
                self._post_json(ack_path, {"status": status, "message": message})
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                self.logger.warning("Failed to acknowledge remote command %s: %s", command_id, exc)
            return

        if command_type in {"LOST_MODE_ON", "LOST_MODE_OFF"}:
            from .lost_mode import activate_lost_mode, clear_lost_mode

            payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
            real_desktop = self._lock_fn is lock_workstation
            if command_type == "LOST_MODE_OFF":
                existed = clear_lost_mode(self.state_dir, update_lockscreen=real_desktop)
                status = "completed"
                message = "Persistent Lost Mode cleared." if existed else "Lost Mode was already off."
                audit_type = "LOST_MODE_CLEARED"
            else:
                allowed = bool(self.settings.allow_lost_mode)
                if not allowed:
                    status = "denied"
                    message = "Lost Mode is turned off on this laptop. Run 'tripwire lost-mode allow' on it first."
                    audit_type = "LOST_MODE_DENIED"
                else:
                    msg_text = str(payload.get("message") or "").strip()
                    want_sound = bool(payload.get("sound", True))
                    want_lock = bool(payload.get("lock_workstation", True))
                    pin_hash = payload.get("unlock_pin_hash") if isinstance(payload.get("unlock_pin_hash"), str) else None
                    state = activate_lost_mode(
                        self.state_dir,
                        message=msg_text,
                        sound=want_sound,
                        triggered_by=f"remote:{issued_by}",
                        unlock_pin_hash=pin_hash,
                        lock_workstation=want_lock,
                        update_lockscreen=real_desktop and self.change_lock_screen,
                    )
                    if want_lock and self.settings.allow_remote_lock:
                        try:
                            self._lock_fn()
                        except Exception:
                            pass
                    try:
                        ok, launch_msg = self._alert_fn(
                            state.message,
                            sound=state.sound,
                            seconds=300,
                            persistent=True,
                            state_dir=self.state_dir,
                        )
                    except TypeError:
                        ok, launch_msg = self._alert_fn(state.message, sound=state.sound, seconds=300)
                    status = "completed" if ok else "failed"
                    message = launch_msg
                    audit_type = "LOST_MODE_ACTIVATED" if ok else "LOST_MODE_FAILED"
            if record_audit_event is not None:
                record_audit_event(TripWireEvent(
                    event_type=audit_type,
                    source="TripWire fleet remote command",
                    username=getpass.getuser(),
                    details={"command_id": command_id, "issued_by": issued_by, "reason": reason, "result": message},
                ))
            try:
                self._post_json(ack_path, {"status": status, "message": message})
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
