"""Typed configuration loading and path conventions for TripWire."""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when a TripWire configuration is malformed or unsafe."""


def default_config_path() -> Path:
    """Return a per-user configuration path without creating it."""
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        return base / "TripWire" / "config.json"
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "tripwire" / "config.json"


def default_state_dir() -> Path:
    """Return an OS-appropriate per-user runtime/evidence-queue directory."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "TripWire"
    base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return base / "tripwire"


@dataclass(slots=True)
class AgentSettings:
    poll_interval_seconds: int = 5
    capture_cooldown_seconds: int = 60
    event_log_cooldown_seconds: int = 10
    correlation_window_seconds: int = 600
    off_hours_start: str = "22:00"
    off_hours_end: str = "06:00"


@dataclass(slots=True)
class CameraSettings:
    enabled: bool = False
    device_index: int = 0
    capture_on: list[str] = field(default_factory=lambda: ["LOGIN_FAILED"])
    allow_capture_without_external_storage: bool = False
    warmup_frames: int = 4


@dataclass(slots=True)
class StorageSettings:
    mode: str = "local"
    local_path: str | None = None
    mount_path: str | None = None
    vault_name: str = "TripWire_Vault"
    expected_label: str | None = None
    expected_uuid: str | None = None
    minimum_free_mb: int = 100
    allow_unverified_mount: bool = False
    retention_days: int = 30
    max_captures_mb: int = 500
    hash_chain: bool = True


@dataclass(slots=True)
class ServerSettings:
    enabled: bool = False
    url: str | None = None
    device_id: str | None = None
    device_token: str | None = None
    upload_images: bool = True
    allow_remote_lock: bool = False
    sync_interval_seconds: int = 15
    verify_tls: bool = True
    # Plain http:// to a server on your own network (a phone or PC at home,
    # or a Tailscale address). Never allowed for public internet addresses.
    allow_insecure_http: bool = False
    # A certificate file to trust for a self-signed https:// server, so
    # certificate checks can stay on.
    ca_file: str | None = None
    # Let the Fleet Console sound an alarm or show a message on this laptop.
    allow_remote_alarm: bool = False
    # Let the Fleet Console engage Persistent Lost Mode (survives reboots until cleared).
    allow_lost_mode: bool = False
    # Send this laptop's position and Wi-Fi name to the Fleet Server (Find my laptop).
    share_location: bool = False
    # Accept central policy updates pushed by Fleet Console admins for this device's group.
    allow_policy_push: bool = False
    # Last applied Fleet Console policy version number.
    policy_version: int = 0


@dataclass(slots=True)
class UsbGuardSettings:
    # Owner's trusted USB serials, device IDs, or volume labels (case-insensitive).
    trusted_devices: list[str] = field(default_factory=list)
    # Automatically lock the workstation when an untrusted USB storage device is inserted.
    auto_lock_on_unknown_usb: bool = False
    # Read-only scan of newly mounted removable drives for suspicious script/autorun files.
    scan_suspicious_files: bool = True


@dataclass(slots=True)
class GeofenceSettings:
    # Alert when the laptop connects to an untrusted Wi-Fi or moves outside a safe radius.
    enabled: bool = False
    trusted_wifi_ssids: list[str] = field(default_factory=list)
    safe_latitude: float | None = None
    safe_longitude: float | None = None
    safe_radius_km: float = 5.0


@dataclass(slots=True)
class LostModeSettings:
    # Offline triggers that engage Lost Mode even with no internet. All are off by default and
    # need the owner unlock PIN, or an offline laptop would have no way out.
    failed_login_threshold: int = 0
    trigger_on_untrusted_usb: bool = False
    offline_deadman_days: int = 0
    # Salted scrypt hash of the owner's offline unlock PIN (never stored in plaintext).
    owner_unlock_pin_hash: str | None = None
    # Also replace the Windows lock screen picture while Lost Mode is on.
    change_lock_screen: bool = False
    default_message: str = "This laptop has been reported lost or stolen. Please return it to its owner."


@dataclass(slots=True)
class MonitorSettings:
    windows_security: bool = True
    windows_usb_storage: bool = True
    linux_auth_log: bool = True
    linux_usb_storage: bool = True
    linux_external_mounts: bool = True


@dataclass(slots=True)
class AlertSettings:
    # Desktop notification from the agent for wrong passwords, risky sign-ins
    # and USB drives plugged in while the screen is locked.
    desktop_notifications: bool = True


PHONE_ALERT_SERVICES = ("ntfy", "telegram", "email")


@dataclass(slots=True)
class PhoneAlertSettings:
    # Alerts sent by this laptop straight to the owner's own phone or email,
    # with no Fleet Server needed. Each person sets up their own.
    enabled: bool = False
    service: str = "ntfy"
    ntfy_server: str = "https://ntfy.sh"
    ntfy_topic: str | None = None
    ntfy_token: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    email_smtp_host: str | None = None
    email_smtp_port: int = 587
    email_username: str | None = None
    email_password: str | None = None
    email_from: str | None = None
    email_to: str | None = None
    include_photo: bool = True
    max_per_hour: int = 20


@dataclass(slots=True)
class AppConfig:
    version: int = 1
    agent: AgentSettings = field(default_factory=AgentSettings)
    camera: CameraSettings = field(default_factory=CameraSettings)
    storage: StorageSettings = field(default_factory=StorageSettings)
    monitors: MonitorSettings = field(default_factory=MonitorSettings)
    alerts: AlertSettings = field(default_factory=AlertSettings)
    server: ServerSettings = field(default_factory=ServerSettings)
    phone_alerts: PhoneAlertSettings = field(default_factory=PhoneAlertSettings)
    usb_guard: UsbGuardSettings = field(default_factory=UsbGuardSettings)
    geofence: GeofenceSettings = field(default_factory=GeofenceSettings)
    lost_mode: LostModeSettings = field(default_factory=LostModeSettings)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AppConfig":
        """Build a config while rejecting unknown top-level and nested keys."""
        if not isinstance(data, dict):
            raise ConfigError("Configuration root must be a JSON object.")
        allowed = {"version", "agent", "camera", "storage", "monitors", "alerts", "server", "phone_alerts", "usb_guard", "geofence", "lost_mode"}
        unknown = set(data) - allowed
        if unknown:
            raise ConfigError(f"Unknown configuration key(s): {', '.join(sorted(unknown))}")

        def section(name: str, model: type, defaults: Any) -> Any:
            raw = data.get(name, {})
            if not isinstance(raw, dict):
                raise ConfigError(f"'{name}' must be a JSON object.")
            fields = set(model.__dataclass_fields__)
            extra = set(raw) - fields
            if extra:
                raise ConfigError(f"Unknown '{name}' setting(s): {', '.join(sorted(extra))}")
            values = {item.name: getattr(defaults, item.name) for item in model.__dataclass_fields__.values()}
            values.update(raw)
            if name == "storage" and "mode" not in raw and raw.get("mount_path"):
                values["mode"] = "external"
            try:
                return model(**values)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"Invalid '{name}' settings: {exc}") from exc

        try:
            raw_version = data.get("version", 1)
            if type(raw_version) is not int:
                raise ConfigError("Config version must be an integer.")
            version = raw_version
            if version != 1:
                raise ConfigError(f"Unsupported config version: {version}")
            config = cls(
                version=version,
                agent=section("agent", AgentSettings, AgentSettings()),
                camera=section("camera", CameraSettings, CameraSettings()),
                storage=section("storage", StorageSettings, StorageSettings()),
                monitors=section("monitors", MonitorSettings, MonitorSettings()),
                alerts=section("alerts", AlertSettings, AlertSettings()),
                server=section("server", ServerSettings, ServerSettings()),
                phone_alerts=section("phone_alerts", PhoneAlertSettings, PhoneAlertSettings()),
                usb_guard=section("usb_guard", UsbGuardSettings, UsbGuardSettings()),
                geofence=section("geofence", GeofenceSettings, GeofenceSettings()),
                lost_mode=section("lost_mode", LostModeSettings, LostModeSettings()),
            )
        except (TypeError, ValueError) as exc:
            if isinstance(exc, ConfigError):
                raise
            raise ConfigError(str(exc)) from exc
        config.validate()
        return config

    def validate(self) -> None:
        """Validate ranges and formats that should not reach the agent."""
        if type(self.version) is not int or self.version != 1:
            raise ConfigError("version must be the supported integer value 1.")
        for name, value in (("agent.poll_interval_seconds", self.agent.poll_interval_seconds),
                            ("agent.capture_cooldown_seconds", self.agent.capture_cooldown_seconds),
                            ("agent.event_log_cooldown_seconds", self.agent.event_log_cooldown_seconds),
                            ("agent.correlation_window_seconds", self.agent.correlation_window_seconds),
                            ("camera.device_index", self.camera.device_index),
                            ("camera.warmup_frames", self.camera.warmup_frames),
                            ("storage.minimum_free_mb", self.storage.minimum_free_mb),
                            ("storage.retention_days", self.storage.retention_days),
                            ("storage.max_captures_mb", self.storage.max_captures_mb),
                            ("server.sync_interval_seconds", self.server.sync_interval_seconds),
                            ("server.policy_version", self.server.policy_version),
                            ("lost_mode.failed_login_threshold", self.lost_mode.failed_login_threshold),
                            ("lost_mode.offline_deadman_days", self.lost_mode.offline_deadman_days)):
            if type(value) is not int:
                raise ConfigError(f"{name} must be an integer.")
        if not 1 <= self.agent.poll_interval_seconds <= 3600:
            raise ConfigError("agent.poll_interval_seconds must be between 1 and 3600.")
        if not 0 <= self.agent.capture_cooldown_seconds <= 86400:
            raise ConfigError("agent.capture_cooldown_seconds must be between 0 and 86400.")
        if not 0 <= self.agent.event_log_cooldown_seconds <= 86400:
            raise ConfigError("agent.event_log_cooldown_seconds must be between 0 and 86400 (0 disables event coalescing).")
        if not 1 <= self.agent.correlation_window_seconds <= 86400:
            raise ConfigError("agent.correlation_window_seconds must be between 1 and 86400.")
        for setting_name, value in (("off_hours_start", self.agent.off_hours_start), ("off_hours_end", self.agent.off_hours_end)):
            try:
                if not isinstance(value, str) or len(value) != 5:
                    raise ValueError
                hour, minute = value.split(":", 1)
                if not (0 <= int(hour) <= 23 and 0 <= int(minute) <= 59):
                    raise ValueError
            except (AttributeError, ValueError):
                raise ConfigError(f"agent.{setting_name} must use 24-hour HH:MM format.") from None
        if self.camera.device_index < 0:
            raise ConfigError("camera.device_index cannot be negative.")
        if not 0 <= self.camera.warmup_frames <= 30:
            raise ConfigError("camera.warmup_frames must be between 0 and 30.")
        if not isinstance(self.camera.capture_on, list) or not all(isinstance(x, str) and x.strip() for x in self.camera.capture_on):
            raise ConfigError("camera.capture_on must be a list of event-type names.")
        if self.storage.mode not in {"local", "external"}:
            raise ConfigError("storage.mode must be 'local' or 'external'.")
        if self.storage.minimum_free_mb < 0:
            raise ConfigError("storage.minimum_free_mb cannot be negative.")
        if self.storage.retention_days < 0:
            raise ConfigError("storage.retention_days cannot be negative (0 disables age pruning).")
        if self.storage.max_captures_mb < 0:
            raise ConfigError("storage.max_captures_mb cannot be negative (0 disables size pruning).")
        if not 5 <= self.server.sync_interval_seconds <= 3600:
            raise ConfigError("server.sync_interval_seconds must be between 5 and 3600.")
        if not isinstance(self.storage.vault_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", self.storage.vault_name) or self.storage.vault_name in {".", ".."}:
            raise ConfigError("storage.vault_name must be a simple directory name (letters, digits, spaces, dot, dash or underscore).")
        for name, value in (("camera.enabled", self.camera.enabled),
                            ("camera.allow_capture_without_external_storage", self.camera.allow_capture_without_external_storage),
                            ("storage.allow_unverified_mount", self.storage.allow_unverified_mount),
                            ("storage.hash_chain", self.storage.hash_chain),
                            ("monitors.windows_security", self.monitors.windows_security),
                            ("monitors.windows_usb_storage", self.monitors.windows_usb_storage),
                            ("monitors.linux_auth_log", self.monitors.linux_auth_log),
                            ("monitors.linux_usb_storage", self.monitors.linux_usb_storage),
                            ("monitors.linux_external_mounts", self.monitors.linux_external_mounts),
                            ("alerts.desktop_notifications", self.alerts.desktop_notifications),
                            ("server.enabled", self.server.enabled),
                            ("server.upload_images", self.server.upload_images),
                            ("server.allow_remote_lock", self.server.allow_remote_lock),
                            ("server.verify_tls", self.server.verify_tls),
                            ("server.allow_insecure_http", self.server.allow_insecure_http),
                            ("server.allow_remote_alarm", self.server.allow_remote_alarm),
                            ("server.allow_lost_mode", self.server.allow_lost_mode),
                            ("server.share_location", self.server.share_location),
                            ("server.allow_policy_push", self.server.allow_policy_push),
                            ("usb_guard.auto_lock_on_unknown_usb", self.usb_guard.auto_lock_on_unknown_usb),
                            ("usb_guard.scan_suspicious_files", self.usb_guard.scan_suspicious_files),
                            ("geofence.enabled", self.geofence.enabled),
                            ("lost_mode.trigger_on_untrusted_usb", self.lost_mode.trigger_on_untrusted_usb),
                            ("lost_mode.change_lock_screen", self.lost_mode.change_lock_screen),
                            ("phone_alerts.enabled", self.phone_alerts.enabled),
                            ("phone_alerts.include_photo", self.phone_alerts.include_photo)):
            if not isinstance(value, bool):
                raise ConfigError(f"{name} must be true or false.")
        for name, value in (("storage.local_path", self.storage.local_path),
                            ("storage.mount_path", self.storage.mount_path),
                            ("storage.expected_label", self.storage.expected_label),
                            ("storage.expected_uuid", self.storage.expected_uuid),
                            ("server.url", self.server.url),
                            ("server.device_id", self.server.device_id),
                            ("server.device_token", self.server.device_token),
                            ("server.ca_file", self.server.ca_file),
                            ("phone_alerts.ntfy_topic", self.phone_alerts.ntfy_topic),
                            ("phone_alerts.ntfy_token", self.phone_alerts.ntfy_token),
                            ("phone_alerts.telegram_bot_token", self.phone_alerts.telegram_bot_token),
                            ("phone_alerts.telegram_chat_id", self.phone_alerts.telegram_chat_id),
                            ("phone_alerts.email_smtp_host", self.phone_alerts.email_smtp_host),
                            ("phone_alerts.email_username", self.phone_alerts.email_username),
                            ("phone_alerts.email_password", self.phone_alerts.email_password),
                            ("phone_alerts.email_from", self.phone_alerts.email_from),
                            ("phone_alerts.email_to", self.phone_alerts.email_to)):
            if value is not None and not isinstance(value, str):
                raise ConfigError(f"{name} must be a string or null.")
        phone = self.phone_alerts
        if phone.service not in PHONE_ALERT_SERVICES:
            raise ConfigError(f"phone_alerts.service must be one of: {', '.join(PHONE_ALERT_SERVICES)}.")
        if not isinstance(phone.ntfy_server, str) or not phone.ntfy_server.strip().startswith(("https://", "http://")):
            raise ConfigError("phone_alerts.ntfy_server must start with https://.")
        if type(phone.email_smtp_port) is not int or not 1 <= phone.email_smtp_port <= 65535:
            raise ConfigError("phone_alerts.email_smtp_port must be a port number.")
        if type(phone.max_per_hour) is not int or not 1 <= phone.max_per_hour <= 120:
            raise ConfigError("phone_alerts.max_per_hour must be between 1 and 120.")
        if phone.ntfy_topic is not None and phone.ntfy_topic and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", phone.ntfy_topic):
            raise ConfigError("phone_alerts.ntfy_topic may only use letters, digits, - and _.")
        if self.server.policy_version < 0:
            raise ConfigError("server.policy_version cannot be negative.")
        if self.lost_mode.failed_login_threshold < 0:
            raise ConfigError("lost_mode.failed_login_threshold cannot be negative.")
        if self.lost_mode.offline_deadman_days < 0:
            raise ConfigError("lost_mode.offline_deadman_days cannot be negative.")
        if self.lost_mode.owner_unlock_pin_hash is not None and not isinstance(self.lost_mode.owner_unlock_pin_hash, str):
            raise ConfigError("lost_mode.owner_unlock_pin_hash must be a string or null.")
        if not isinstance(self.lost_mode.default_message, str):
            raise ConfigError("lost_mode.default_message must be a string.")
        if not isinstance(self.usb_guard.trusted_devices, list) or not all(isinstance(x, str) for x in self.usb_guard.trusted_devices):
            raise ConfigError("usb_guard.trusted_devices must be a list of strings.")
        if not isinstance(self.geofence.trusted_wifi_ssids, list) or not all(isinstance(x, str) for x in self.geofence.trusted_wifi_ssids):
            raise ConfigError("geofence.trusted_wifi_ssids must be a list of strings.")
        for name, val, lo, hi in (
            ("geofence.safe_latitude", self.geofence.safe_latitude, -90.0, 90.0),
            ("geofence.safe_longitude", self.geofence.safe_longitude, -180.0, 180.0),
        ):
            if val is not None:
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not (lo <= float(val) <= hi):
                    raise ConfigError(f"{name} must be a number between {lo} and {hi}.")
        if isinstance(self.geofence.safe_radius_km, bool) or not isinstance(self.geofence.safe_radius_km, (int, float)) or float(self.geofence.safe_radius_km) <= 0:
            raise ConfigError("geofence.safe_radius_km must be a positive number.")
        if self.server.url:
            stripped = self.server.url.strip()
            if not (stripped.startswith("https://") or stripped.startswith("http://")):
                raise ConfigError("server.url must start with http:// or https://.")

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable config values."""
        return asdict(self)


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load a JSON file, using safe defaults if it does not yet exist."""
    config_path = Path(path).expanduser() if path else default_config_path()
    if not config_path.exists():
        return AppConfig()
    try:
        with config_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Could not read configuration at {config_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("Configuration root must be a JSON object.")
    return AppConfig.from_dict(data)


def save_config(config: AppConfig, path: str | Path | None = None) -> Path:
    """Atomically save a config; permissions are private where supported."""
    config.validate()
    config_path = Path(path).expanduser() if path else default_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".tripwire-config-", suffix=".tmp", dir=config_path.parent)
    try:
        if os.name != "nt":
            os.chmod(temp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config.to_dict(), handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, config_path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return config_path
