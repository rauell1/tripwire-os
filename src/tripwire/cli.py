"""Command-line entry point for TripWire OS."""

from __future__ import annotations

import argparse
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import platform
import signal
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__
from .config import ConfigError, AppConfig, default_config_path, default_state_dir, load_config, save_config
from .hardening.profile import inspect_host
from .models import TripWireEvent
from .monitors.factory import create_monitors
from .core.autostart import autostart_status, install_autostart, uninstall_autostart
from .core.engine import TripWireEngine
from .core.instance import agent_lock, clear_stop_request, stop_file, write_agent_status
from .core.sync import FleetSyncClient
from .core.updater import (
    PAGES_URL,
    UpdateError,
    apply_update,
    check_for_updates,
    download_and_verify_asset,
    select_asset_for_platform,
)
from .storage.vault import VaultStorage


def _add_config_argument(parser: argparse.ArgumentParser, *, root: bool = False) -> None:
    parser.add_argument("--config", default=None if root else argparse.SUPPRESS,
                        help="Configuration JSON path (defaults to the per-user TripWire config).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tripwire", description="TripWire OS intrusion detection and physical hardening suite.")
    parser.add_argument("--version", action="version", version=f"TripWire OS {__version__}")
    _add_config_argument(parser, root=True)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="Create a safe-default configuration.")
    _add_config_argument(init)
    init.add_argument("--force", action="store_true", help="Replace an existing config (a backup is written first).")

    agent = subparsers.add_parser("agent", help="Run the foreground background-agent process.")
    _add_config_argument(agent)
    agent.add_argument("--once", action="store_true", help="Poll once and exit.")
    agent.add_argument("--dry-run", action="store_true", help="Print detected events only; do not capture or write evidence.")
    agent.add_argument("--state-dir", default=None, help=argparse.SUPPRESS)

    status = subparsers.add_parser("status", help="Show config, vault, and host status.")
    _add_config_argument(status)
    status.add_argument("--json", action="store_true", help="Print machine-readable JSON.")

    protection = subparsers.add_parser("protection-check", help="Run read-only OS/device encryption and boot-protection checks.")
    _add_config_argument(protection)
    protection.add_argument("--json", action="store_true", help="Print machine-readable JSON.")

    vault = subparsers.add_parser("vault", help="Check, initialize, verify, or prune the configured vault.")
    _add_config_argument(vault)
    vault_sub = vault.add_subparsers(dest="vault_command", required=True)
    check = vault_sub.add_parser("check", help="Verify vault space and optionally write access.")
    check.add_argument("--write-test", action="store_true", help="Create, flush, and remove a temporary test file.")
    vault_sub.add_parser("init", help="Create the TripWire_Vault folder layout.")
    vault_sub.add_parser("verify", help="Verify the SHA-256 tamper-evident hash chain in events.jsonl.")
    vault_sub.add_parser("prune", help="Enforce retention_days and max_captures_mb on vault captures.")

    autostart = subparsers.add_parser("autostart", help="Manage user-session auto-start (Windows, Linux systemd, macOS launchd).")
    _add_config_argument(autostart)
    autostart_sub = autostart.add_subparsers(dest="autostart_command", required=True)
    autostart_sub.add_parser("status", help="Check whether auto-start is installed.")
    autostart_sub.add_parser("install", help="Install user-session auto-start.")
    autostart_sub.add_parser("uninstall", help="Remove user-session auto-start.")

    server = subparsers.add_parser("server", help="Run the self-hosted Fleet Server or connect this laptop to one.")
    _add_config_argument(server)
    server_sub = server.add_subparsers(dest="server_command", required=True)
    srv_start = server_sub.add_parser("start", help="Start the self-hosted Fleet Server and web dashboard.")
    srv_start.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1; use 0.0.0.0 for LAN/VPS).")
    srv_start.add_argument("--port", type=int, default=8787, help="TCP port (default: 8787).")
    srv_start.add_argument("--data-dir", default=None, help="Directory for SQLite database and uploaded images.")
    srv_start.add_argument("--secure-cookies", action="store_true", help="Set Secure flag on session cookies (use behind HTTPS).")
    srv_start.add_argument("--tls-cert", default=None, help="TLS certificate file (PEM) to serve HTTPS directly.")
    srv_start.add_argument("--tls-key", default=None, help="TLS private key file (PEM) for --tls-cert.")
    srv_start.add_argument("--allow-insecure-http", action="store_true",
                           help="Allow plain HTTP on a non-local address (only on a network you fully trust).")
    srv_start.add_argument("--android-app-fingerprint", action="append", default=[],
                           help="SHA-256 signing fingerprint of your TripWire Android app, so it opens full screen "
                                "(shown by the 'Build Android app' workflow). Repeat for more than one.")

    srv_connect = server_sub.add_parser("connect", help="Configure this laptop to sync events/images to a Fleet Server.")
    srv_connect.add_argument("--url", required=True, help="Fleet Server base URL (e.g. https://tripwire.company.com).")
    srv_connect.add_argument("--device-id", required=True, help="Device ID from the Fleet Console.")
    srv_connect.add_argument("--token", required=True, help="Device token from the Fleet Console.")
    srv_connect.add_argument("--allow-remote-lock", action="store_true", help="Allow authorized admins on the server to remotely lock this laptop.")
    srv_connect.add_argument("--no-upload-images", action="store_true", help="Sync event metadata only without uploading captured JPEGs.")
    srv_connect.add_argument("--insecure-tls", action="store_true", help="Disable TLS certificate verification (for self-signed dev servers only).")
    srv_connect.add_argument("--allow-insecure-http", action="store_true",
                             help="Allow plain http:// to a server on your own network, such as a phone at home or a Tailscale address. "
                                  "Public internet addresses are still refused.")
    srv_connect.add_argument("--no-test", action="store_true", help="Save the settings without testing the connection.")
    srv_connect.add_argument("--ca-file", default=None,
                             help="Certificate file (PEM) to trust for a self-signed https:// server, so checks stay on.")

    srv_connect.add_argument("--allow-remote-alarm", action="store_true",
                             help="Allow the Fleet Console to sound an alarm or show a message on this laptop.")
    srv_connect.add_argument("--share-location", action="store_true",
                             help="Send this laptop's position and Wi-Fi name to the Fleet Server (Find my laptop).")

    srv_pair = server_sub.add_parser("pair", help="Connect this laptop with the short pairing code from the Fleet Console.")
    srv_pair.add_argument("--url", required=True, help="Fleet Server address shown with the pairing code.")
    srv_pair.add_argument("--code", required=True, help="Pairing code, for example K7QD-92PF.")
    srv_pair.add_argument("--allow-remote-lock", action="store_true", help="Allow the Fleet Console to lock this laptop.")
    srv_pair.add_argument("--allow-remote-alarm", action="store_true", help="Allow an alarm or message on this laptop.")
    srv_pair.add_argument("--share-location", action="store_true", help="Turn on Find my laptop.")
    srv_pair.add_argument("--allow-insecure-http", action="store_true",
                          help="Allow plain http:// to a server on your own network.")
    srv_pair.add_argument("--ca-file", default=None, help="Certificate file (PEM) to trust for a self-signed https:// server.")

    srv_reset = server_sub.add_parser("reset-2fa", help="Turn off two-step sign-in for an admin (run on the server computer).")
    srv_reset.add_argument("--username", required=True, help="The admin account name.")
    srv_reset.add_argument("--data-dir", default=None, help="The server's data directory, if not the default.")

    srv_backup = server_sub.add_parser("backup", help="Create an atomic tar.gz backup of fleet.db and uploads/.")
    srv_backup.add_argument("--data-dir", default=None, help="Directory where fleet.db lives.")
    srv_backup.add_argument("--output-dir", default=None, help="Destination directory for backup archives.")
    srv_backup.add_argument("--keep", type=int, default=7, help="Number of recent backups to keep (default: 7, 0 keeps all).")
    srv_backup.add_argument("--upload-url", default=None, help="Optional HTTPS PUT URL to upload the backup archive.")
    srv_backup.add_argument("--upload-token", default=None, help="Optional Bearer token for --upload-url.")

    server_sub.add_parser("disconnect", help="Disable Fleet Server sync and clear stored device token.")

    phone = subparsers.add_parser("phone-alerts", help="Send alerts from this laptop to your phone (ntfy, Telegram or email).")
    _add_config_argument(phone)
    phone_sub = phone.add_subparsers(dest="phone_command", required=True)
    phone_sub.add_parser("status", help="Show whether phone alerts are set up.")
    phone_sub.add_parser("test", help="Send a test alert now.")
    phone_ntfy = phone_sub.add_parser("setup-ntfy", help="Turn on alerts through the free ntfy app.")
    phone_ntfy.add_argument("--topic", default=None, help="Topic name; a new secret one is made when left out.")
    phone_ntfy.add_argument("--server", default=None, help="ntfy server (default https://ntfy.sh).")
    phone_ntfy.add_argument("--token", default=None, help="Access token, only for a private ntfy server.")
    phone_tg = phone_sub.add_parser("setup-telegram", help="Turn on alerts through a Telegram bot.")
    phone_tg.add_argument("--bot-token", required=True, help="The token @BotFather gave you.")
    phone_tg.add_argument("--chat-id", default=None, help="Your chat ID; found automatically after you message the bot.")
    phone_mail = phone_sub.add_parser("setup-email", help="Turn on alerts by email.")
    phone_mail.add_argument("--smtp-host", required=True, help="Mail server, for example smtp.gmail.com.")
    phone_mail.add_argument("--smtp-port", type=int, default=587)
    phone_mail.add_argument("--username", default="", help="Mail account user name.")
    phone_mail.add_argument("--password-env", default=None,
                            help="Name of an environment variable that holds the password (keeps it out of your shell history).")
    phone_mail.add_argument("--from", dest="from_address", default="", help="From address (default: the user name).")
    phone_mail.add_argument("--to", required=True, help="Where to send alerts.")
    for sub in (phone_ntfy, phone_tg, phone_mail):
        sub.add_argument("--no-photo", action="store_true", help="Do not attach the camera photo.")
    phone_sub.add_parser("off", help="Turn phone alerts off.")

    remote_alert = subparsers.add_parser("remote-alert", help=argparse.SUPPRESS)
    remote_alert.add_argument("--message", default="")
    remote_alert.add_argument("--sound", action="store_true")
    remote_alert.add_argument("--seconds", type=int, default=60)
    remote_alert.add_argument("--persistent", action="store_true")
    remote_alert.add_argument("--state-dir", default=None)

    lost_mode = subparsers.add_parser("lost-mode", help="Check status, set Owner Offline Unlock PIN, or clear Persistent Lost Mode.")
    _add_config_argument(lost_mode)
    lm_sub = lost_mode.add_subparsers(dest="lost_mode_command", required=True)
    lm_sub.add_parser("status", help="Show whether Persistent Lost Mode is active.")
    lm_pin = lm_sub.add_parser("set-pin", help="Set the owner offline unlock PIN (stored as a salted scrypt hash).")
    lm_pin.add_argument("--pin", required=True, help="PIN or passphrase (4+ characters).")
    lm_clear = lm_sub.add_parser("clear", help="Clear Persistent Lost Mode offline using the Owner Unlock PIN.")
    lm_clear.add_argument("--pin", default="", help="Owner Unlock PIN (not needed when Lost Mode is already off).")
    lm_allow = lm_sub.add_parser("allow", help="Let the Fleet Console switch Lost Mode on for this laptop.")
    lm_allow.add_argument("--lock-screen", action="store_true",
                          help="Also show the lost message on the Windows lock screen while Lost Mode is on.")
    lm_sub.add_parser("disallow", help="Refuse Lost Mode from the Fleet Console (the default).")
    lm_sub.add_parser("restore-lock-screen", help="Remove a red Lost Mode picture left on the Windows lock screen.")

    test_event = subparsers.add_parser("test-event", help="Create a synthetic event (dry-run unless explicitly requested).")
    _add_config_argument(test_event)
    test_event.add_argument("event_type", help="Event type such as LOGIN_FAILED or USB_STORAGE_CONNECTED.")
    test_event.add_argument("--dry-run", action="store_true", help="Print only (the default).")
    test_event.add_argument("--write-evidence", action="store_true", help="Explicitly write the synthetic event to configured storage.")

    gui = subparsers.add_parser("gui", help="Open the TripWire OS desktop companion.")
    _add_config_argument(gui)

    changes = subparsers.add_parser("changes", help="List every system setting TripWire changed on this computer.")
    _add_config_argument(changes)
    changes.add_argument("--json", action="store_true", help="Print machine-readable JSON.")

    restore = subparsers.add_parser("restore", help="Put back every Windows setting TripWire changed (asks for administrator rights).")
    _add_config_argument(restore)
    restore.add_argument("--turn-off-bitlocker", action="store_true",
                         help="Also turn off disk encryption if TripWire turned it on (not recommended; files are kept).")
    restore.add_argument("--decrypt-vault", action="store_true", help="Also decrypt the USB vault drive if TripWire encrypted it.")
    restore.add_argument("--dry-run", action="store_true", help="Show what would be undone without changing anything.")

    uninstall = subparsers.add_parser("uninstall", help="Undo every change and stop TripWire from starting. Settings and evidence are kept.")
    _add_config_argument(uninstall)
    uninstall.add_argument("--turn-off-bitlocker", action="store_true", help="Also turn off disk encryption (not recommended).")
    uninstall.add_argument("--decrypt-vault", action="store_true", help="Also decrypt the USB vault drive.")
    uninstall.add_argument("--delete-data", action="store_true",
                           help="Also delete TripWire settings and the evidence stored on this computer (never a USB vault).")
    uninstall.add_argument("--yes", action="store_true", help="Do not ask for confirmation.")

    update = subparsers.add_parser("update", help="Check for or install SHA-256 verified updates from GitHub Releases.")
    _add_config_argument(update)
    update.add_argument("--apply", action="store_true", help="Download, verify SHA-256, and install the latest release if newer.")
    update.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    return parser


def _load_for_args(args: argparse.Namespace) -> tuple[AppConfig, Path]:
    config_path = Path(args.config).expanduser() if getattr(args, "config", None) else default_config_path()
    config = load_config(config_path)
    config.validate()
    return config, config_path


def _logger(persistent: bool = True, state_dir: Path | None = None) -> logging.Logger:
    logger = logging.getLogger("tripwire.agent")
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    logger.addHandler(stream)
    if not persistent:
        return logger
    state = state_dir or default_state_dir()
    state.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            state.chmod(0o700)
        except OSError:
            pass
    try:
        file_handler = RotatingFileHandler(state / "agent.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        logger.warning("Could not open the local agent log; console logging remains enabled.")
    return logger


def _close_monitors(monitors: list, logger: logging.Logger) -> None:
    for monitor in monitors:
        try:
            monitor.close()
        except Exception as exc:
            logger.debug("Monitor close failed: %s", exc)


def _install_stop_signals(stop: threading.Event, logger: logging.Logger) -> None:
    """Turn SIGTERM (and SIGBREAK on Windows) into a clean, flushing shutdown."""

    def handler(signum, _frame) -> None:
        logger.info("Received signal %s; stopping cleanly.", signum)
        stop.set()

    for name in ("SIGTERM", "SIGBREAK", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            signal.signal(signum, handler)
        except (OSError, ValueError):
            pass  # not in the main thread or unsupported on this platform


def _status_writer(state_dir: Path, monitors: list) -> "Callable[[TripWireEngine, list[str]], None]":
    started = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def write(engine: TripWireEngine, _errors: list[str], *, running: bool = True) -> None:
        write_agent_status(state_dir, {
            "running": running,
            "pid": os.getpid(),
            "version": __version__,
            "executable": sys.executable,
            "started_at": started,
            "last_poll_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "monitors": [getattr(monitor, "name", type(monitor).__name__) for monitor in monitors],
            "monitor_errors": dict(engine.monitor_errors),
        })

    return write


def _run_agent(args: argparse.Namespace, config: AppConfig) -> int:
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else default_state_dir()
    state_dir.mkdir(parents=True, exist_ok=True)
    existing_handlers = list(logging.getLogger("tripwire.agent").handlers)
    logger = _logger(persistent=not args.dry_run, state_dir=state_dir)
    added_handlers = [handler for handler in logger.handlers if handler not in existing_handlers]

    # Only one evidence-writing agent per user: two agents would duplicate
    # events and photos and race on the vault logs and monitor cursors.
    lock = None
    try:
        if not args.dry_run:
            candidate = agent_lock(state_dir)
            # A short wait covers the desktop app's momentary lock probe.
            if not candidate.acquire(timeout=3.0):
                message = "Another TripWire agent is already running for this user; not starting a second one."
                logger.warning(message)
                print(message, file=sys.stderr)
                return 3
            lock = candidate
        storage = VaultStorage(config.storage, state_dir=state_dir)
        monitors = create_monitors(config, state_dir=state_dir)
        notifier = None
        if config.alerts.desktop_notifications and not args.dry_run:
            from .core.notify import DesktopNotifier

            notifier = DesktopNotifier()
        sync_client = None
        if config.server.enabled and not args.dry_run:
            sync_client = FleetSyncClient(config.server, state_dir=state_dir, logger=logger,
                                          change_lock_screen=config.lost_mode.change_lock_screen)
        phone_alerts = None
        if config.phone_alerts.enabled and not args.dry_run:
            from .core.phone_alerts import PhoneAlertSender, describe_problem

            phone_alerts = PhoneAlertSender(config.phone_alerts, state_dir, logger=logger)
            if not phone_alerts.is_configured:
                logger.warning("Phone alerts are on but not finished: %s", describe_problem(config.phone_alerts))
                phone_alerts = None
        engine = TripWireEngine(
            config, monitors, storage, dry_run=args.dry_run, logger=logger, notifier=notifier,
            sync_client=sync_client, phone_alerts=phone_alerts,
            manage_lock_screen=not args.dry_run and state_dir == default_state_dir(),
        )
        if args.once:
            try:
                events, errors = engine.poll_once()
                engine.flush_pending()
                if args.dry_run:
                    for event in events:
                        print(json.dumps(event.to_record(), ensure_ascii=False, default=str))
                for error in errors:
                    print(f"Monitor warning: {error}", file=sys.stderr)
                if not monitors:
                    print(f"No event monitors are enabled/supported on {platform.system()}.", file=sys.stderr)
                return 1 if errors else 0
            finally:
                _close_monitors(monitors, logger)
        if not monitors:
            logger.warning("No event monitors are enabled/supported on %s; agent will remain idle.", platform.system())
        stop = threading.Event()
        _install_stop_signals(stop, logger)
        try:
            if args.dry_run:
                logger.info("TripWire dry-run started; event records are printed only and no evidence is written.")
                try:
                    while not stop.is_set():
                        events, errors = engine.poll_once()
                        for event in events:
                            print(json.dumps(event.to_record(), ensure_ascii=False, default=str), flush=True)
                        for error in errors:
                            print(f"Monitor warning: {error}", file=sys.stderr, flush=True)
                        stop.wait(config.agent.poll_interval_seconds)
                finally:
                    _close_monitors(monitors, logger)
            else:
                clear_stop_request(state_dir)
                heartbeat = _status_writer(state_dir, monitors)
                try:
                    engine.run_forever(stop, stop_file=stop_file(state_dir), heartbeat=heartbeat)
                finally:
                    clear_stop_request(state_dir)
                    try:
                        heartbeat(engine, [], running=False)
                    except OSError:
                        pass
                    if sync_client is not None:
                        sync_client.send_goodbye()
                    if phone_alerts is not None:
                        phone_alerts.stop()
        except KeyboardInterrupt:
            logger.info("Interrupted by user.")
        return 0
    finally:
        if lock is not None:
            lock.release()
        # Close the log files this run opened so the state folder is not left
        # locked (Windows cannot delete or rotate an open file).
        for handler in added_handlers:
            logger.removeHandler(handler)
            handler.close()


def _status(config: AppConfig, config_path: Path, as_json: bool) -> int:
    storage = VaultStorage(config.storage)
    vault_status = storage.status()
    stats = storage.storage_stats()
    host = inspect_host()
    payload = {
        "version": __version__,
        "config_path": str(config_path),
        "camera_enabled": config.camera.enabled,
        "capture_on": config.camera.capture_on,
        "vault": {
            "mode": config.storage.mode,
            "available": vault_status.available,
            "mount_path": vault_status.mount_path,
            "vault_path": vault_status.vault_path,
            "label": vault_status.label,
            "uuid": vault_status.uuid,
            "free_mb": vault_status.free_mb,
            "reason": vault_status.reason,
            "stats": stats,
        },
        "server": {
            "enabled": config.server.enabled,
            "url": config.server.url,
            "device_id": config.server.device_id,
            "upload_images": config.server.upload_images,
            "allow_remote_lock": config.server.allow_remote_lock,
        },
        "host_protection": host.to_dict(),
    }
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    else:
        print(f"TripWire OS {__version__}")
        print(f"Config: {config_path}")
        print(f"Camera capture: {'enabled' if config.camera.enabled else 'disabled (safe default)'}")
        print(f"Vault ({config.storage.mode}): {'READY' if vault_status.available else 'NOT READY'} - {vault_status.reason}")
        if vault_status.vault_path:
            print(f"Vault path: {vault_status.vault_path} ({stats['captures_count']} captures, {stats['captures_bytes'] / (1024 * 1024):.1f} MB)")
        if config.server.enabled:
            lock_note = "remote lock ENABLED" if config.server.allow_remote_lock else "remote lock disabled"
            print(f"Fleet server: {config.server.url} (device {config.server.device_id or 'unassigned'}, {lock_note})")
        else:
            print("Fleet server: disabled (local-only)")
        print("\n" + host.summary())
    return 0


def _run_protection_check(as_json: bool) -> int:
    profile = inspect_host()
    print(json.dumps(profile.to_dict(), indent=2, ensure_ascii=False, default=str) if as_json else profile.summary())
    return 0


def _run_changes_command(args: argparse.Namespace) -> int:
    from .core.changes import (
        RestoreOptions,
        describe_for_cli,
        load_journal,
        read_restore_results,
        remove_user_footprint,
        restore_script_arguments,
    )
    from .hardening.bitlocker import ELEVATION_REFUSED, HardeningError, run_elevated_script_and_wait

    journal = load_journal() if os.name == "nt" else None
    if args.command == "changes":
        if args.json:
            entries = [{
                "id": entry.id, "kind": entry.kind, "description": entry.description, "created": entry.created,
                "status": entry.status, "note": entry.note,
            } for entry in (journal.entries if journal else [])]
            print(json.dumps({"journal": str(journal.path) if journal else None, "entries": entries}, indent=2))
            return 0
        if journal is None:
            print("TripWire changes no system settings on this operating system. Use 'tripwire uninstall' to remove "
                  "start at sign-in.")
            return 0
        print("\n".join(describe_for_cli(journal)))
        return 0

    uninstall = args.command == "uninstall"
    if uninstall and not args.yes:
        print("This undoes every setting TripWire changed and stops TripWire from starting.")
        print("Your files are never touched. Disk encryption stays on unless you passed --turn-off-bitlocker.")
        print("Settings and evidence are " + ("DELETED from this computer (a USB vault is kept)." if args.delete_data else "kept."))
        try:
            answer = input("Type YES to continue: ")
        except EOFError:
            answer = ""
        if answer.strip() != "YES":
            print("Cancelled. Nothing was changed.")
            return 1
    code = 0
    if os.name == "nt":
        options = RestoreOptions(turn_off_bitlocker=args.turn_off_bitlocker, decrypt_vault=args.decrypt_vault,
                                 remove_task=uninstall)
        handle, name = tempfile.mkstemp(prefix="tripwire-restore-", suffix=".json")
        os.close(handle)
        result_path = Path(name)
        params = restore_script_arguments(options, result_path)
        if getattr(args, "dry_run", False):
            params = [item for item in params if item != "-Confirmed"] + ["-DryRun"]
        if not options.decrypt_vault:
            params.append("-NonInteractive")
        try:
            code = run_elevated_script_and_wait("restore-windows.ps1", params)
        except HardeningError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if code == ELEVATION_REFUSED:
            print("Windows permission was not given, so nothing was changed.", file=sys.stderr)
            return 2
        for item in read_restore_results(result_path):
            print(f"[{item.outcome}] {item.description}: {item.message}")
        try:
            result_path.unlink()
        except OSError:
            pass
    if uninstall and code in (0, 4):
        import time

        from .core.instance import agent_is_running, request_agent_stop

        try:
            if agent_is_running(default_state_dir()):
                request_agent_stop(default_state_dir())
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and agent_is_running(default_state_dir()):
                    time.sleep(0.3)
        except OSError:
            pass
        for item in remove_user_footprint(delete_data=args.delete_data,
                                          config_path=Path(args.config).expanduser() if args.config else None):
            print(f"[{item.outcome}] {item.description}: {item.message}")
    return 0 if code == 0 else 4


def _run_vault(args: argparse.Namespace, config: AppConfig) -> int:
    storage = VaultStorage(config.storage)
    if args.vault_command == "init":
        status = storage.initialize()
        if status.available:
            print(f"Vault initialized: {status.vault_path}")
            return 0
        print(f"Vault not initialized: {status.reason}", file=sys.stderr)
        return 2
    if args.vault_command == "verify":
        ok, count, message = storage.verify_hash_chain()
        print(f"Hash chain verification: {'PASS' if ok else 'FAIL'} ({count} checked) - {message}")
        return 0 if ok else 2
    if args.vault_command == "prune":
        deleted, freed = storage.prune_captures()
        print(f"Pruned {deleted} capture(s), freed {freed / (1024 * 1024):.2f} MB.")
        return 0
    status = storage.status()
    print(f"Vault ({config.storage.mode}): {'READY' if status.available else 'NOT READY'}")
    print(f"Reason: {status.reason}")
    if status.vault_path:
        print(f"Path: {status.vault_path}")
    if status.free_mb is not None:
        print(f"Free space: {status.free_mb:.1f} MB")
    if not status.available:
        return 2
    if args.write_test:
        ok, message = storage.test_write()
        print(f"Write test: {'PASS' if ok else 'FAIL'} - {message}")
        return 0 if ok else 2
    return 0


def _run_autostart(args: argparse.Namespace, config_path: Path) -> int:
    if args.autostart_command == "status":
        installed, message = autostart_status()
        print(message)
        return 0 if installed else 1
    if args.autostart_command == "install":
        ok, message = install_autostart(config_path)
        print(message)
        return 0 if ok else 2
    ok, message = uninstall_autostart()
    print(message)
    return 0 if ok else 2


def _run_server(args: argparse.Namespace, config_path: Path) -> int:
    if args.server_command == "start":
        from .server import run_fleet_server

        data_dir = Path(args.data_dir).expanduser() if args.data_dir else (default_state_dir() / "fleet-server")
        try:
            run_fleet_server(host=args.host, port=args.port, data_dir=data_dir, secure_cookies=args.secure_cookies,
                             tls_cert=args.tls_cert, tls_key=args.tls_key, allow_insecure_http=args.allow_insecure_http,
                             android_fingerprints=args.android_app_fingerprint)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    if args.server_command == "backup":
        from .server.backup import create_server_backup

        data_dir = Path(args.data_dir).expanduser() if args.data_dir else (default_state_dir() / "fleet-server")
        try:
            info = create_server_backup(
                data_dir,
                output_dir=args.output_dir,
                keep=args.keep,
                upload_url=args.upload_url,
                upload_token=args.upload_token,
            )
        except (OSError, ValueError) as exc:
            print(f"Backup failed: {exc}", file=sys.stderr)
            return 2
        print(f"Backup saved: {info['archive_path']} ({info['size_bytes'] / 1024:.1f} KB, pruned {info['pruned']} old).")
        if info["uploaded"]:
            print("Backup uploaded to remote URL.")
        return 0
    if args.server_command == "reset-2fa":
        from .server import FleetDatabase

        data_dir = Path(args.data_dir).expanduser() if args.data_dir else (default_state_dir() / "fleet-server")
        if not (data_dir / "fleet.db").is_file():
            print(f"No Fleet Server data found in {data_dir}. Pass --data-dir.", file=sys.stderr)
            return 2
        db = FleetDatabase(data_dir)
        try:
            user = db.user_by_name(args.username)
            if not user:
                print(f"No admin called '{args.username}'.", file=sys.stderr)
                return 2
            db.disable_totp(user["id"])
            db.delete_sessions_for(user["id"])
        finally:
            db.close()
        print(f"Two-step sign-in is off for '{args.username}'. Sign in with the password, then turn it on again.")
        return 0
    config = load_config(config_path)
    if args.server_command == "pair":
        from .core.sync import FleetSyncClient

        config.server.url = args.url.strip().rstrip("/")
        config.server.allow_insecure_http = bool(args.allow_insecure_http)
        config.server.ca_file = str(Path(args.ca_file).expanduser().resolve()) if args.ca_file else None
        config.server.allow_remote_lock = bool(args.allow_remote_lock)
        config.server.allow_remote_alarm = bool(args.allow_remote_alarm)
        config.server.share_location = bool(args.share_location)
        client = FleetSyncClient(config.server, state_dir=default_state_dir())
        ok, message = client.pair(args.code)
        if not ok:
            print(message, file=sys.stderr)
            return 3
        saved = save_config(config, config_path)
        print(f"{message} Settings saved in {saved}.")
        ok, message = client.test_connection()
        print(message, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 3
    if args.server_command == "connect":
        config.server.enabled = True
        config.server.url = args.url.strip().rstrip("/")
        config.server.device_id = args.device_id.strip()
        config.server.device_token = args.token.strip()
        config.server.allow_remote_lock = bool(args.allow_remote_lock)
        config.server.upload_images = not bool(args.no_upload_images)
        config.server.verify_tls = not bool(args.insecure_tls)
        config.server.allow_insecure_http = bool(args.allow_insecure_http)
        config.server.ca_file = str(Path(args.ca_file).expanduser().resolve()) if args.ca_file else None
        config.server.allow_remote_alarm = bool(args.allow_remote_alarm)
        config.server.share_location = bool(args.share_location)
        saved = save_config(config, config_path)
        print(f"Saved Fleet Server {config.server.url} as {config.server.device_id} (in {saved}).")
        print(f"Remote lock: {'ENABLED' if config.server.allow_remote_lock else 'disabled'}")
        if args.no_test:
            return 0
        from .core.sync import FleetSyncClient

        ok, message = FleetSyncClient(config.server, state_dir=default_state_dir()).test_connection()
        print(message, file=sys.stdout if ok else sys.stderr)
        if not ok:
            print("The settings were saved anyway; the agent keeps retrying once the problem is fixed.", file=sys.stderr)
        return 0 if ok else 3
    config.server.enabled = False
    config.server.device_token = None
    config.server.allow_remote_lock = False
    saved = save_config(config, config_path)
    print(f"Disconnected from Fleet Server (saved to {saved}).")
    return 0


def _run_test_event(args: argparse.Namespace, config: AppConfig) -> int:
    if args.dry_run and args.write_evidence:
        print("Choose either --dry-run or --write-evidence, not both.", file=sys.stderr)
        return 2
    dry_run = not args.write_evidence
    event = TripWireEvent(
        event_type=args.event_type.upper(),
        timestamp=datetime.now(timezone.utc),
        source="tripwire test-event command",
        details={"synthetic": True, "note": "This is a test record, not an OS audit event."},
    )
    if dry_run:
        event.camera_status = "dry_run"
        print(json.dumps(event.to_record(), indent=2, ensure_ascii=False, default=str))
        return 0
    if config.camera.enabled and event.event_type in {item.upper() for item in config.camera.capture_on}:
        try:
            answer = input("Camera capture is enabled for this event. Type CAPTURE TEST to permit camera use (or press Enter to skip): ")
        except EOFError:
            answer = ""
        if answer != "CAPTURE TEST":
            config.camera.enabled = False
    engine = TripWireEngine(config, [], VaultStorage(config.storage))
    processed = engine.process_event(event)
    print(json.dumps(processed.to_record(), indent=2, ensure_ascii=False, default=str))
    return 0


def _run_update(args: argparse.Namespace) -> int:
    try:
        result = check_for_updates()
    except UpdateError as exc:
        print(f"Update check failed: {exc}", file=sys.stderr)
        return 2
    if args.json and not args.apply:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return 0
    print(f"Current version: {result.current_version}")
    print(f"Latest release:  {result.latest_version} ({result.tag_name})")
    print(f"Release page:    {result.html_url}")
    print(f"Downloads hub:   {PAGES_URL}")
    if not result.update_available:
        print("You are already running the latest version.")
        return 0
    asset = select_asset_for_platform(result)
    if not args.apply:
        if asset:
            print(f"Recommended asset: {asset.name} (SHA-256: {asset.sha256 or 'not listed'})")
        print("Run 'tripwire update --apply' or use the desktop app's Updates dialog to install.")
        return 0
    if asset is None:
        print("No matching release asset was found for this platform. Download manually from the release page.", file=sys.stderr)
        return 2
    try:
        download_dir = default_state_dir() / "updates" / result.tag_name
        verified_file = download_and_verify_asset(asset, download_dir)
        print(f"Verified SHA-256 for {verified_file.name}: {asset.sha256}")
        _should_exit, message = apply_update(verified_file)
        print(message)
        return 0
    except UpdateError as exc:
        print(f"Update failed: {exc}", file=sys.stderr)
        return 2


def _run_phone_alerts(args: argparse.Namespace, config: AppConfig, config_path: Path) -> int:
    import dataclasses
    import getpass
    import os as _os

    from .core.phone_alerts import PhoneAlertSender, describe_problem, new_ntfy_topic, telegram_chat_ids

    settings = config.phone_alerts
    command = args.phone_command
    if command == "status":
        problem = describe_problem(settings)
        state = "on" if settings.enabled and not problem else ("on, but not finished" if settings.enabled else "off")
        print(f"Phone alerts: {state}")
        print(f"Service: {settings.service}")
        if settings.service == "ntfy":
            print(f"ntfy: {settings.ntfy_server}/{settings.ntfy_topic or '(no topic yet)'}")
        elif settings.service == "telegram":
            print(f"Telegram chat ID: {settings.telegram_chat_id or '(not found yet)'}")
        else:
            print(f"Email to: {settings.email_to or '(not set)'} via {settings.email_smtp_host or '(no server)'}")
        if problem:
            print(f"Next step: {problem}")
        return 0
    if command == "test":
        ok, message = PhoneAlertSender(settings, config_path.parent).send_test()
        print(message, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if command == "off":
        config.phone_alerts = dataclasses.replace(settings, enabled=False)
        save_config(config, config_path)
        print("Phone alerts are off.")
        return 0
    if command == "setup-ntfy":
        topic = args.topic or settings.ntfy_topic or new_ntfy_topic()
        updated = dataclasses.replace(settings, enabled=True, service="ntfy", ntfy_topic=topic,
                                      ntfy_server=args.server or settings.ntfy_server,
                                      ntfy_token=args.token if args.token is not None else settings.ntfy_token)
    elif command == "setup-telegram":
        chat_id = args.chat_id
        if not chat_id:
            chats, message = telegram_chat_ids(args.bot_token)
            if not chats:
                print(message, file=sys.stderr)
                return 1
            chat_id = chats[-1][0]
            print(f"Found your chat: {chats[-1][1] or chat_id}")
        updated = dataclasses.replace(settings, enabled=True, service="telegram",
                                      telegram_bot_token=args.bot_token, telegram_chat_id=str(chat_id))
    else:
        password = _os.environ.get(args.password_env, "") if args.password_env else ""
        if args.username and not password and sys.stdin.isatty():
            password = getpass.getpass("Mail password (for Gmail, an app password): ")
        updated = dataclasses.replace(settings, enabled=True, service="email", email_smtp_host=args.smtp_host,
                                      email_smtp_port=args.smtp_port, email_username=args.username,
                                      email_password=password or settings.email_password,
                                      email_from=args.from_address, email_to=args.to)
    if args.no_photo:
        updated = dataclasses.replace(updated, include_photo=False)
    config.phone_alerts = updated
    config.validate()
    save_config(config, config_path)
    print("Phone alerts are on. Sending a test alert...")
    if updated.service == "ntfy":
        print(f"In the ntfy app, subscribe to the topic: {updated.ntfy_topic}")
        if updated.ntfy_server.rstrip("/") != "https://ntfy.sh":
            print(f"(Use the server {updated.ntfy_server} when you subscribe.)")
    ok, message = PhoneAlertSender(updated, config_path.parent).send_test()
    print(message, file=sys.stdout if ok else sys.stderr)
    print("Restart the TripWire agent (or the app) so it starts sending alerts.")
    return 0 if ok else 1


_KNOWN_COMMANDS = {"init", "agent", "status", "protection-check", "vault", "autostart", "server", "test-event", "gui", "update",
                   "changes", "restore", "uninstall", "remote-alert", "phone-alerts", "lost-mode"}


def _normalize_frozen_argv(argv: list[str]) -> list[str]:
    """Default a frozen executable to ``gui`` when no subcommand is given.

    Handles both bare double-click launches (``[]``) and legacy update relaunches
    that pass ``['--config', PATH]`` without the ``gui`` subcommand.
    """
    if not argv:
        return ["gui"]
    if any(arg in {"-h", "--help", "--version"} for arg in argv):
        return list(argv)
    # Walk root flags (--config VALUE or --config=VALUE) to see if a subcommand follows.
    idx = 0
    while idx < len(argv):
        token = argv[idx]
        if token == "--config":
            idx += 2
            continue
        if token.startswith("--config="):
            idx += 1
            continue
        if token in _KNOWN_COMMANDS:
            return list(argv)
        return list(argv)
    return [*argv, "gui"]


def main(argv: list[str] | None = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if getattr(sys, "frozen", False):
        effective_argv = _normalize_frozen_argv(effective_argv)
    parser = build_parser()
    args = parser.parse_args(effective_argv)
    try:
        if args.command == "init":
            path = Path(args.config).expanduser() if args.config else default_config_path()
            if path.exists() and not args.force:
                print(f"Config already exists: {path} (use --force to replace)", file=sys.stderr)
                return 2
            if path.exists() and args.force:
                backup = path.with_suffix(path.suffix + ".bak")
                backup.write_bytes(path.read_bytes())
                print(f"Existing config backed up to: {backup}")
            saved = save_config(AppConfig(), path)
            print(f"Created safe-default config: {saved}")
            print("Local vault mode is active by default (no permanent USB required). Camera capture is disabled until you opt in.")
            return 0

        if args.command == "update":
            return _run_update(args)
        if args.command == "remote-alert":
            from .core.remote_alert import run_remote_alert

            return run_remote_alert(
                args.message,
                sound=args.sound,
                seconds=args.seconds,
                persistent=args.persistent,
                state_dir=args.state_dir,
            )
        if args.command == "lost-mode":
            from .core.lost_mode import hash_unlock_pin, load_lost_mode, verify_and_clear_lost_mode

            config_path = Path(args.config).expanduser() if getattr(args, "config", None) else default_config_path()
            state_dir = default_state_dir()
            if args.lost_mode_command == "status":
                state = load_lost_mode(state_dir)
                if state:
                    print(f"Persistent Lost Mode: ACTIVE (triggered by {state.triggered_by} at {state.triggered_at})")
                else:
                    print("Persistent Lost Mode: OFF")
                return 0
            if args.lost_mode_command == "restore-lock-screen":
                from .core.lockscreen import restore_lockscreen

                if load_lost_mode(state_dir):
                    print("Lost Mode is on. Clear it first, in the Fleet Console or with 'tripwire lost-mode clear --pin ...'.", file=sys.stderr)
                    return 2
                ok, message = restore_lockscreen(state_dir, force=True)
                print(message, file=sys.stdout if ok else sys.stderr)
                return 0 if ok else 2
            cfg = load_config(config_path)
            if args.lost_mode_command in {"allow", "disallow"}:
                cfg.server.allow_lost_mode = args.lost_mode_command == "allow"
                cfg.lost_mode.change_lock_screen = bool(getattr(args, "lock_screen", False))
                save_config(cfg, config_path)
                print(f"Lost Mode from the Fleet Console: {'allowed' if cfg.server.allow_lost_mode else 'refused'}. "
                      "Restart the TripWire agent to use the new setting.")
                return 0
            if args.lost_mode_command == "set-pin":
                cfg.lost_mode.owner_unlock_pin_hash = hash_unlock_pin(args.pin)
                saved = save_config(cfg, config_path)
                print(f"Saved salted Owner Offline Unlock PIN hash to {saved}.")
                return 0
            if verify_and_clear_lost_mode(
                state_dir,
                args.pin,
                fallback_pin_hash=cfg.lost_mode.owner_unlock_pin_hash,
                update_lockscreen=True,
            ):
                print("Persistent Lost Mode cleared.")
                return 0
            print("Incorrect Owner Unlock PIN.", file=sys.stderr)
            return 2
        if args.command == "server":
            config_path = Path(args.config).expanduser() if getattr(args, "config", None) else default_config_path()
            return _run_server(args, config_path)
        if args.command in {"changes", "restore", "uninstall"}:
            return _run_changes_command(args)
        if args.command == "autostart":
            config_path = Path(args.config).expanduser() if getattr(args, "config", None) else default_config_path()
            return _run_autostart(args, config_path)
        config, config_path = _load_for_args(args)
        if args.command == "phone-alerts":
            return _run_phone_alerts(args, config, config_path)
        if args.command == "agent":
            return _run_agent(args, config)
        if args.command == "status":
            return _status(config, config_path, args.json)
        if args.command == "protection-check":
            return _run_protection_check(args.json)
        if args.command == "vault":
            return _run_vault(args, config)
        if args.command == "test-event":
            return _run_test_event(args, config)
        if args.command == "gui":
            try:
                from .ui.app import run_app
            except ModuleNotFoundError as exc:
                if exc.name == "tkinter":
                    raise RuntimeError("Tkinter is not installed for this Python. Install the OS Tk package (for example python3-tk), then retry.") from exc
                raise
            run_app(config_path)
            return 0
        parser.error("Unknown command")
    except ConfigError as exc:
        message = f"Configuration error: {exc}"
        print(message, file=sys.stderr)
        if args.command == "gui" and getattr(sys, "frozen", False) and sys.platform == "win32":
            try:
                import ctypes

                ctypes.windll.user32.MessageBoxW(0, message, "TripWire OS", 0x10)
            except Exception:
                pass
        return 2
    except (OSError, RuntimeError, ValueError) as exc:
        message = f"TripWire error: {exc}"
        print(message, file=sys.stderr)
        if args.command == "gui" and getattr(sys, "frozen", False) and sys.platform == "win32":
            try:
                import ctypes

                ctypes.windll.user32.MessageBoxW(0, message, "TripWire OS", 0x10)
            except Exception:
                pass
        return 2
    return 0


def agent_main(argv: list[str] | None = None) -> int:
    """Entry point for the ``tripwire-agent`` command."""
    args = list(sys.argv[1:] if argv is None else argv)
    return main(["agent", *args])
