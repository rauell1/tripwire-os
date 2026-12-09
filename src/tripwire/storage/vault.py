"""Verified external evidence vault plus a private metadata-only fallback queue."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import ntpath
import os
import secrets
import shutil
import threading
import time
import uuid
from contextlib import contextmanager
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from ..config import StorageSettings, default_state_dir
from ..core.instance import VAULT_LOCK_NAME, FileLock
from ..models import TripWireEvent
from .volume import VolumeStatus, inspect_volume


CSV_FIELDS = [
    "event_id", "timestamp", "event_type", "hostname", "username", "os_info",
    "ip_network_info", "camera_status", "file_path", "source", "risk_flags", "details_json",
]


class _WindowsFileHandle:
    """Small Win32 handle wrapper used to bind evidence writes to a volume."""

    def __init__(self, path: Path, access: int, creation: int, *, directory: bool = False) -> None:
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.wintypes = wintypes

        class FileTime(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        class FileInfo(ctypes.Structure):
            _fields_ = [
                ("attributes", wintypes.DWORD),
                ("creation_time", FileTime),
                ("last_access_time", FileTime),
                ("last_write_time", FileTime),
                ("volume_serial", wintypes.DWORD),
                ("size_high", wintypes.DWORD),
                ("size_low", wintypes.DWORD),
                ("link_count", wintypes.DWORD),
                ("file_index_high", wintypes.DWORD),
                ("file_index_low", wintypes.DWORD),
            ]

        self._info_type = FileInfo
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = self.kernel32.CreateFileW
        create_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create_file.restype = wintypes.HANDLE
        share = 0x00000001 | 0x00000002 | 0x00000004  # READ, WRITE, DELETE
        flags = 0x00000080 | 0x00200000 | (0x02000000 if directory else 0)  # NORMAL, OPEN_REPARSE_POINT, BACKUP_SEMANTICS
        raw_handle = create_file(str(path), access, share, None, creation, flags, None)
        handle_value = raw_handle if isinstance(raw_handle, int) else getattr(raw_handle, "value", None)
        invalid_value = ctypes.c_void_p(-1).value
        if handle_value in (None, 0, invalid_value):
            error = ctypes.get_last_error()
            raise ctypes.WinError(error)
        self.handle = wintypes.HANDLE(handle_value)
        self._closed = False
        try:
            get_info = self.kernel32.GetFileInformationByHandle
            get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInfo)]
            get_info.restype = wintypes.BOOL
            self.info = FileInfo()
            if not get_info(self.handle, ctypes.byref(self.info)):
                error = ctypes.get_last_error()
                raise ctypes.WinError(error)
        except Exception:
            self.close()
            raise

    @property
    def size(self) -> int:
        return (int(self.info.size_high) << 32) | int(self.info.size_low)

    @property
    def volume_serial(self) -> str:
        return f"{int(self.info.volume_serial):08X}"

    @property
    def is_reparse_point(self) -> bool:
        return bool(int(self.info.attributes) & 0x00000400)

    @property
    def is_directory(self) -> bool:
        return bool(int(self.info.attributes) & 0x00000010)

    def read_all(self, max_bytes: int) -> bytes:
        if self.size > max_bytes:
            raise OSError(f"Refusing to read oversized vault file ({self.size} bytes): maximum is {max_bytes}.")
        read_file = self.kernel32.ReadFile
        read_file.argtypes = [self.wintypes.HANDLE, self.ctypes.c_void_p, self.wintypes.DWORD,
                              self.ctypes.POINTER(self.wintypes.DWORD), self.ctypes.c_void_p]
        read_file.restype = self.wintypes.BOOL
        chunks: list[bytes] = []
        remaining = self.size
        chunk_limit = 1024 * 1024
        while remaining > 0:
            requested = min(chunk_limit, remaining)
            buffer = self.ctypes.create_string_buffer(requested)
            received = self.wintypes.DWORD()
            if not read_file(self.handle, self.ctypes.cast(buffer, self.ctypes.c_void_p), requested,
                             self.ctypes.byref(received), None):
                error = self.ctypes.get_last_error()
                raise self.ctypes.WinError(error)
            if received.value <= 0:
                break
            chunks.append(buffer.raw[:received.value])
            remaining -= int(received.value)
        return b"".join(chunks)

    def write(self, payload: bytes) -> None:
        write_file = self.kernel32.WriteFile
        write_file.argtypes = [self.wintypes.HANDLE, self.ctypes.c_void_p, self.wintypes.DWORD,
                               self.ctypes.POINTER(self.wintypes.DWORD), self.ctypes.c_void_p]
        write_file.restype = self.wintypes.BOOL
        offset = 0
        chunk_limit = 1024 * 1024
        while offset < len(payload):
            chunk = payload[offset:offset + chunk_limit]
            buffer = self.ctypes.create_string_buffer(chunk, len(chunk))
            written = self.wintypes.DWORD()
            if not write_file(self.handle, self.ctypes.cast(buffer, self.ctypes.c_void_p), len(chunk),
                              self.ctypes.byref(written), None):
                error = self.ctypes.get_last_error()
                raise self.ctypes.WinError(error)
            if written.value <= 0:
                raise OSError("Short write to the verified Windows evidence volume.")
            offset += int(written.value)

    def flush(self) -> None:
        flush = self.kernel32.FlushFileBuffers
        flush.argtypes = [self.wintypes.HANDLE]
        flush.restype = self.wintypes.BOOL
        if not flush(self.handle):
            error = self.ctypes.get_last_error()
            raise self.ctypes.WinError(error)

    def mark_for_delete(self) -> None:
        class FileDispositionInfo(self.ctypes.Structure):
            _fields_ = [("delete_file", self.wintypes.BOOL)]

        set_info = self.kernel32.SetFileInformationByHandle
        set_info.argtypes = [self.wintypes.HANDLE, self.ctypes.c_int, self.ctypes.c_void_p, self.wintypes.DWORD]
        set_info.restype = self.wintypes.BOOL
        disposition = FileDispositionInfo(True)
        if not set_info(self.handle, 4, self.ctypes.byref(disposition), self.ctypes.sizeof(disposition)):
            error = self.ctypes.get_last_error()
            raise self.ctypes.WinError(error)

    def close(self) -> None:
        if not self._closed:
            self.kernel32.CloseHandle.argtypes = [self.wintypes.HANDLE]
            self.kernel32.CloseHandle.restype = self.wintypes.BOOL
            self.kernel32.CloseHandle(self.handle)
            self._closed = True

    def __enter__(self) -> "_WindowsFileHandle":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


class VaultStorage:
    """Write evidence to a verified removable volume and queue event metadata locally.

    `status_provider` is injectable for tests and platform adapters. The fallback
    queue is deliberately separate from evidence images; images are not captured
    locally unless the corresponding camera setting explicitly opts in.
    """

    def __init__(
        self,
        settings: StorageSettings,
        state_dir: str | Path | None = None,
        status_provider: Callable[[StorageSettings], VolumeStatus] = inspect_volume,
    ) -> None:
        self.settings = settings
        self.state_dir = Path(state_dir or default_state_dir()).expanduser()
        self.pending_path = self.state_dir / "pending" / "events.jsonl"
        self._status_provider = status_provider
        self._custom_provider = status_provider is not inspect_volume
        self._lock = threading.RLock()
        self._lock_depth = 0
        self._aggregates_checked = False

    @property
    def is_local_mode(self) -> bool:
        """True when storing evidence directly in the per-user local vault."""
        return self.settings.mode == "local" and not self._custom_provider

    def _local_vault_root(self) -> Path:
        if self.settings.local_path:
            return Path(self.settings.local_path).expanduser()
        return self.state_dir / self.settings.vault_name

    def _local_status(self) -> VolumeStatus:
        root = self._local_vault_root()
        probe = root
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        try:
            free_bytes = shutil.disk_usage(probe).free
        except OSError as exc:
            return VolumeStatus(False, str(root.parent), str(root), label="Local Vault", uuid="local",
                                reason=f"Could not inspect local disk space: {exc}")
        required = self.settings.minimum_free_mb * 1024 * 1024
        if free_bytes < required:
            return VolumeStatus(
                False, str(root.parent), str(root), label="Local Vault", uuid="local", free_bytes=free_bytes,
                reason=f"Local disk has {free_bytes / (1024 * 1024):.1f} MB free, below minimum {self.settings.minimum_free_mb} MB.",
            )
        return VolumeStatus(
            True, str(root.parent), str(root), label="Local Vault", uuid="local", free_bytes=free_bytes,
            reason="Local vault is ready.",
        )

    def _prepare_local_vault(self, root: Path) -> None:
        self._make_private_dir(root)
        self._make_private_dir(root / "captures")
        self._make_private_dir(root / "logs")
        self._make_private_dir(root / "logs" / "events")

    # New records are signed with a secret key kept on this computer (not on the
    # vault), so someone who edits a USB vault elsewhere cannot write a new,
    # valid chain. Older records use plain SHA-256 and are still checked.
    CHAIN_ALG = "hmac-sha256"
    CHAIN_KEY_NAME = "evidence-chain.key"

    def _chain_key(self) -> bytes:
        path = self.state_dir / self.CHAIN_KEY_NAME
        try:
            key = path.read_bytes()
            if len(key) >= 32:
                return key
        except OSError:
            pass
        self.state_dir.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return path.read_bytes()
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
            handle.flush()
            os.fsync(handle.fileno())
        return key

    @staticmethod
    def _canonical(record: dict) -> str:
        payload = {key: value for key, value in record.items() if key not in {"prev_hash", "record_hash"}}
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)

    @classmethod
    def _compute_record_hash(cls, record: dict, prev_hash: str, key: bytes | None = None) -> str:
        message = f"{prev_hash}:{cls._canonical(record)}".encode("utf-8")
        if key is not None:
            return hmac.new(key, message, hashlib.sha256).hexdigest()
        return hashlib.sha256(message).hexdigest()

    def _anchor_path(self, jsonl_path: Path) -> Path:
        """Where this computer remembers the newest record of a vault's chain."""
        try:
            identity = str(jsonl_path.resolve())
        except OSError:
            identity = str(jsonl_path)
        digest = hashlib.sha256(identity.casefold().encode("utf-8")).hexdigest()[:16]
        return self.state_dir / f"evidence-chain-head-{digest}.json"

    def _read_anchor(self, jsonl_path: Path) -> dict | None:
        try:
            data = json.loads(self._anchor_path(jsonl_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if isinstance(data, dict) and isinstance(data.get("record_hash"), str) and isinstance(data.get("count"), int):
            return data
        return None

    def _write_anchor(self, jsonl_path: Path, record_hash: str) -> None:
        try:
            anchor = self._read_anchor(jsonl_path) or {"count": 0}
            data = {"record_hash": record_hash, "count": int(anchor.get("count", 0)) + 1,
                    "updated": datetime.now(timezone.utc).isoformat()}
            path = self._anchor_path(jsonl_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            temp = path.with_suffix(".tmp")
            temp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(temp, path)
        except OSError:
            pass  # the anchor only adds a check; never block saving evidence

    def _last_chain_hash(self, jsonl_path: Path) -> str:
        if not jsonl_path.exists():
            return "GENESIS"
        try:
            tail = self._tail_lines(jsonl_path, 5)
        except OSError:
            return "GENESIS"
        for line in reversed(tail):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict) and isinstance(data.get("record_hash"), str):
                return data["record_hash"]
        return "GENESIS"

    def _chain_record(self, record: dict, jsonl_path: Path) -> dict:
        if not self.settings.hash_chain:
            return record
        chained = dict(record)
        prev_hash = self._last_chain_hash(jsonl_path)
        chained["chain_alg"] = self.CHAIN_ALG
        chained["prev_hash"] = prev_hash
        chained["record_hash"] = self._compute_record_hash(chained, prev_hash, self._chain_key())
        return chained

    def _after_chained_write(self, chained: dict, jsonl_path: Path) -> None:
        if isinstance(chained.get("record_hash"), str):
            self._write_anchor(jsonl_path, chained["record_hash"])

    def verify_hash_chain(self) -> tuple[bool, int, str]:
        """Verify the hash chain in events.jsonl for tamper detection.

        Catches edited records, records inserted or removed in the middle,
        unchained records slipped in after the chain began, and records cut
        off the end (using the newest-record anchor kept on this computer).
        """
        status = self.status()
        if not status.available or not status.vault_path:
            return False, 0, status.reason or "Vault is unavailable."
        jsonl_path = Path(status.vault_path) / "logs" / "events.jsonl"
        anchor = self._read_anchor(jsonl_path)
        if not jsonl_path.exists():
            if anchor:
                return False, 0, "The event log is missing, but this computer recorded events in it before."
            return True, 0, "No events logged yet."
        try:
            lines = jsonl_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            return False, 0, f"Could not read events.jsonl: {exc}"
        key: bytes | None = None
        expected_prev = "GENESIS"
        checked = 0
        chain_started = False
        signed_started = False
        seen_hashes: set[str] = set()
        for index, raw in enumerate(lines, start=1):
            if not raw.strip():
                continue
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                return False, checked, f"Corrupt JSON on line {index}: {exc}"
            if not isinstance(data, dict):
                return False, checked, f"Non-object entry on line {index}."
            if "record_hash" not in data:
                if chain_started:
                    return False, checked, (f"Tampering detected at line {index} (event {data.get('event_id', '?')}): "
                                            "an unprotected record was added after protection began.")
                # Legacy unchained entry before hash_chain was enabled.
                continue
            chain_started = True
            actual_prev = data.get("prev_hash")
            actual_hash = data.get("record_hash")
            if actual_prev != expected_prev:
                return False, checked, f"Hash chain broken at line {index} (event {data.get('event_id', '?')}): prev_hash mismatch."
            alg = data.get("chain_alg")
            if alg == self.CHAIN_ALG:
                signed_started = True
                if key is None:
                    key_path = self.state_dir / self.CHAIN_KEY_NAME
                    if not key_path.is_file():
                        return True, checked, (f"Verified {checked} record(s). The rest were signed on another computer, "
                                               "so only that computer can check them.")
                    key = self._chain_key()
                computed = self._compute_record_hash(data, expected_prev, key)
            elif alg is None and not signed_started:
                computed = self._compute_record_hash(data, expected_prev)
            else:
                return False, checked, (f"Tampering detected at line {index} (event {data.get('event_id', '?')}): "
                                        "the record's protection was changed.")
            if not isinstance(actual_hash, str) or not hmac.compare_digest(actual_hash, computed):
                return False, checked, f"Tampering detected at line {index} (event {data.get('event_id', '?')}): record_hash mismatch."
            seen_hashes.add(actual_hash)
            expected_prev = actual_hash
            checked += 1
        if anchor and anchor["record_hash"] not in seen_hashes:
            return False, checked, ("Records are missing from the end of the event log: the newest event this computer "
                                    "saved is no longer there.")
        return True, checked, f"Verified {checked} hash-chained record(s) with no tampering detected."

    def prune_captures(self) -> tuple[int, int]:
        """Enforce retention_days and max_captures_mb on the vault captures directory."""
        retention_days = self.settings.retention_days
        max_mb = self.settings.max_captures_mb
        if retention_days <= 0 and max_mb <= 0:
            return 0, 0
        status = self.status()
        if not status.available or not status.vault_path:
            return 0, 0
        captures_dir = Path(status.vault_path) / "captures"
        if not captures_dir.is_dir():
            return 0, 0
        entries: list[tuple[float, int, Path]] = []
        for item in captures_dir.iterdir():
            if not item.is_file() or item.suffix.lower() not in {".jpg", ".jpeg", ".png"}:
                continue
            try:
                st = item.stat()
            except OSError:
                continue
            entries.append((st.st_mtime, st.st_size, item))
        entries.sort(key=lambda entry: entry[0])  # oldest first
        deleted = 0
        freed = 0
        now = time.time()
        kept: list[tuple[float, int, Path]] = []
        if retention_days > 0:
            cutoff = now - (retention_days * 86400)
            for mtime, size, path in entries:
                if mtime < cutoff:
                    try:
                        path.unlink(missing_ok=True)
                        deleted += 1
                        freed += size
                    except OSError:
                        kept.append((mtime, size, path))
                else:
                    kept.append((mtime, size, path))
        else:
            kept = entries
        if max_mb > 0:
            limit_bytes = max_mb * 1024 * 1024
            total = sum(size for _, size, _ in kept)
            for _mtime, size, path in kept:
                if total <= limit_bytes:
                    break
                try:
                    path.unlink(missing_ok=True)
                    deleted += 1
                    freed += size
                    total -= size
                except OSError:
                    continue
        return deleted, freed

    def storage_stats(self) -> dict[str, object]:
        """Return capture/log counts and byte usage for UI and CLI display."""
        status = self.status()
        captures_count = 0
        captures_bytes = 0
        logs_bytes = 0
        if status.available and status.vault_path:
            root = Path(status.vault_path)
            cap_dir = root / "captures"
            if cap_dir.is_dir():
                for item in cap_dir.iterdir():
                    if item.is_file():
                        try:
                            captures_bytes += item.stat().st_size
                            captures_count += 1
                        except OSError:
                            pass
            log_dir = root / "logs"
            if log_dir.is_dir():
                for item in log_dir.rglob("*"):
                    if item.is_file():
                        try:
                            logs_bytes += item.stat().st_size
                        except OSError:
                            pass
        pending_count = 0
        if self.pending_path.exists():
            try:
                pending_count = sum(1 for line in self.pending_path.read_text(encoding="utf-8").splitlines() if line.strip())
            except OSError:
                pass
        return {
            "mode": "local" if self.is_local_mode else "external",
            "available": status.available,
            "vault_path": status.vault_path,
            "captures_count": captures_count,
            "captures_bytes": captures_bytes,
            "logs_bytes": logs_bytes,
            "pending_count": pending_count,
        }

    @contextmanager
    def _exclusive(self, timeout: float = 15.0) -> Iterator[None]:
        """Serialize vault and local-queue writes across threads *and* processes.

        The agent and the desktop app (test alerts, webcam tests) can write at
        the same time; without a shared lock their appends to events.jsonl,
        events.csv and the pending queue could interleave or be lost during a
        queue flush. If the lock cannot be taken in time the write proceeds
        anyway, because losing an event is worse than a rare interleave.
        """
        with self._lock:
            if self._lock_depth:
                self._lock_depth += 1
                try:
                    yield
                finally:
                    self._lock_depth -= 1
                return
            file_lock = FileLock(self.state_dir / VAULT_LOCK_NAME)
            try:
                acquired = file_lock.acquire(timeout=timeout)
            except OSError:
                acquired = False
            self._lock_depth = 1
            try:
                yield
            finally:
                self._lock_depth = 0
                if acquired:
                    file_lock.release()

    def status(self) -> VolumeStatus:
        """Re-check local disk or external mount identity at use time."""
        if self.is_local_mode:
            return self._local_status()
        try:
            return self._status_provider(self.settings)
        except Exception as exc:  # adapter errors should fail closed
            return VolumeStatus(False, self.settings.mount_path, None, reason=f"Volume check failed: {exc}")

    @property
    def root(self) -> Path | None:
        status = self.status()
        return Path(status.vault_path) if status.available and status.vault_path else None

    @staticmethod
    def _windows_serial_key(value: str | None) -> str:
        return str(value or "").replace("-", "").casefold()

    @staticmethod
    def _same_windows_volume(first: VolumeStatus, second: VolumeStatus) -> bool:
        if not first.available or not second.available:
            return False
        return (
            ntpath.normcase(ntpath.normpath(first.mount_path or "")) == ntpath.normcase(ntpath.normpath(second.mount_path or ""))
            and ntpath.normcase(ntpath.normpath(first.vault_path or "")) == ntpath.normcase(ntpath.normpath(second.vault_path or ""))
            and VaultStorage._windows_serial_key(first.uuid) == VaultStorage._windows_serial_key(second.uuid)
            and (first.label or "").casefold() == (second.label or "").casefold()
        )

    def _windows_check_status(self, expected: VolumeStatus) -> VolumeStatus:
        if not expected.available or not expected.mount_path or not expected.vault_path or not expected.uuid:
            raise OSError("Windows volume identity is not available; refusing a path-based evidence write.")
        current = self.status()
        if not self._same_windows_volume(expected, current):
            raise OSError("External volume disappeared or changed before the write.")
        return current

    def _windows_check_handle(self, handle: _WindowsFileHandle, status: VolumeStatus, path: Path) -> None:
        self._windows_check_status(status)
        if handle.is_reparse_point:
            raise OSError(f"Refusing a reparse-point vault path: {path}")
        if handle.volume_serial.casefold() != self._windows_serial_key(status.uuid):
            raise OSError(f"Opened file is not on the verified external volume: {path}")

    def _windows_ensure_directory(self, path: Path, status: VolumeStatus) -> None:
        self._windows_check_status(status)
        mount = Path(status.mount_path or "")
        try:
            relative = path.relative_to(mount)
        except ValueError as exc:
            raise OSError("Directory is outside the verified volume.") from exc
        if relative.parts:
            try:
                path.mkdir()
            except FileExistsError:
                pass
        with _WindowsFileHandle(path, 0x00000080, 3, directory=True) as handle:  # FILE_READ_ATTRIBUTES, OPEN_EXISTING
            self._windows_check_handle(handle, status, path)
            if not handle.is_directory:
                raise OSError(f"Vault component is not a directory: {path}")

    def _windows_ensure_parent(self, path: Path, status: VolumeStatus) -> None:
        mount = Path(status.mount_path or "")
        parent = path.parent
        try:
            relative = parent.relative_to(mount)
        except ValueError as exc:
            raise OSError("File destination is outside the verified volume.") from exc
        self._windows_ensure_directory(mount, status)
        current = mount
        for component in relative.parts:
            current = current / component
            self._windows_ensure_directory(current, status)

    def _windows_write_bytes(self, path: Path, payload: bytes, status: VolumeStatus, *, exclusive: bool = True,
                             append: bool = False, empty_prefix: bytes = b"") -> int:
        """Write through a handle whose volume serial matches the verified vault.

        A Windows drive letter can be detached between a path check and open.
        Verifying the opened handle before sending any bytes prevents a stale
        mount-point path from redirecting evidence into a system-disk directory.
        """
        self._windows_check_status(status)
        if Path(status.vault_path or "") != Path(status.mount_path or "") / self.settings.vault_name:
            raise OSError("Verified vault path does not match the configured mount and vault name.")
        try:
            if ntpath.commonpath([ntpath.normcase(ntpath.normpath(str(path.absolute()))), ntpath.normcase(ntpath.normpath(str(Path(status.vault_path).absolute())))]) != ntpath.normcase(ntpath.normpath(str(Path(status.vault_path).absolute()))):
                raise OSError("File destination is outside the configured vault.")
        except ValueError as exc:
            raise OSError("File destination is outside the configured vault.") from exc
        self._safe_file_component(path.name)
        self._windows_ensure_parent(path, status)
        access = 0x00000004 if append else 0x40000000  # FILE_APPEND_DATA or GENERIC_WRITE
        creation = 4 if append else (1 if exclusive else 2)  # OPEN_ALWAYS, CREATE_NEW, CREATE_ALWAYS
        with _WindowsFileHandle(path, access, creation) as handle:
            size_before = handle.size
            self._windows_check_handle(handle, status, path)
            if append and size_before == 0 and empty_prefix:
                handle.write(empty_prefix)
            handle.write(payload)
            handle.flush()
            return size_before

    def _windows_read_bytes(self, path: Path, status: VolumeStatus, *, max_bytes: int = 16 * 1024 * 1024) -> bytes:
        self._windows_check_status(status)
        self._windows_ensure_parent(path, status)
        with _WindowsFileHandle(path, 0x80000000, 3) as handle:  # GENERIC_READ, OPEN_EXISTING
            self._windows_check_handle(handle, status, path)
            return handle.read_all(max_bytes)

    def _windows_exists(self, path: Path, status: VolumeStatus) -> bool:
        try:
            self._windows_check_status(status)
            self._windows_ensure_parent(path, status)
            with _WindowsFileHandle(path, 0x00000080, 3) as handle:  # FILE_READ_ATTRIBUTES, OPEN_EXISTING
                self._windows_check_handle(handle, status, path)
            return True
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or getattr(exc, "winerror", None) in (2, 3):
                return False
            raise

    def _windows_atomic_write(self, path: Path, payload: bytes, status: VolumeStatus, *, replace: bool = True) -> None:
        temp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
        self._windows_write_bytes(temp, payload, status, exclusive=True)
        try:
            self._windows_check_status(status)
            import ctypes
            from ctypes import wintypes

            move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
            move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
            move.restype = wintypes.BOOL
            flags = 0x00000008 | (0x00000001 if replace else 0)  # WRITE_THROUGH, optional REPLACE_EXISTING
            if not move(str(temp), str(path), flags):
                error = ctypes.get_last_error()
                if not replace and error in (80, 183):
                    raise FileExistsError(error, "Destination already exists", str(path))
                raise ctypes.WinError(error)
            self._windows_check_status(status)
        except Exception:
            try:
                self._windows_delete_file(temp, status)
            except OSError:
                pass
            raise

    def _windows_delete_file(self, path: Path, status: VolumeStatus) -> None:
        with _WindowsFileHandle(path, 0x00010080, 3) as handle:  # DELETE | FILE_READ_ATTRIBUTES
            self._windows_check_handle(handle, status, path)
            handle.mark_for_delete()

    def _windows_prepare_vault(self, status: VolumeStatus) -> None:
        if not status.vault_path or not status.mount_path:
            raise OSError("Verified volume has no mount/vault path.")
        mount = Path(status.mount_path)
        root = Path(status.vault_path)
        if root != mount / self.settings.vault_name:
            raise OSError("Verified vault path does not match the configured mount and vault name.")
        self._windows_ensure_directory(mount, status)
        self._windows_ensure_directory(root, status)
        self._windows_ensure_directory(root / "captures", status)
        self._windows_ensure_directory(root / "logs", status)
        self._windows_ensure_directory(root / "logs" / "events", status)

    @staticmethod
    def _open_subdir_fd(parent_fd: int, name: str) -> int:
        """Create/open one safe child directory relative to an already-open volume."""
        if not name or name in {".", ".."} or "/" in name or "\\" in name:
            raise OSError("Unsafe vault directory component.")
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        return os.open(name, flags, dir_fd=parent_fd)

    @contextmanager
    def _external_tree(self, status: VolumeStatus | None = None) -> Iterator[tuple[Path, int, int, int, int]]:
        """Open the configured external volume and use directory FDs on POSIX.

        Relative openat-style operations stay bound to the verified mounted
        filesystem if Linux/macOS unmounts it during a write; they cannot fall
        through to an empty mount-point directory on the system disk.
        """
        if os.name == "nt":
            raise OSError("Directory-descriptor vault operations are POSIX-only.")
        verified = status or self.status()
        if not verified.available or not verified.mount_path or not verified.vault_path:
            raise OSError(verified.reason or "External volume is not available.")
        mount = Path(verified.mount_path).expanduser()
        if mount.is_symlink():
            raise OSError("External mount path must not be a symbolic link.")
        expected_root = mount / self.settings.vault_name
        if Path(verified.vault_path) != expected_root:
            raise OSError("Verified vault path does not match the configured mount and vault name.")

        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        mount_fd = os.open(str(mount), flags)
        opened: list[int] = [mount_fd]
        try:
            opened_stat = os.fstat(mount_fd)
            path_stat = os.stat(str(mount), follow_symlinks=True)
            if not os.path.samestat(opened_stat, path_stat):
                raise OSError("The configured mount changed while it was being opened.")
            current = self.status()
            if not current.available or current.mount_path != verified.mount_path or current.vault_path != verified.vault_path:
                raise OSError("External volume disappeared or changed during verification.")
            if (current.label or "").casefold() != (verified.label or "").casefold() or (current.uuid or "").casefold() != (verified.uuid or "").casefold():
                raise OSError("External volume identity changed during verification.")

            root_fd = self._open_subdir_fd(mount_fd, self.settings.vault_name)
            opened.append(root_fd)
            logs_fd = self._open_subdir_fd(root_fd, "logs")
            opened.append(logs_fd)
            events_fd = self._open_subdir_fd(logs_fd, "events")
            opened.append(events_fd)
            captures_fd = self._open_subdir_fd(root_fd, "captures")
            opened.append(captures_fd)
            yield expected_root, root_fd, logs_fd, events_fd, captures_fd
        finally:
            for fd in reversed(opened):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def initialize(self) -> VolumeStatus:
        """Create the evidence layout and a non-secret vault marker."""
        with self._exclusive():
            status = self.status()
            if not status.available or not status.vault_path:
                return status
            root = Path(status.vault_path)
            try:
                marker_payload = json.dumps({
                    "format": 1,
                    "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "application": "TripWire OS",
                    "vault_id": str(uuid.uuid4()),
                }, indent=2).encode("utf-8") + b"\n"
                if self.is_local_mode:
                    self._prepare_local_vault(root)
                    marker = root / ".tripwire-vault.json"
                    if not marker.exists():
                        fd = os.open(str(marker), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(fd, "wb") as handle:
                            handle.write(marker_payload)
                            handle.flush()
                            os.fsync(handle.fileno())
                elif os.name == "nt":
                    self._windows_prepare_vault(status)
                    marker = root / ".tripwire-vault.json"
                    if not self._windows_exists(marker, status):
                        try:
                            self._windows_atomic_write(marker, marker_payload, status, replace=False)
                        except FileExistsError:
                            pass
                    self._repair_aggregates(root, status)
                else:
                    with self._external_tree(status) as (_root, root_fd, logs_fd, events_fd, _captures_fd):
                        try:
                            os.stat(".tripwire-vault.json", dir_fd=root_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            try:
                                self._write_bytes_at(root_fd, ".tripwire-vault.json", marker_payload, exclusive=True)
                            except FileExistsError:
                                pass
                        self._repair_aggregates_at(logs_fd, events_fd)
                self._aggregates_checked = True
            except OSError as exc:
                return VolumeStatus(False, status.mount_path, status.vault_path, status.label, status.uuid,
                                    status.free_bytes, f"Could not initialize vault: {exc}")
            return status

    def test_write(self) -> tuple[bool, str]:
        """Perform a short create/flush/delete check on the verified volume."""
        status = self.status()
        if not status.available or not status.vault_path:
            return False, status.reason
        test_name = f".tripwire-write-test-{uuid.uuid4().hex}.tmp"
        try:
            if self.is_local_mode:
                root = Path(status.vault_path)
                self._prepare_local_vault(root)
                test_path = root / test_name
                fd = os.open(str(test_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(b"TripWire vault write test\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                test_path.unlink(missing_ok=True)
                return True, "Local vault is writable; temporary test file removed."
            if os.name == "nt":
                test_path = Path(status.vault_path) / test_name
                self._windows_prepare_vault(status)
                self._windows_write_bytes(test_path, b"TripWire vault write test\n", status, exclusive=True)
                self._windows_delete_file(test_path, status)
            else:
                with self._external_tree(status) as (_root, root_fd, _logs_fd, _events_fd, _captures_fd):
                    self._write_bytes_at(root_fd, test_name, b"TripWire vault write test\n", exclusive=True)
                    os.unlink(test_name, dir_fd=root_fd)
            return True, "External volume is writable; temporary test file removed."
        except OSError as exc:
            return False, f"Vault write test failed: {exc}"

    def capture_target(self, event_id: str, allow_local_capture: bool = False) -> tuple[Path | None, str | None]:
        """Reserve a destination for a capture; caller writes only after this check."""
        status = self.status()
        if status.available and status.vault_path:
            target_dir = Path(status.vault_path) / "captures"
            try:
                if self.is_local_mode:
                    self._prepare_local_vault(Path(status.vault_path))
                elif os.name == "nt":
                    self._windows_prepare_vault(status)
                else:
                    with self._external_tree(status):
                        pass
                name = self._capture_name(event_id)
                return target_dir / name, f"captures/{name}"
            except OSError:
                pass
        if allow_local_capture:
            target_dir = self.state_dir / "local-evidence" / "captures"
            try:
                self._make_private_dir(target_dir)
                name = self._capture_name(event_id)
                return target_dir / name, f"fallback:/captures/{name}"
            except OSError:
                return None, None
        return None, None

    def write_capture(self, destination: str | Path, payload: bytes) -> None:
        """Write JPEG bytes only to a currently verified volume or explicit local fallback.

        POSIX writes use a directory descriptor rooted at the mount, preventing
        an unplugged disk from redirecting a camera write into the mount-point
        directory on the laptop's system disk.
        """
        path = Path(destination)
        local_root = self.state_dir / "local-evidence"
        try:
            resolved_path = path.resolve(strict=False)
            resolved_local = local_root.resolve(strict=False)
            is_local_fallback = resolved_path != resolved_local and resolved_local in resolved_path.parents
        except OSError:
            is_local_fallback = False

        if is_local_fallback:
            self._make_private_dir(path.parent)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            return

        status = self.status()
        if not status.available or not status.vault_path:
            raise OSError(status.reason or "Vault became unavailable before the capture was written.")
        expected_capture_dir = Path(status.vault_path) / "captures"
        if self.is_local_mode:
            self._safe_file_component(path.name)
            if path.parent.resolve(strict=False) != expected_capture_dir.resolve(strict=False):
                raise OSError("Capture destination is outside the configured local vault.")
            self._prepare_local_vault(Path(status.vault_path))
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                self.prune_captures()
            except OSError:
                pass
            return
        if os.name == "nt":
            if ntpath.normcase(ntpath.normpath(str(path.parent.absolute()))) != ntpath.normcase(ntpath.normpath(str(expected_capture_dir.absolute()))):
                raise OSError("Capture destination is outside the configured vault.")
            self._windows_write_bytes(path, payload, status, exclusive=True)
            try:
                self.prune_captures()
            except OSError:
                pass
            return

        if path.parent != expected_capture_dir or path.name in {"", ".", ".."} or "/" in path.name or "\\" in path.name:
            raise OSError("Capture destination is outside the configured vault.")
        with self._external_tree(status) as (_root, _root_fd, _logs_fd, _events_fd, captures_fd):
            self._write_bytes_at(captures_fd, path.name, payload, exclusive=True)
        try:
            self.prune_captures()
        except OSError:
            pass

    def remove_capture(self, destination: str | Path) -> None:
        """Remove a partial capture without following a stale mount-point path."""
        path = Path(destination)
        local_root = self.state_dir / "local-evidence"
        try:
            resolved_path = path.resolve(strict=False)
            resolved_local = local_root.resolve(strict=False)
            is_local_fallback = resolved_path != resolved_local and resolved_local in resolved_path.parents
        except OSError:
            is_local_fallback = False
        if is_local_fallback:
            path.unlink(missing_ok=True)
            return

        status = self.status()
        if not status.available or not status.vault_path:
            raise OSError(status.reason or "Vault became unavailable before capture cleanup.")
        expected_dir = Path(status.vault_path) / "captures"
        if self.is_local_mode:
            if path.parent.resolve(strict=False) != expected_dir.resolve(strict=False):
                raise OSError("Capture cleanup path is outside the configured local vault.")
            path.unlink(missing_ok=True)
            return
        if os.name == "nt":
            if ntpath.normcase(ntpath.normpath(str(path.parent.absolute()))) != ntpath.normcase(ntpath.normpath(str(expected_dir.absolute()))):
                raise OSError("Capture cleanup path is outside the configured vault.")
            self._windows_delete_file(path, status)
            return
        if path.parent != expected_dir:
            raise OSError("Capture cleanup path is outside the configured vault.")
        self._safe_file_component(path.name)
        with self._external_tree(status) as (_root, _root_fd, _logs_fd, _events_fd, captures_fd):
            try:
                os.unlink(path.name, dir_fd=captures_fd)
            except FileNotFoundError:
                pass

    @staticmethod
    def _capture_name(event_id: str) -> str:
        safe_id = "".join(character for character in event_id if character.isalnum() or character in "-_" )[:48]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        return f"{stamp}_{safe_id or uuid.uuid4().hex}.jpg"

    def record_event(self, event: TripWireEvent) -> tuple[bool, str]:
        """Persist a structured event or enqueue metadata if the disk is absent."""
        with self._exclusive():
            status = self.status()
            if not status.available or not status.vault_path:
                try:
                    self._queue_event(event)
                except OSError as exc:
                    return False, f"External vault unavailable ({status.reason}); local queue failed: {exc}"
                return False, f"Queued metadata locally: {status.reason}"

            root = Path(status.vault_path)
            try:
                if not self.is_local_mode and os.name == "nt" and not self._aggregates_checked:
                    self._windows_prepare_vault(status)
                    self._repair_aggregates(root, status)
                    self._aggregates_checked = True
                self._flush_pending(root)
                self._write_event(root, event)
                return True, "Evidence event saved to local vault." if self.is_local_mode else "Evidence event saved to external vault."
            except OSError as exc:
                # A removable disk can disappear between validation and write;
                # rebuild aggregate logs from canonical per-event records on retry.
                self._aggregates_checked = False
                try:
                    self._queue_event(event)
                except OSError as queue_exc:
                    return False, f"Vault write failed ({exc}); local queue failed ({queue_exc})."
                return False, f"Vault write failed; metadata queued locally: {exc}"

    def _write_event(self, root: Path, event: TripWireEvent) -> None:
        record = event.to_record()
        safe_id = "".join(character for character in event.event_id if character.isalnum() or character in "-_")[:80]
        if not safe_id:
            safe_id = uuid.uuid4().hex
        canonical_name = f"{safe_id}.json"

        if self.is_local_mode:
            self._prepare_local_vault(root)
            logs = root / "logs"
            canonical = logs / "events" / canonical_name
            if canonical.exists():
                return
            chained = self._chain_record(record, logs / "events.jsonl")
            payload = json.dumps(chained, ensure_ascii=False, indent=2, default=str).encode("utf-8") + b"\n"
            fd = os.open(str(canonical), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            line = json.dumps(chained, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n"
            jsonl_path = logs / "events.jsonl"
            with jsonl_path.open("ab") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            self._after_chained_write(chained, jsonl_path)
            csv_path = logs / "events.csv"
            write_header = not csv_path.exists() or csv_path.stat().st_size == 0
            buffer = io.StringIO(newline="")
            writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, extrasaction="ignore")
            if write_header:
                writer.writeheader()
            writer.writerow(self._csv_row(chained))
            with csv_path.open("ab") as handle:
                handle.write(buffer.getvalue().encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            return

        if os.name != "nt":
            status = self.status()
            if not status.available:
                raise OSError(status.reason or "External volume disappeared before event write.")
            with self._external_tree(status) as (_root, _root_fd, logs_fd, events_fd, _captures_fd):
                if not self._aggregates_checked:
                    self._repair_aggregates_at(logs_fd, events_fd)
                    self._aggregates_checked = True
                try:
                    os.stat(canonical_name, dir_fd=events_fd, follow_symlinks=False)
                    return
                except FileNotFoundError:
                    pass
                chained = self._chain_record(record, root / "logs" / "events.jsonl")
                payload = json.dumps(chained, ensure_ascii=False, indent=2, default=str).encode("utf-8") + b"\n"
                try:
                    self._write_bytes_at(events_fd, canonical_name, payload, exclusive=True)
                except FileExistsError:
                    return
                # Canonical per-event JSON is authoritative. Aggregates can be rebuilt
                # from it after interruption between the following appends.
                line = json.dumps(chained, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n"
                self._append_bytes_at(logs_fd, "events.jsonl", line)
                self._after_chained_write(chained, root / "logs" / "events.jsonl")
                csv_path_exists = False
                try:
                    csv_stat = os.stat("events.csv", dir_fd=logs_fd, follow_symlinks=False)
                    csv_path_exists = csv_stat.st_size > 0
                except FileNotFoundError:
                    pass
                buffer = io.StringIO(newline="")
                writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, extrasaction="ignore")
                if not csv_path_exists:
                    writer.writeheader()
                writer.writerow(self._csv_row(chained))
                self._append_bytes_at(logs_fd, "events.csv", buffer.getvalue().encode("utf-8"))
            return

        current = self.status()
        if not current.available or current.vault_path != str(root):
            raise OSError(current.reason or "External volume changed before event write.")
        self._windows_prepare_vault(current)
        logs = root / "logs"
        records = logs / "events"
        canonical = records / canonical_name
        if self._windows_exists(canonical, current):
            return
        chained = self._chain_record(record, logs / "events.jsonl")
        payload = json.dumps(chained, ensure_ascii=False, indent=2, default=str).encode("utf-8") + b"\n"
        try:
            self._windows_atomic_write(canonical, payload, current, replace=False)
        except FileExistsError:
            return

        line = json.dumps(chained, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n"
        self._windows_write_bytes(logs / "events.jsonl", line, current, exclusive=False, append=True)
        self._after_chained_write(chained, logs / "events.jsonl")
        header_buffer = io.StringIO(newline="")
        csv.DictWriter(header_buffer, fieldnames=CSV_FIELDS, extrasaction="ignore").writeheader()
        row_buffer = io.StringIO(newline="")
        csv.DictWriter(row_buffer, fieldnames=CSV_FIELDS, extrasaction="ignore").writerow(self._csv_row(chained))
        self._windows_write_bytes(
            logs / "events.csv", row_buffer.getvalue().encode("utf-8"), current,
            exclusive=False, append=True, empty_prefix=header_buffer.getvalue().encode("utf-8"),
        )
    @staticmethod
    def _safe_file_component(name: str) -> None:
        if not name or name in {".", ".."} or "/" in name or "\\" in name:
            raise OSError("Unsafe vault file name.")

    @classmethod
    def _write_bytes_at(cls, directory_fd: int, name: str, payload: bytes, *, exclusive: bool = True) -> None:
        """Write a file relative to an open external-volume directory descriptor."""
        cls._safe_file_component(name)
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        flags |= os.O_EXCL if exclusive else os.O_TRUNC
        fd = os.open(name, flags, 0o600, dir_fd=directory_fd)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("Short write to evidence volume.")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

    @classmethod
    def _append_bytes_at(cls, directory_fd: int, name: str, payload: bytes) -> None:
        cls._safe_file_component(name)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(name, flags, 0o600, dir_fd=directory_fd)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("Short append to evidence volume.")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

    @classmethod
    def _write_atomic_at(cls, directory_fd: int, name: str, payload: bytes) -> None:
        cls._safe_file_component(name)
        temp_name = f".{name}.{uuid.uuid4().hex}.tmp"
        cls._write_bytes_at(directory_fd, temp_name, payload, exclusive=True)
        try:
            os.replace(temp_name, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        except Exception:
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
            except OSError:
                pass
            raise

    def _repair_aggregates_at(self, logs_fd: int, events_fd: int) -> None:
        """Rebuild aggregate indexes using only descriptors bound to the vault."""
        records: list[dict] = []
        for name in os.listdir(events_fd):
            if not name.endswith(".json"):
                continue
            try:
                fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=events_fd)
                with os.fdopen(fd, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                if isinstance(data, dict) and data.get("event_id"):
                    records.append(data)
            except (OSError, json.JSONDecodeError, UnicodeError):
                continue
        records.sort(key=lambda item: (str(item.get("timestamp", "")), str(item.get("event_id", ""))))
        jsonl = b"".join(json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n" for record in records)
        self._write_atomic_at(logs_fd, "events.jsonl", jsonl)
        csv_buffer = io.StringIO(newline="")
        writer = csv.DictWriter(csv_buffer, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for record in records:
            writer.writerow(self._csv_row(record))
        self._write_atomic_at(logs_fd, "events.csv", csv_buffer.getvalue().encode("utf-8"))

    @staticmethod
    def _csv_row(record: dict) -> dict[str, str]:
        return {
            "event_id": str(record.get("event_id", "")),
            "timestamp": str(record.get("timestamp", "")),
            "event_type": str(record.get("event_type", "")),
            "hostname": str(record.get("hostname", "")),
            "username": str(record.get("username", "") or ""),
            "os_info": str(record.get("os_info", "")),
            "ip_network_info": str(record.get("ip_network_info", "") or ""),
            "camera_status": str(record.get("camera_status", "")),
            "file_path": str(record.get("file_path", "") or ""),
            "source": str(record.get("source", "")),
            "risk_flags": json.dumps(record.get("risk_flags", []), ensure_ascii=False),
            "details_json": json.dumps(record.get("details", {}), ensure_ascii=False, default=str),
        }

    def _queue_event(self, event: TripWireEvent) -> None:
        self._make_private_dir(self.pending_path.parent)
        record = event.to_record()
        with self.pending_path.open("a", encoding="utf-8", newline="") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
            handle.flush()
        if os.name != "nt":
            try:
                os.chmod(self.pending_path, 0o600)
            except OSError:
                pass

    def _migrate_fallback_capture(self, root: Path, event: TripWireEvent) -> None:
        """Move a local-fallback capture into the primary vault when flushing pending events."""
        if not event.file_path or not event.file_path.startswith("fallback:/captures/"):
            return
        filename = event.file_path[len("fallback:/captures/"):]
        self._safe_file_component(filename)
        source = self.state_dir / "local-evidence" / "captures" / filename
        if not source.is_file():
            return
        payload = source.read_bytes()
        destination = root / "captures" / filename
        try:
            self.write_capture(destination, payload)
        except FileExistsError:
            pass
        event.file_path = f"captures/{filename}"
        try:
            source.unlink(missing_ok=True)
        except OSError:
            pass

    def _flush_pending(self, root: Path) -> None:
        if not self.pending_path.exists():
            return
        try:
            lines = self.pending_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return
        remaining: list[str] = []
        for line in lines:
            try:
                event = TripWireEvent.from_record(json.loads(line))
                self._migrate_fallback_capture(root, event)
                self._write_event(root, event)
            except OSError:
                self._aggregates_checked = False
                remaining.append(line)
            except (json.JSONDecodeError, TypeError, ValueError):
                remaining.append(line)
        temp = self.pending_path.with_suffix(".jsonl.tmp")
        if remaining:
            temp.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            try:
                os.chmod(temp, 0o600)
            except OSError:
                pass
            os.replace(temp, self.pending_path)
        else:
            self.pending_path.unlink(missing_ok=True)

    def _repair_aggregates(self, root: Path, windows_status: VolumeStatus | None = None) -> None:
        """Rebuild JSONL/CSV summaries from canonical records after an interrupted write."""
        if os.name == "nt":
            status = windows_status or self.status()
            if not status.available or not status.vault_path or ntpath.normcase(ntpath.normpath(str(root))) != ntpath.normcase(ntpath.normpath(status.vault_path)):
                raise OSError("External volume changed before aggregate repair.")
            self._windows_prepare_vault(status)
            record_dir = root / "logs" / "events"
            records: list[dict] = []
            for path in record_dir.glob("*.json"):
                try:
                    data = json.loads(self._windows_read_bytes(path, status).decode("utf-8"))
                    if isinstance(data, dict) and data.get("event_id"):
                        records.append(data)
                except (OSError, UnicodeError, json.JSONDecodeError):
                    continue
            records.sort(key=lambda item: (str(item.get("timestamp", "")), str(item.get("event_id", ""))))
            logs = root / "logs"
            jsonl = b"".join(json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n" for record in records)
            self._windows_atomic_write(logs / "events.jsonl", jsonl, status)
            csv_buffer = io.StringIO(newline="")
            writer = csv.DictWriter(csv_buffer, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for record in records:
                writer.writerow(self._csv_row(record))
            self._windows_atomic_write(logs / "events.csv", csv_buffer.getvalue().encode("utf-8"), status)
            return
        raise OSError("Windows aggregate repair must use a verified volume handle.")

    @staticmethod
    def _make_private_dir(path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass

    @staticmethod
    def _tail_lines(path: Path, max_lines: int, block_size: int = 65536) -> list[str]:
        """Read only the end of an append-only log instead of rescanning it all."""
        chunks: deque[bytes] = deque()
        with path.open("rb") as handle:
            position = handle.seek(0, os.SEEK_END)
            newline_count = 0
            while position > 0 and newline_count <= max_lines:
                take = min(block_size, position)
                position -= take
                handle.seek(position)
                block = handle.read(take)
                chunks.appendleft(block)
                newline_count += block.count(b"\n")
        data = b"".join(chunks).splitlines()[-max_lines:]
        return [line.decode("utf-8", errors="replace") for line in data]

    @staticmethod
    def _collect_json_lines(lines: list[str], collected: deque[dict]) -> None:
        for line in lines:
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    collected.append(record)
            except json.JSONDecodeError:
                continue

    def recent_records(self, limit: int = 500) -> list[dict]:
        """Return newest external and queued records, deduplicated by event ID."""
        collected: deque[dict] = deque(maxlen=max(1, limit * 3))
        status = self.status()
        if status.available and status.vault_path:
            external_path = Path(status.vault_path) / "logs" / "events.jsonl"
            try:
                external_lines = self._tail_lines(external_path, max(1, limit * 2))
            except OSError:
                external_lines = []
            fresh = self.status()
            if self.is_local_mode:
                same_volume = fresh.available and fresh.vault_path == status.vault_path
            elif os.name == "nt":
                same_volume = self._same_windows_volume(status, fresh)
            else:
                same_volume = (
                    fresh.available and fresh.mount_path == status.mount_path and fresh.vault_path == status.vault_path
                    and (fresh.uuid or "").casefold() == (status.uuid or "").casefold()
                    and (fresh.label or "").casefold() == (status.label or "").casefold()
                )
            if same_volume:
                self._collect_json_lines(external_lines, collected)
        try:
            pending_lines = self._tail_lines(self.pending_path, max(1, limit * 2))
        except OSError:
            pending_lines = []
        self._collect_json_lines(pending_lines, collected)
        unique: dict[str, dict] = {}
        for record in collected:
            unique[str(record.get("event_id") or f"{record.get('timestamp')}:{record.get('event_type')}")] = record
        ordered = sorted(unique.values(), key=lambda item: str(item.get("timestamp", "")), reverse=True)
        return ordered[:limit]

    def resolve_capture(self, file_path: str | None) -> Path | None:
        """Resolve an event's relative evidence path without escaping managed roots."""
        if not file_path:
            return None
        if file_path.startswith("fallback:/"):
            candidate = self.state_dir / "local-evidence" / file_path[len("fallback:/"):]
            root = self.state_dir / "local-evidence"
        else:
            status = self.status()
            if not status.available or not status.vault_path:
                return None
            candidate = Path(status.vault_path) / file_path
            root = Path(status.vault_path)
        try:
            resolved_root = root.resolve()
            resolved_candidate = candidate.resolve()
            if resolved_candidate == resolved_root or resolved_root not in resolved_candidate.parents:
                return None
            if not resolved_candidate.is_file():
                return None
            if not file_path.startswith("fallback:/") and not self.is_local_mode:
                fresh = self.status()
                if not fresh.available or fresh.vault_path != str(root) or (fresh.uuid or "").casefold() != (status.uuid or "").casefold():
                    return None
            return resolved_candidate
        except OSError:
            return None

    def open_folder_path(self) -> Path | None:
        status = self.status()
        return Path(status.vault_path) if status.available and status.vault_path else None
