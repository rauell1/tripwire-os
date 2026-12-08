"""Cross-process coordination for the agent and the desktop app.

* ``FileLock`` is an advisory OS file lock (``fcntl.flock`` on POSIX,
  ``msvcrt.locking`` on Windows) that is released automatically if the
  holding process dies, so a crashed agent never leaves a stale lock.
* The agent holds ``agent.lock`` for its whole lifetime, which makes it a
  single instance per user and lets the desktop app detect an agent that
  was started elsewhere (for example by the sign-in scheduled task).
* ``agent.stop`` is a cooperative stop request any process can create; the
  agent exits cleanly (flushing pending summaries) when it appears.
* ``agent-status.json`` is a small heartbeat the agent rewrites after every
  poll so the app can show monitor errors and the agent's PID.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

AGENT_LOCK_NAME = "agent.lock"
AGENT_STOP_NAME = "agent.stop"
AGENT_STATUS_NAME = "agent-status.json"
VAULT_LOCK_NAME = "vault.lock"


class FileLock:
    """Exclusive advisory lock on a small file inside the user's state directory."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._handle = None

    @property
    def held(self) -> bool:
        return self._handle is not None

    def _try_lock(self, handle) -> bool:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                return True
            except OSError:
                return False
        import fcntl

        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def acquire(self, *, blocking: bool = True, timeout: float | None = None) -> bool:
        """Acquire the lock; returns False if it could not be taken in time."""
        if self._handle is not None:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+b")
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            if self._try_lock(handle):
                self._handle = handle
                return True
            if not blocking or (deadline is not None and time.monotonic() >= deadline):
                handle.close()
                return False
            time.sleep(0.05)

    def release(self) -> None:
        handle, self._handle = self._handle, None
        if handle is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, *_exc) -> None:
        self.release()


@contextmanager
def interprocess_lock(path: str | Path, timeout: float = 15.0) -> Iterator[bool]:
    """Hold a lock for a short critical section; yields whether it was acquired."""
    lock = FileLock(path)
    acquired = lock.acquire(timeout=timeout)
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()


def agent_lock(state_dir: str | Path) -> FileLock:
    return FileLock(Path(state_dir) / AGENT_LOCK_NAME)


def agent_is_running(state_dir: str | Path) -> bool:
    """Return True if some process currently holds the agent lock."""
    probe = agent_lock(state_dir)
    if probe.acquire(blocking=False):
        probe.release()
        return False
    return True


def stop_file(state_dir: str | Path) -> Path:
    return Path(state_dir) / AGENT_STOP_NAME


def request_agent_stop(state_dir: str | Path) -> Path:
    path = stop_file(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"requested_at": time.time(), "by_pid": os.getpid()}), encoding="utf-8")
    return path


def clear_stop_request(state_dir: str | Path) -> None:
    try:
        stop_file(state_dir).unlink()
    except FileNotFoundError:
        pass


def write_agent_status(state_dir: str | Path, payload: dict[str, Any]) -> None:
    """Atomically replace the agent heartbeat file."""
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".agent-status-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, default=str)
        os.replace(temp_name, directory / AGENT_STATUS_NAME)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def read_agent_status(state_dir: str | Path) -> dict[str, Any] | None:
    try:
        data = json.loads((Path(state_dir) / AGENT_STATUS_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None
