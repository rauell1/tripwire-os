"""A long-lived hidden PowerShell process shared by the Windows monitors.

Starting ``powershell.exe`` costs far more CPU than the queries themselves, and
the agent polls every few seconds. Instead of spawning one process per query,
this session starts PowerShell once and sends it one request per line on
stdin. Each request is ``<handler>|<argument>``; the reply is a single line,
``OK <payload>`` or ``ERR <message>``. If the process dies or stops answering
it is killed and transparently restarted on the next query.
"""

from __future__ import annotations

import atexit
import base64
import queue
import shutil
import subprocess
import threading
from typing import Sequence

from ..core.process import hidden_subprocess_kwargs

_LOOP_TEMPLATE = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$handlers = @{
__HANDLERS__
}
while ($true) {
  $line = [Console]::In.ReadLine()
  if ($null -eq $line) { break }
  $parts = $line.Split('|', 2)
  $name = $parts[0]
  $arg = if ($parts.Count -gt 1) { $parts[1] } else { '' }
  try {
    if (-not $handlers.ContainsKey($name)) { throw "Unknown TripWire query '$name'." }
    $result = & $handlers[$name] $arg
    $text = (@($result) -join '') -replace "`r?`n", ' '
    [Console]::Out.WriteLine('OK ' + $text)
  } catch {
    [Console]::Out.WriteLine('ERR ' + ($_.Exception.Message -replace "`r?`n", ' '))
  }
  [Console]::Out.Flush()
}
'''


def find_powershell() -> str:
    for candidate in ("powershell.exe", "pwsh.exe", "powershell", "pwsh"):
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError("PowerShell was not found; Windows monitoring is unavailable.")


def build_script(handlers: dict[str, str]) -> str:
    """Return the request loop with each handler body as a script block taking ``$arg``."""
    blocks = []
    for name, body in handlers.items():
        if not name.isidentifier():
            raise ValueError(f"Invalid handler name: {name!r}")
        blocks.append(f"  '{name}' = {{ param($arg)\n{body}\n  }}")
    return _LOOP_TEMPLATE.replace("__HANDLERS__", "\n".join(blocks))


class PowerShellSession:
    """Thread-safe request/response channel to one persistent PowerShell process."""

    def __init__(
        self,
        handlers: dict[str, str] | None = None,
        *,
        command: Sequence[str] | None = None,
        timeout: float = 25.0,
    ) -> None:
        self._handlers: dict[str, str] = dict(handlers or {})
        self._command = list(command) if command else None
        self.timeout = timeout
        self._process: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._lock = threading.Lock()
        self._closed = False
        atexit.register(self.close)

    def register(self, name: str, body: str) -> None:
        """Add a handler; takes effect when the process is (re)started."""
        with self._lock:
            if self._handlers.get(name) != body:
                self._handlers[name] = body
                self._stop_process()

    def _start(self) -> subprocess.Popen[str]:
        if self._command:
            command = self._command
        else:
            encoded = base64.b64encode(build_script(self._handlers).encode("utf-16-le")).decode("ascii")
            command = [find_powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                       "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded]
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            **hidden_subprocess_kwargs(),
        )
        lines: queue.Queue[str | None] = queue.Queue()

        def pump() -> None:
            assert process.stdout is not None
            for raw in process.stdout:
                lines.put(raw.rstrip("\r\n"))
            lines.put(None)

        threading.Thread(target=pump, name="tripwire-powershell-reader", daemon=True).start()
        self._lines = lines
        self._process = process
        return process

    def _stop_process(self) -> None:
        process, self._process = self._process, None
        if process is None:
            return
        try:
            if process.stdin:
                process.stdin.close()
        except OSError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    def query(self, name: str, argument: str = "") -> str:
        """Run one handler and return its payload; raises RuntimeError on failure."""
        if "\n" in argument or "\r" in argument:
            raise ValueError("Query arguments must be a single line.")
        with self._lock:
            if self._closed:
                raise RuntimeError("PowerShell session is closed.")
            process = self._process
            if process is None or process.poll() is not None:
                process = self._start()
            try:
                assert process.stdin is not None
                process.stdin.write(f"{name}|{argument}\n")
                process.stdin.flush()
            except OSError as exc:
                self._stop_process()
                raise RuntimeError(f"PowerShell helper stopped unexpectedly: {exc}") from exc
            while True:
                try:
                    line = self._lines.get(timeout=self.timeout)
                except queue.Empty:
                    self._process = None
                    process.kill()
                    raise RuntimeError(f"PowerShell query '{name}' timed out after {self.timeout:.0f}s.") from None
                if line is None:
                    self._process = None
                    raise RuntimeError("PowerShell helper exited unexpectedly.")
                if line.startswith("OK "):
                    return line[3:]
                if line == "OK":
                    return ""
                if line.startswith("ERR "):
                    raise RuntimeError(line[4:].strip() or f"PowerShell query '{name}' failed.")
                # Anything else is stray host output; keep waiting for the reply line.

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._stop_process()


_shared: PowerShellSession | None = None
_shared_lock = threading.Lock()


def shared_session() -> PowerShellSession:
    """One PowerShell process for all Windows monitors in this agent."""
    global _shared
    with _shared_lock:
        if _shared is None or _shared._closed:
            _shared = PowerShellSession()
        return _shared
