"""What TripWire changed on this computer, and how to put it all back.

Two kinds of change exist:

* Windows settings (BitLocker, startup PIN, account lockout, idle lock,
  audit policy, Event Log Readers membership). The PowerShell helpers record
  each one in ``%ProgramData%\\TripWire\\system-changes.json`` *before* making
  it, with the value it had before. ``scripts/restore-windows.ps1`` reads that
  journal and puts each setting back. This module only reads the journal; it
  never writes it, because only administrators may change it.
* Things in the user's own profile: the sign-in task or service, the Start
  menu shortcut, the settings file and the evidence folder. These need no
  administrator rights and are removed by :func:`remove_user_footprint`.

Nothing here touches BIOS, firmware, partitions, the TPM or files outside
TripWire's own folders. Evidence on a USB vault is never deleted.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..config import default_config_path, default_state_dir

JOURNAL_FILE_NAME = "system-changes.json"
RESTORE_COMMAND_NAME = "TripWire-Restore.cmd"

# Journal statuses that mean "this change may still be in place".
UNDOABLE_STATUSES = frozenset({"active", "pending", "kept", "undo_failed"})

KIND_LABELS = {
    "bitlocker_os": "Disk encryption (BitLocker) on the Windows drive",
    "bitlocker_pin": "BitLocker startup PIN",
    "bitlocker_vault": "Encryption of the USB vault drive",
    "registry_value": "Windows policy setting",
    "lockout_policy": "Account lockout after wrong passwords",
    "audit_policy": "Windows sign-in auditing",
    "group_member": "Permission to read the Windows Security log",
}

STATUS_LABELS = {
    "active": "In place",
    "pending": "Started, may not have finished",
    "not_applied": "Not applied (nothing to undo)",
    "undone": "Undone",
    "kept": "Kept on purpose",
    "skipped": "Changed later by someone else; left alone",
    "undo_failed": "Undo did not finish; can be tried again",
}

# What undoing each kind means, in plain words for the Undo dialog.
UNDO_EXPLANATIONS = {
    "bitlocker_os": "Only if you tick the box: Windows decrypts the drive in the background. Files are kept.",
    "bitlocker_pin": "Windows starts without asking for the PIN. The recovery key stays valid.",
    "bitlocker_vault": "Only if you tick the box and the drive is plugged in: it is decrypted. Files are kept.",
    "registry_value": "Put back to the value it had before, or removed if it did not exist.",
    "lockout_policy": "Put back to the setting it had before.",
    "audit_policy": "Put back to the setting it had before.",
    "group_member": "Your account leaves the Event Log Readers group.",
}


@dataclass(frozen=True, slots=True)
class ChangeEntry:
    id: str
    kind: str
    description: str
    created: str
    status: str
    note: str = ""
    by: str = ""

    @property
    def kind_label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    @property
    def status_label(self) -> str:
        return STATUS_LABELS.get(self.status, self.status)

    @property
    def undoable(self) -> bool:
        return self.status in UNDOABLE_STATUSES

    @property
    def undo_explanation(self) -> str:
        return UNDO_EXPLANATIONS.get(self.kind, "Put back the way it was.")


@dataclass(slots=True)
class Journal:
    path: Path
    entries: list[ChangeEntry] = field(default_factory=list)
    error: str | None = None

    @property
    def exists(self) -> bool:
        return self.path.is_file()

    def undoable(self) -> list[ChangeEntry]:
        return [entry for entry in self.entries if entry.undoable]


def program_data_folder(environ: dict[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    base = env.get("ProgramData") or env.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(base) / "TripWire"


def journal_path(environ: dict[str, str] | None = None) -> Path:
    return program_data_folder(environ) / JOURNAL_FILE_NAME


def restore_command_path(environ: dict[str, str] | None = None) -> Path:
    """The copy of the restore tool that survives deleting the app."""
    return program_data_folder(environ) / RESTORE_COMMAND_NAME


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def parse_journal(text: str, path: Path) -> Journal:
    """Parse journal JSON. Bad input gives an empty journal with ``error`` set."""
    journal = Journal(path=path)
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        journal.error = f"The change journal could not be read: {exc}"
        return journal
    raw_entries = data.get("entries") if isinstance(data, dict) else None
    if raw_entries is None:
        return journal
    if isinstance(raw_entries, dict):  # PowerShell writes a lone entry as an object
        raw_entries = [raw_entries]
    if not isinstance(raw_entries, list):
        journal.error = "The change journal has an unexpected layout."
        return journal
    for raw in raw_entries:
        if not isinstance(raw, dict) or not raw.get("id") or not raw.get("kind"):
            continue
        journal.entries.append(ChangeEntry(
            id=_text(raw.get("id")),
            kind=_text(raw.get("kind")),
            description=_text(raw.get("description")) or KIND_LABELS.get(_text(raw.get("kind")), "Change"),
            created=_text(raw.get("created")),
            status=_text(raw.get("status")) or "pending",
            note=_text(raw.get("note")),
            by=_text(raw.get("by")),
        ))
    return journal


def load_journal(path: Path | None = None) -> Journal:
    target = path or journal_path()
    if not target.is_file():
        return Journal(path=target)
    try:
        text = target.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return Journal(path=target, error=f"The change journal could not be opened: {exc}")
    return parse_journal(text, target)


@dataclass(frozen=True, slots=True)
class RestoreOptions:
    turn_off_bitlocker: bool = False
    decrypt_vault: bool = False
    remove_task: bool = True


@dataclass(frozen=True, slots=True)
class PlanStep:
    entry: ChangeEntry
    action: str  # "undo" or "keep"
    explanation: str


def build_restore_plan(entries: Iterable[ChangeEntry], options: RestoreOptions) -> list[PlanStep]:
    """What the restore will do with each change, newest first (the order it runs)."""
    steps: list[PlanStep] = []
    for entry in reversed([item for item in entries if item.undoable]):
        if entry.kind == "bitlocker_os" and not options.turn_off_bitlocker:
            steps.append(PlanStep(entry, "keep", "Kept: your disk stays encrypted (recommended). It asks for nothing at startup."))
        elif entry.kind == "bitlocker_vault" and not options.decrypt_vault:
            steps.append(PlanStep(entry, "keep", "Kept: the USB vault stays encrypted."))
        else:
            steps.append(PlanStep(entry, "undo", entry.undo_explanation))
    return steps


def restore_script_arguments(options: RestoreOptions, result_path: Path | None = None,
                             ids: Iterable[str] | None = None) -> list[str]:
    """Parameters for restore-windows.ps1 when the app has already confirmed."""
    args = ["-Confirmed"]
    if options.turn_off_bitlocker:
        args.append("-TurnOffBitLocker")
    if options.decrypt_vault:
        args.append("-DecryptVault")
    if options.remove_task:
        args.append("-RemoveTask")
    id_list = [item for item in (ids or []) if item]
    if id_list:
        args.extend(["-Ids", ",".join(id_list)])
    if result_path is not None:
        args.extend(["-ResultPath", str(result_path)])
    return args


@dataclass(frozen=True, slots=True)
class RestoreResult:
    description: str
    outcome: str
    message: str


def read_restore_results(path: Path) -> list[RestoreResult]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    raw = data.get("results") if isinstance(data, dict) else None
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return [RestoreResult(_text(item.get("description")), _text(item.get("outcome")), _text(item.get("message")))
            for item in raw if isinstance(item, dict)]


# ---------------------------------------------------------------- user footprint

@dataclass(frozen=True, slots=True)
class FootprintItem:
    key: str
    label: str
    path: Path | None
    present: bool
    is_data: bool = False  # settings or evidence: kept unless the user asks


def _start_menu_shortcut(environ: dict[str, str]) -> Path | None:
    from .shortcut import start_menu_shortcut_path

    return start_menu_shortcut_path(environ)


def user_footprint(config_path: Path | None = None, state_dir: Path | None = None,
                   environ: dict[str, str] | None = None, system: str | None = None) -> list[FootprintItem]:
    """Everything TripWire keeps in this user's profile."""
    env = dict(os.environ if environ is None else environ)
    system = system or platform.system()
    config = config_path or default_config_path()
    state = state_dir or default_state_dir()
    items: list[FootprintItem] = []
    if system == "Windows":
        shortcut = _start_menu_shortcut(env)
        items.append(FootprintItem("shortcut", "Start menu shortcut", shortcut, bool(shortcut and shortcut.exists())))
        items.append(FootprintItem("task", "Start at sign-in (TripWireAgent task)", None, False))
    elif system == "Linux":
        from .autostart import linux_unit_path

        unit = linux_unit_path()
        items.append(FootprintItem("autostart", "Start at sign-in (systemd user service)", unit, unit.exists()))
    elif system == "Darwin":
        from .autostart import macos_plist_path

        plist = macos_plist_path()
        items.append(FootprintItem("autostart", "Start at sign-in (LaunchAgent)", plist, plist.exists()))
    items.append(FootprintItem("config", "Settings file", config, config.exists(), is_data=True))
    items.append(FootprintItem("state", "Evidence and logs stored on this computer", state, state.exists(), is_data=True))
    return items


def _is_safe_to_delete(path: Path, expected_names: set[str]) -> bool:
    """Only delete folders that are clearly TripWire's own."""
    try:
        resolved = path.resolve()
    except OSError:
        return False
    home = Path.home().resolve()
    if resolved.name.lower() not in expected_names:
        return False
    if resolved == home or resolved in home.parents or len(resolved.parts) < 3:
        return False
    return True


def remove_user_footprint(*, delete_data: bool, config_path: Path | None = None,
                          state_dir: Path | None = None, system: str | None = None) -> list[RestoreResult]:
    """Remove auto-start and the shortcut; settings and evidence only if asked.

    The Windows task is removed by restore-windows.ps1 (-RemoveTask) or the
    uninstall-agent-task helper, because it may need administrator rights.
    A USB or custom vault folder is never deleted here.
    """
    system = system or platform.system()
    results: list[RestoreResult] = []
    config = config_path or default_config_path()
    state = state_dir or default_state_dir()
    if system in {"Linux", "Darwin"}:
        from .autostart import uninstall_autostart

        ok, message = uninstall_autostart()
        results.append(RestoreResult("Start at sign-in", "undone" if ok else "failed", message))
    if system == "Windows":
        shortcut = _start_menu_shortcut(dict(os.environ))
        if shortcut and shortcut.exists():
            try:
                shortcut.unlink()
                results.append(RestoreResult("Start menu shortcut", "undone", "Removed."))
            except OSError as exc:
                results.append(RestoreResult("Start menu shortcut", "failed", str(exc)))
    if not delete_data:
        results.append(RestoreResult("Settings and evidence", "kept", f"Kept in {config.parent} and {state}."))
        return results
    if config.is_file():
        try:
            config.unlink()
            results.append(RestoreResult("Settings file", "undone", f"Deleted {config}."))
        except OSError as exc:
            results.append(RestoreResult("Settings file", "failed", str(exc)))
        parent = config.parent
        if _is_safe_to_delete(parent, {"tripwire"}):
            try:
                parent.rmdir()  # only if empty
            except OSError:
                pass
    if state.is_dir():
        if _is_safe_to_delete(state, {"tripwire"}):
            try:
                shutil.rmtree(state)
                results.append(RestoreResult("Evidence and logs on this computer", "undone", f"Deleted {state}."))
            except OSError as exc:
                results.append(RestoreResult("Evidence and logs on this computer", "failed", str(exc)))
        else:
            results.append(RestoreResult("Evidence and logs on this computer", "skipped",
                                         f"{state} does not look like TripWire's own folder, so it was left alone."))
    return results


def self_delete_command(executable: Path, pid: int) -> list[str] | None:
    """A detached command that deletes the standalone exe once it has closed.

    Only for the frozen Windows build, and only for a file named TripWire*.exe.
    """
    name = re.split(r"[\\/]", str(executable))[-1].lower()
    if not name.startswith("tripwire") or not name.endswith(".exe"):
        return None
    quoted = str(executable).replace("'", "''")
    script = (
        f"$p = Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue; "
        "if ($p) { $p.WaitForExit(60000) | Out-Null }; "
        "Start-Sleep -Seconds 2; "
        f"Remove-Item -LiteralPath '{quoted}' -Force -ErrorAction SilentlyContinue"
    )
    return ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
            "-ExecutionPolicy", "Bypass", "-Command", script]


def describe_for_cli(journal: Journal) -> list[str]:
    """Plain lines for ``tripwire changes``."""
    lines: list[str] = []
    if journal.error:
        lines.append(journal.error)
    if not journal.entries:
        lines.append("TripWire has not changed any Windows settings on this computer.")
        return lines
    for entry in journal.entries:
        when = entry.created[:10] if entry.created else "unknown date"
        lines.append(f"[{entry.status_label}] {entry.description} ({when})")
        if entry.note:
            lines.append(f"    {entry.note}")
    return lines
