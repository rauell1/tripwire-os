"""Subprocess helpers that prevent background console windows from flashing on Windows."""

from __future__ import annotations

import os
import subprocess
from typing import Any


def hidden_subprocess_kwargs() -> dict[str, Any]:
    """Return subprocess keyword arguments that hide console windows on Windows."""
    if os.name != "nt":
        return {}
    kwargs: dict[str, Any] = {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
    }
    if hasattr(subprocess, "STARTUPINFO"):
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
        startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        kwargs["startupinfo"] = startupinfo
    return kwargs


_PYINSTALLER_ENV_KEYS = {
    "_MEIPASS2",
    "_PYI_ARCHIVE_FILE",
    "_PYI_APPLICATION_HOME_DIR",
    "_PYI_PARENT_PROCESS_LEVEL",
    "_PYI_SPLASH_IPC",
    "TCL_LIBRARY",
    "TK_LIBRARY",
}


def clean_pyinstaller_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a copy of the environment without PyInstaller onefile inheritance variables.

    Preventing child processes (such as the background agent or post-update relaunch)
    from inheriting ``_MEIPASS2`` or ``_PYI_*`` ensures each launched executable
    unpacks its own runtime directory instead of failing with a missing python DLL
    error after the parent process exits.
    """
    env = dict(os.environ if base_env is None else base_env)
    for key in list(env):
        upper = key.upper()
        if upper in _PYINSTALLER_ENV_KEYS or upper.startswith("_PYI_"):
            env.pop(key, None)
    return env
