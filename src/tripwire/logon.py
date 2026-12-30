"""Tells a person typing a wrong password from a program checking one by itself.

Windows writes the same record (Security 4625) for both. Chrome, for example,
tries the account when it starts a new process, so a record appears although
nobody typed anything. The agent and the Fleet Server share this rule.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

APP_PASSWORD_CHECK = "APP_PASSWORD_CHECK"

# The lock screen, PIN, admin prompt and remote desktop all check passwords
# from here. Only an administrator can put a program in these folders.
_WINDOWS_SIGN_IN = re.compile(r"\\(system32|syswow64)\\", re.IGNORECASE)
_LOCAL_ADDRESSES = {"", "-", "::1", "127.0.0.1"}


def is_app_password_check(details: Mapping[str, Any]) -> bool:
    """True when a failed Windows logon was made by a program, not typed at a sign-in.

    Anything uncertain (no program named, a network logon, another computer's
    address) stays a wrong password, so a real attempt is never hidden.
    """
    logon_type = str(details.get("logon_type") or "").strip()
    if logon_type in {"4", "5"}:  # scheduled task or service with an old password
        return True
    process = str(details.get("processName") or "").strip()
    return (
        logon_type == "2"
        and "\\" in process
        and _WINDOWS_SIGN_IN.search(process) is None
        and str(details.get("source_ip") or "").strip() in _LOCAL_ADDRESSES
    )
