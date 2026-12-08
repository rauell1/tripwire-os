"""Read-only host protection checks and explicit hardening workflows."""

from .profile import HostProtectionProfile, inspect_host

__all__ = ["HostProtectionProfile", "inspect_host"]
