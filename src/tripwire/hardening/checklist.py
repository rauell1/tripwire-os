"""A plain-language protection checklist and score built from a host profile.

This module only reads a :class:`HostProtectionProfile`; it changes nothing.
Each check says what it means for someone who finds the laptop, and, where
TripWire has a safe guided fix, which fix button to show. Firmware (BIOS or
UEFI) settings are guidance only: TripWire never changes them, because a
mistake there can stop a computer from starting.
"""

from __future__ import annotations

from dataclasses import dataclass

from .profile import HostProtectionProfile

OK = "ok"
WARN = "warn"
BAD = "bad"
UNKNOWN = "unknown"

# Fix buttons the app knows how to run safely.
FIX_BITLOCKER = "bitlocker"
FIX_PIN = "pin"
FIX_LOCKOUT = "lockout"
FIX_IDLE = "idle"
FIX_GUIDE = "guide"  # instructions only


@dataclass(frozen=True, slots=True)
class Check:
    key: str
    title: str
    status: str
    detail: str
    weight: int
    fix: str | None = None
    fix_label: str | None = None


@dataclass(frozen=True, slots=True)
class Checklist:
    checks: list[Check]

    @property
    def score(self) -> int | None:
        """0 to 100 from the checks that could be read; None if none could."""
        known = [check for check in self.checks if check.status != UNKNOWN]
        total = sum(check.weight for check in known)
        if total == 0:
            return None
        earned = sum(check.weight * (1.0 if check.status == OK else 0.5 if check.status == WARN else 0.0) for check in known)
        return round(100 * earned / total)

    @property
    def unknown_count(self) -> int:
        return sum(1 for check in self.checks if check.status == UNKNOWN)

    def grade(self) -> str:
        score = self.score
        if score is None:
            return "Not checked yet"
        if score >= 90:
            return "Well protected"
        if score >= 70:
            return "Mostly protected"
        if score >= 40:
            return "Partly protected"
        return "Easy to get into"


def _windows_checks(profile: HostProtectionProfile) -> list[Check]:
    checks: list[Check] = []
    state = (profile.bitlocker_state or "").casefold()
    protection = (profile.bitlocker_protection or "").casefold()
    encrypted = state == "fullyencrypted" and protection == "on"
    if encrypted:
        checks.append(Check("encryption", "Disk encryption (BitLocker)", OK,
                            "The Windows drive is encrypted. Taking the drive out of the laptop does not reveal your files.", 30))
    elif "encryptioninprogress" in state:
        checks.append(Check("encryption", "Disk encryption (BitLocker)", WARN,
                            f"Encrypting now ({profile.encryption_percent if profile.encryption_percent is not None else '?'}%). Keep the laptop plugged in.", 30))
    elif state == "fullyencrypted":
        checks.append(Check("encryption", "Disk encryption (BitLocker)", WARN,
                            "The drive is encrypted but protection is paused (suspended). Windows normally resumes it after an update restart.", 30))
    elif state == "fullydecrypted":
        if profile.bitlocker_supported:
            checks.append(Check("encryption", "Disk encryption (BitLocker)", BAD,
                                "Off. Anyone who removes the drive, or starts the laptop from a USB stick, can read every file.",
                                30, FIX_BITLOCKER, "Turn on BitLocker..."))
        else:
            checks.append(Check("encryption", "Disk encryption", BAD,
                                "Off. This Windows edition has no BitLocker; check Settings > Privacy & security > Device encryption.",
                                30, FIX_GUIDE, "How to turn it on"))
    else:
        checks.append(Check("encryption", "Disk encryption (BitLocker)", UNKNOWN,
                            "Could not be read. Open TripWire as administrator, or check Settings > Privacy & security > Device encryption.", 30))

    pin = profile.has_startup_pin
    if not encrypted:
        checks.append(Check("pin", "Startup PIN", UNKNOWN, "Needs disk encryption to be fully on first.", 15))
    elif pin is None:
        checks.append(Check("pin", "Startup PIN", UNKNOWN,
                            "Could not be read without administrator rights. Add a PIN or open TripWire as administrator to check.",
                            15, None if profile.is_tablet else FIX_PIN, None if profile.is_tablet else "Add startup PIN..."))
    elif pin:
        checks.append(Check("pin", "Startup PIN", OK, "Windows asks for a PIN before it starts, so the drive cannot unlock on its own.", 15))
    elif profile.is_tablet:
        checks.append(Check("pin", "Startup PIN", WARN,
                            "Not set. This is a tablet, and the PIN screen has no on-screen keyboard, so TripWire will not add one.", 15))
    else:
        checks.append(Check("pin", "Startup PIN", WARN,
                            "Not set. The drive unlocks by itself at power on; a PIN stops advanced attacks on a stolen laptop.",
                            15, FIX_PIN, "Add startup PIN..."))

    threshold = profile.lockout_threshold
    if threshold is None:
        checks.append(Check("lockout", "Wrong password lockout", UNKNOWN, "Could not be read.", 10))
    elif 0 < threshold <= 10:
        checks.append(Check("lockout", "Wrong password lockout", OK, f"Windows pauses sign-in after {threshold} wrong passwords.", 10))
    else:
        checks.append(Check("lockout", "Wrong password lockout", BAD,
                            "Off. Someone can keep guessing your password without any pause."
                            if threshold == 0 else f"Only after {threshold} wrong passwords, which allows a lot of guessing.",
                            10, FIX_LOCKOUT, "Turn on lockout"))

    idle = profile.effective_idle_lock_seconds
    if idle is None:
        checks.append(Check("idle", "Lock when idle", UNKNOWN, "Could not be read.", 10))
    elif 0 < idle <= 600:
        checks.append(Check("idle", "Lock when idle", OK, f"The screen locks after {max(1, idle // 60)} minutes without use.", 10))
    else:
        checks.append(Check("idle", "Lock when idle", WARN,
                            "Off. A laptop left open stays unlocked until someone presses Windows+L."
                            if idle == 0 else f"Only after {idle // 60} minutes.",
                            10, FIX_IDLE, "Lock after 5 minutes"))

    accounts = profile.accounts_without_password
    if accounts is None:
        checks.append(Check("passwords", "Every account has a password", UNKNOWN, "Could not be read.", 15))
    elif accounts:
        checks.append(Check("passwords", "Every account has a password", BAD,
                            "These accounts may sign in without a password: " + ", ".join(accounts)
                            + ". Add one in Settings > Accounts > Sign-in options, or disable unused accounts.",
                            15, FIX_GUIDE, "How to fix"))
    else:
        checks.append(Check("passwords", "Every account has a password", OK, "No enabled account is allowed an empty password.", 15))

    if profile.secure_boot is True:
        checks.append(Check("secureboot", "Secure Boot", OK, "Only trusted start-up software can run.", 10))
    elif profile.secure_boot is False:
        checks.append(Check("secureboot", "Secure Boot", WARN,
                            "Off. This is a firmware (BIOS/UEFI) setting; TripWire does not change it. See the guide before changing it.",
                            10, FIX_GUIDE, "Firmware guide"))
    else:
        checks.append(Check("secureboot", "Secure Boot", UNKNOWN, "Could not be read (often needs administrator rights).", 10))

    if profile.kernel_dma_protection is True:
        checks.append(Check("dma", "Kernel DMA Protection", OK, "Thunderbolt and USB4 devices cannot read memory while the laptop is locked.", 10))
    elif profile.kernel_dma_protection is False:
        checks.append(Check("dma", "Kernel DMA Protection", WARN,
                            "Off or not supported. Some laptops can turn it on in firmware; a startup PIN also protects against this.",
                            10, FIX_GUIDE, "Firmware guide"))
    else:
        checks.append(Check("dma", "Kernel DMA Protection", UNKNOWN, "Could not be read.", 10))
    return checks


def _other_checks(profile: HostProtectionProfile) -> list[Check]:
    checks: list[Check] = []
    if profile.os_name == "Darwin":
        state = (profile.filevault_state or "").casefold()
        if "filevault is on" in state:
            checks.append(Check("encryption", "Disk encryption (FileVault)", OK, "The disk is encrypted.", 40))
        elif "filevault is off" in state:
            checks.append(Check("encryption", "Disk encryption (FileVault)", BAD,
                                "Off. Turn it on in System Settings > Privacy & Security > FileVault.", 40, FIX_GUIDE, "How to turn it on"))
        else:
            checks.append(Check("encryption", "Disk encryption (FileVault)", UNKNOWN, "Could not be read.", 40))
    elif profile.os_name == "Linux":
        observation = profile.luks_observation or ""
        if observation.startswith("LUKS backing device visible"):
            checks.append(Check("encryption", "Disk encryption (LUKS)", OK, "The root drive is encrypted.", 40))
        elif observation:
            checks.append(Check("encryption", "Disk encryption (LUKS)", WARN,
                                "No encryption was seen on the root drive. It is set up when the system is installed.", 40, FIX_GUIDE, "How to check"))
        else:
            checks.append(Check("encryption", "Disk encryption (LUKS)", UNKNOWN, "Could not be read.", 40))
    if profile.secure_boot is True:
        checks.append(Check("secureboot", "Secure Boot", OK, "Only trusted start-up software can run.", 15))
    elif profile.secure_boot is False:
        checks.append(Check("secureboot", "Secure Boot", WARN, "Off. A firmware setting; TripWire does not change it.", 15, FIX_GUIDE, "Firmware guide"))
    elif profile.os_name == "Linux":
        checks.append(Check("secureboot", "Secure Boot", UNKNOWN, "Could not be read.", 15))
    return checks


def build_checklist(profile: HostProtectionProfile) -> Checklist:
    if profile.os_name == "Windows":
        return Checklist(_windows_checks(profile))
    return Checklist(_other_checks(profile))


FIRMWARE_GUIDE = (
    "Firmware (BIOS or UEFI) settings, done by you and never by TripWire:\n\n"
    "1. Set a supervisor (administrator) password in the firmware setup, different from your Windows password. "
    "Write it down and keep it safe: some laptops cannot be reset without the manufacturer if it is lost.\n"
    "2. Keep Secure Boot on.\n"
    "3. Put the internal drive first in the boot order, and turn off booting from USB only after you have "
    "a working recovery USB or know how to turn it back on.\n"
    "4. Never clear or reset the TPM as a fix for a problem: on an encrypted laptop that makes Windows ask for "
    "the 48-digit recovery key.\n\n"
    "To open the firmware setup: Settings > System > Recovery > Advanced startup > Restart now, then "
    "Troubleshoot > Advanced options > UEFI Firmware Settings."
)

ACCOUNTS_GUIDE = (
    "Accounts that may sign in without a password:\n\n"
    "1. Open Settings > Accounts > Sign-in options and add a password or PIN to your own account.\n"
    "2. For other accounts you do not use, open Computer Management > Local Users and Groups > Users, "
    "right-click the account, choose Properties and tick 'Account is disabled'.\n\n"
    "TripWire does not change accounts itself, so nobody can be locked out by mistake."
)

ENCRYPTION_GUIDE = (
    "Windows Home has no BitLocker, but many laptops offer Device encryption instead:\n\n"
    "Settings > Privacy & security > Device encryption. If you see it, turn it on and sign in with a Microsoft "
    "account so the recovery key is saved at aka.ms/myrecoverykey.\n\n"
    "On macOS use System Settings > Privacy & Security > FileVault. On Linux, disk encryption (LUKS) is chosen "
    "when the system is installed."
)


def guide_text(check: Check) -> str:
    if check.key == "passwords":
        return ACCOUNTS_GUIDE
    if check.key == "encryption":
        return ENCRYPTION_GUIDE
    return FIRMWARE_GUIDE
