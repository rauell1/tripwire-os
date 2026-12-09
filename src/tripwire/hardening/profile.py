"""Read-only, OS-aware host protection inspection and human guidance."""

from __future__ import annotations

import json
import os
import platform
import shutil
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..core.process import hidden_subprocess_kwargs


@dataclass(slots=True)
class HostProtectionProfile:
    """Capability snapshot. Unknown means unavailable telemetry, not secure."""

    os_name: str
    os_release: str
    architecture: str
    administrator: bool
    device_manufacturer: str | None = None
    device_model: str | None = None
    windows_edition: str | None = None
    bitlocker_supported: bool | None = None
    bitlocker_state: str | None = None
    bitlocker_protection: str | None = None
    encryption_percent: int | None = None
    tpm_present: bool | None = None
    tpm_ready: bool | None = None
    secure_boot: bool | None = None
    filevault_state: str | None = None
    luks_observation: str | None = None
    # Windows protection checks (None means it could not be read).
    bitlocker_protectors: list[str] | None = None  # needs administrator rights
    chassis_types: list[int] = field(default_factory=list)
    lockout_threshold: int | None = None
    idle_lock_seconds: int | None = None
    screen_saver_lock_seconds: int | None = None
    accounts_without_password: list[str] | None = None
    kernel_dma_protection: bool | None = None
    notes: list[str] = field(default_factory=list)
    guidance: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def summary(self) -> str:
        """Return a compact, scannable human-readable report."""
        lines = [f"Operating system: {self.os_name} {self.os_release} ({self.architecture})",
                 f"Administrator/root: {'yes' if self.administrator else 'no'}"]
        if self.device_manufacturer or self.device_model:
            lines.append(f"Device: {' '.join(value for value in (self.device_manufacturer, self.device_model) if value)}")
        if self.os_name == "Windows":
            lines += [f"Edition: {self.windows_edition or 'unknown'}",
                      f"BitLocker cmdlets supported: {self._yes_no(self.bitlocker_supported)}",
                      f"BitLocker volume state: {self.bitlocker_state or 'unknown'}",
                      f"Protection status: {self.bitlocker_protection or 'unknown'}",
                      f"Encryption progress: {self.encryption_percent if self.encryption_percent is not None else 'unknown'}%",
                      f"TPM present/ready: {self._yes_no(self.tpm_present)} / {self._yes_no(self.tpm_ready)}",
                      f"Secure Boot: {self._yes_no(self.secure_boot)}"]
            if self.bitlocker_protectors is not None:
                lines.append(f"BitLocker unlock methods: {', '.join(self.bitlocker_protectors) or 'none'}")
            lines += [f"Account lockout after: {self.lockout_threshold if self.lockout_threshold else 'never' if self.lockout_threshold == 0 else 'unknown'} wrong passwords",
                      f"Idle lock: {self._seconds(self.effective_idle_lock_seconds)}",
                      f"Kernel DMA Protection: {self._yes_no(self.kernel_dma_protection)}"]
            if self.accounts_without_password:
                lines.append("Accounts that may have no password: " + ", ".join(self.accounts_without_password))
        elif self.os_name == "Darwin":
            lines.append(f"FileVault: {self.filevault_state or 'unknown'}")
        elif self.os_name == "Linux":
            lines += [f"Root-volume encryption observation: {self.luks_observation or 'not determined'}",
                      f"TPM present/ready: {self._yes_no(self.tpm_present)} / {self._yes_no(self.tpm_ready)}",
                      f"Secure Boot: {self._yes_no(self.secure_boot)}"]
        if self.notes:
            lines.append("Notes: " + " ".join(self.notes))
        lines.append("Guidance:")
        lines.extend(f"  • {item}" for item in self.guidance)
        return "\n".join(lines)

    @property
    def effective_idle_lock_seconds(self) -> int | None:
        """The shortest idle time after which Windows locks the screen."""
        values = [value for value in (self.idle_lock_seconds, self.screen_saver_lock_seconds) if value]
        if values:
            return min(values)
        if self.idle_lock_seconds is None and self.screen_saver_lock_seconds is None:
            return None
        return 0

    @property
    def has_startup_pin(self) -> bool | None:
        if self.bitlocker_protectors is None:
            return None
        return any("pin" in item.casefold() for item in self.bitlocker_protectors)

    @property
    def is_tablet(self) -> bool:
        # 30 Tablet, 32 Detachable: no keyboard at the pre-boot PIN screen.
        return any(item in (30, 32) for item in self.chassis_types)

    @staticmethod
    def _seconds(value: int | None) -> str:
        if value is None:
            return "unknown"
        if value == 0:
            return "off"
        return f"{value // 60} min" if value >= 60 else f"{value} s"

    @staticmethod
    def _yes_no(value: bool | None) -> str:
        return "yes" if value is True else "no" if value is False else "unknown"


_WINDOWS_QUERY = r'''
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$editionId = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
$computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $currentIdentity
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$requiredBitLockerCommands = @('Enable-BitLocker','Add-BitLockerKeyProtector','Get-BitLockerVolume','Remove-BitLockerKeyProtector')
$bitLockerCommandsAvailable = @($requiredBitLockerCommands | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) }).Count -eq 0
$editionSupported = $editionId -in @('Professional','ProfessionalN','ProfessionalWorkstation','ProfessionalWorkstationN','ProfessionalEducation','ProfessionalEducationN','Enterprise','EnterpriseN','Education','EducationN','Ultimate')
$tpmPresent = $null; $tpmReady = $null
try { $tpm = Get-Tpm -ErrorAction Stop; $tpmPresent = [bool]$tpm.TpmPresent; $tpmReady = [bool]$tpm.TpmReady } catch {}
$secureBoot = $null
try { $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch {}
$volumeStatus = $null; $protection = $null; $percent = $null
try {
  if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $volumeStatus = [string]$volume.VolumeStatus
    $protection = [string]$volume.ProtectionStatus
    $percent = [int]$volume.EncryptionPercentage
  }
} catch { $volumeStatus = $null }
$protectors = $null
if ($admin -and $volume) { try { $protectors = @($volume.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType }) } catch {} }
if (-not $volumeStatus) {
  # Without administrator rights, File Explorer's own BitLocker column still works.
  try {
    $shellValue = (New-Object -ComObject Shell.Application).NameSpace(17).ParseName($env:SystemDrive).ExtendedProperty('System.Volume.BitLockerProtection')
    $volumeStatus = switch ([int]$shellValue) { 1 {'FullyEncrypted'} 2 {'FullyDecrypted'} 3 {'EncryptionInProgress'} 4 {'DecryptionInProgress'} 5 {'FullyEncrypted'} 6 {'FullyEncrypted'} default { $null } }
    $protection = switch ([int]$shellValue) { 1 {'On'} 2 {'Off'} 5 {'Off'} 6 {'On'} default { $null } }
  } catch {}
}
$chassis = @()
try { $chassis = @((Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction Stop).ChassisTypes | ForEach-Object { [int]$_ }) } catch {}
$lockout = $null
try { $lockout = [int]([ADSI]"WinNT://$env:COMPUTERNAME").MaxBadPasswordsAllowed.Value } catch {}
$idle = $null
try {
  $value = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs -ErrorAction Stop).InactivityTimeoutSecs
  $idle = [int]$value
} catch { $idle = 0 }
$saver = 0
try {
  $desktop = Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction Stop
  if ([string]$desktop.ScreenSaveActive -eq '1' -and [string]$desktop.ScreenSaverIsSecure -eq '1') { $saver = [int]$desktop.ScreenSaveTimeOut }
} catch {}
$noPassword = $null
try { $noPassword = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled -and -not $_.PasswordRequired } | ForEach-Object { [string]$_.Name }) } catch {}
[pscustomobject]@{
  Manufacturer = [string]$computer.Manufacturer; Model = [string]$computer.Model
  EditionId = $editionId; Admin = [bool]$admin; BitLockerSupported = [bool]($bitLockerCommandsAvailable -and $editionSupported)
  VolumeStatus = $volumeStatus; ProtectionStatus = $protection; EncryptionPercentage = $percent
  TpmPresent = $tpmPresent; TpmReady = $tpmReady; SecureBoot = $secureBoot
  Protectors = $protectors; Chassis = $chassis; Lockout = $lockout; IdleSeconds = $idle; SaverSeconds = $saver
  NoPassword = $noPassword
} | ConvertTo-Json -Compress -Depth 4
'''


def _run(command: list[str], timeout: float = 15) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _windows_profile() -> HostProtectionProfile:
    profile = HostProtectionProfile(
        os_name="Windows", os_release=platform.version(), architecture=platform.machine(),
        administrator=False,
        guidance=[
            "Use a unique UEFI/BIOS supervisor password; do not reuse the Windows password.",
            "Enable Secure Boot if supported, restrict external boot after preparing recovery media, and never clear TPM as a troubleshooting shortcut.",
            "Keep the BitLocker recovery key in at least one secure location not stored with this laptop.",
        ],
    )
    executable = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or shutil.which("powershell") or shutil.which("pwsh")
    if not executable:
        profile.notes.append("PowerShell is unavailable; edition, TPM, BitLocker and Secure Boot checks could not run.")
        return profile
    result = _run([executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", _WINDOWS_QUERY])
    if not result or result.returncode != 0:
        profile.notes.append("Read-only PowerShell checks failed; try an elevated PowerShell window and inspect manually.")
        return profile
    try:
        data = json.loads(result.stdout.strip())
        if not isinstance(data, dict):
            raise ValueError("unexpected JSON result")
    except (json.JSONDecodeError, ValueError):
        profile.notes.append("PowerShell returned an unreadable protection report.")
        return profile
    profile.device_manufacturer = str(data["Manufacturer"]) if data.get("Manufacturer") else None
    profile.device_model = str(data["Model"]) if data.get("Model") else None
    profile.windows_edition = str(data.get("EditionId") or "unknown")
    profile.administrator = bool(data.get("Admin"))
    profile.bitlocker_supported = bool(data.get("BitLockerSupported"))
    profile.bitlocker_state = str(data.get("VolumeStatus") or "unknown")
    profile.bitlocker_protection = str(data.get("ProtectionStatus") or "unknown")
    try:
        profile.encryption_percent = int(data["EncryptionPercentage"]) if data.get("EncryptionPercentage") is not None else None
    except (ValueError, TypeError):
        profile.encryption_percent = None
    profile.tpm_present = data.get("TpmPresent") if isinstance(data.get("TpmPresent"), bool) else None
    profile.tpm_ready = data.get("TpmReady") if isinstance(data.get("TpmReady"), bool) else None
    profile.secure_boot = data.get("SecureBoot") if isinstance(data.get("SecureBoot"), bool) else None
    apply_windows_checks(profile, data)
    profile.kernel_dma_protection = _kernel_dma_protection()
    edition_key = (profile.windows_edition or "").casefold()
    if "home" in edition_key or edition_key.startswith("core"):
        profile.notes.append("This Windows edition commonly does not expose the full BitLocker management workflow.")
    if profile.bitlocker_supported is False:
        profile.notes.append("BitLocker is not available through the detected edition/cmdlets; no enable command should be run.")
        profile.guidance.insert(0, "For Windows Home, check Settings > Privacy & security > Device encryption if the device/edition offers it; otherwise follow Microsoft/device-vendor guidance rather than running BitLocker cmdlets.")
    if profile.tpm_ready is False:
        profile.notes.append("TPM is missing or not ready; the guided TPM-protector workflow will refuse to continue.")
        profile.guidance.insert(0, "Check TPM availability in UEFI/vendor settings; do not clear or reset TPM as a troubleshooting shortcut.")
    return profile


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _string_list(value: Any) -> list[str] | None:
    if value is None:
        return None
    if isinstance(value, str):  # PowerShell turns a one-item list into a string
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return None


def apply_windows_checks(profile: HostProtectionProfile, data: dict[str, Any]) -> None:
    """Copy the extra Windows checks from the PowerShell report (pure, testable)."""
    profile.bitlocker_protectors = _string_list(data.get("Protectors"))
    chassis = data.get("Chassis")
    if isinstance(chassis, (int, str)):
        chassis = [chassis]
    profile.chassis_types = [number for number in (_int_or_none(item) for item in (chassis or [])) if number is not None]
    profile.lockout_threshold = _int_or_none(data.get("Lockout"))
    profile.idle_lock_seconds = _int_or_none(data.get("IdleSeconds"))
    profile.screen_saver_lock_seconds = _int_or_none(data.get("SaverSeconds"))
    profile.accounts_without_password = _string_list(data.get("NoPassword"))


def _kernel_dma_protection() -> bool | None:
    """Ask Windows whether Kernel DMA Protection is on (read-only)."""
    if os.name != "nt":
        return None
    try:
        import ctypes

        value = ctypes.c_ubyte(0)
        returned = ctypes.c_ulong(0)
        # 202 = SystemDmaGuardPolicyInformation; the answer is one byte (0 or 1).
        status = ctypes.windll.ntdll.NtQuerySystemInformation(202, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(returned))
        if status != 0:
            return None
        return bool(value.value)
    except Exception:
        return None


def _linux_profile() -> HostProtectionProfile:
    administrator = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    profile = HostProtectionProfile(
        os_name="Linux", os_release=platform.release(), architecture=platform.machine(), administrator=administrator,
        guidance=[
            "Use the distribution's documented LUKS/dm-crypt workflow and verify root-volume encryption before relying on it.",
            "Use a unique UEFI supervisor password, enable Secure Boot when compatible, and restrict external boot only after recovery media is ready.",
            "Keep encryption passphrases and recovery material separate from the laptop; test recovery before changing firmware settings.",
        ],
    )
    dmi = Path("/sys/class/dmi/id")
    try:
        profile.device_manufacturer = (dmi / "sys_vendor").read_text(encoding="utf-8", errors="replace").strip() or None
        model = (dmi / "product_name").read_text(encoding="utf-8", errors="replace").strip()
        version = (dmi / "product_version").read_text(encoding="utf-8", errors="replace").strip()
        profile.device_model = " ".join(item for item in (model, version) if item and item.casefold() not in {"none", "unknown"}) or None
    except OSError:
        profile.notes.append("Device manufacturer/model were not exposed by Linux DMI sysfs.")
    tpm_root = Path("/sys/class/tpm")
    try:
        profile.tpm_present = any(item.name.startswith("tpm") for item in tpm_root.iterdir())
    except OSError:
        profile.tpm_present = None
        profile.notes.append("Linux TPM presence could not be inspected in sysfs.")
    mokutil = shutil.which("mokutil")
    if mokutil:
        secure_boot_result = _run([mokutil, "--sb-state"], timeout=8)
        secure_boot_text = ((secure_boot_result.stdout if secure_boot_result else "") + " " +
                            (secure_boot_result.stderr if secure_boot_result else "")).casefold()
        if secure_boot_result and secure_boot_result.returncode == 0 and "enabled" in secure_boot_text:
            profile.secure_boot = True
        elif secure_boot_result and secure_boot_result.returncode == 0 and "disabled" in secure_boot_text:
            profile.secure_boot = False
        else:
            profile.notes.append("Secure Boot state could not be determined with mokutil; verify in UEFI setup.")
    else:
        profile.notes.append("mokutil is unavailable; Secure Boot state was not inferred from missing tools.")

    findmnt = shutil.which("findmnt")
    lsblk = shutil.which("lsblk")
    if findmnt and lsblk:
        root = _run([findmnt, "--noheadings", "--output", "SOURCE", "/"])
        source = root.stdout.strip() if root and root.returncode == 0 else ""
        # btrfs (Fedora, openSUSE) reports "/dev/nvme0n1p3[/root]": drop the subvolume suffix.
        source = re.sub(r"\[[^\]]*\]$", "", source)
        if source:
            detail = _run([lsblk, "--inverse", "--paths", "--noheadings", "--output", "NAME,FSTYPE,TYPE,MOUNTPOINTS", source])
            lines = detail.stdout.splitlines() if detail and detail.returncode == 0 else []
            crypto_rows = [line.strip() for line in lines if "crypto_LUKS" in line]
            if crypto_rows:
                profile.luks_observation = "LUKS backing device visible: " + "; ".join(crypto_rows)
            elif lines:
                profile.luks_observation = "Root source " + source + "; no crypto_LUKS backing row surfaced (not proof of an unencrypted disk). Verify with cryptsetup and distro tools."
            else:
                profile.luks_observation = None
                profile.notes.append("Could not determine whether the root filesystem is backed by LUKS; verify with the distro's disk-encryption tools.")
        else:
            profile.notes.append("Could not identify the root block device for an encryption observation.")
    else:
        profile.notes.append("findmnt/lsblk are unavailable; root-volume encryption was not inspected.")
    return profile


def _mac_profile() -> HostProtectionProfile:
    administrator = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    result = _run(["fdesetup", "status"], timeout=8)
    state = result.stdout.strip() if result and result.returncode == 0 else "unavailable"
    profile = HostProtectionProfile(
        os_name="Darwin", os_release=platform.mac_ver()[0] or platform.release(), architecture=platform.machine(),
        administrator=administrator, device_manufacturer="Apple", filevault_state=state,
        notes=[] if state != "unavailable" else ["FileVault status could not be read; verify in System Settings > Privacy & Security."],
        guidance=[
            "Enable and verify FileVault using macOS System Settings; keep recovery material outside the laptop.",
            "Use a unique firmware password where supported, keep Secure Boot at an appropriate security policy, and review external-startup security in Startup Security Utility.",
            "Do not change startup security or remove recovery options without tested recovery media and a separate backup.",
        ],
    )
    sysctl = shutil.which("sysctl")
    model = _run([sysctl, "-n", "hw.model"], timeout=5) if sysctl else None
    if model and model.returncode == 0:
        profile.device_model = model.stdout.strip() or None
    else:
        profile.notes.append("Mac hardware model could not be read with sysctl.")
    return profile


def inspect_host() -> HostProtectionProfile:
    """Inspect only the current OS; this function never changes encryption or firmware."""
    system = platform.system()
    if system == "Windows":
        return _windows_profile()
    if system == "Linux":
        return _linux_profile()
    if system == "Darwin":
        return _mac_profile()
    return HostProtectionProfile(
        os_name=system or "Unknown", os_release=platform.release(), architecture=platform.machine(),
        administrator=False, notes=["This host OS has no TripWire protection adapter yet."],
        guidance=["Use the operating system's supported full-disk encryption and firmware boot-protection guidance."],
    )
