[CmdletBinding()]
param(
    # Optional: save a fresh copy of the recovery key here first (a USB drive or
    # another drive, never the Windows drive).
    [string]$BackupKeyPath
)

# TripWire OS - add a BitLocker startup PIN.
#
# With a PIN, Windows asks for it before it starts, so a stolen laptop cannot
# unlock its drive on its own. Safety rules this script follows:
#   * BitLocker must already be on, with a 48-digit recovery password. The
#     recovery password is never removed, so the drive can always be unlocked.
#   * You must prove you have the recovery key (type its first 6 digits).
#   * Not on tablets: the PIN screen needs a physical keyboard.
#   * Digits only, so the PIN works whatever keyboard layout Windows uses.
#   * Every setting is recorded so Restore can remove the PIN again.
# It never changes the BIOS, the TPM, partitions or files.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TripWire-Journal.ps1')

function Stop-Safely {
    param([string]$Message)
    Write-Host "`nStopped: $Message" -ForegroundColor Red
    Write-Host 'Nothing was changed.' -ForegroundColor Red
    Read-Host 'Press Enter to close this window' | Out-Null
    exit 2
}

Write-Host 'TripWire OS - add a startup PIN to BitLocker' -ForegroundColor Cyan
Write-Host 'After this, Windows asks for a PIN when the laptop starts, before Windows loads.'
Write-Host ''

if ($env:OS -ne 'Windows_NT') { Stop-Safely 'This only works on Windows.' }
if (-not (Test-TripWireAdministrator)) { Stop-Safely 'Administrator rights are needed.' }
foreach ($command in @('Get-BitLockerVolume', 'Add-BitLockerKeyProtector', 'Remove-BitLockerKeyProtector')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) { Stop-Safely 'This edition of Windows does not include BitLocker management.' }
}

# 1. A physical keyboard is needed at the PIN screen.
$chassis = @()
try { $chassis = @((Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction Stop).ChassisTypes) } catch { }
if ($chassis -contains 30 -or $chassis -contains 32) {
    Stop-Safely 'This looks like a tablet or a detachable. The PIN screen appears before Windows starts and has no on-screen keyboard, so you could be unable to type the PIN.'
}
if ($chassis -contains 31) {
    Write-Host 'This is a convertible laptop. Make sure its keyboard is attached whenever you start it.' -ForegroundColor Yellow
}

# 2. BitLocker must already be on and healthy, with a recovery password.
$mount = $env:SystemDrive
$volume = Get-BitLockerVolume -MountPoint $mount
if ([string]$volume.VolumeStatus -ne 'FullyEncrypted' -or [string]$volume.ProtectionStatus -ne 'On') {
    Stop-Safely "BitLocker must be fully on for $mount first (now: $($volume.VolumeStatus), protection $($volume.ProtectionStatus)). Turn it on, wait until it finishes, then come back."
}
$types = @($volume.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
if ($types -contains 'TpmPin') { Write-Host 'A startup PIN is already set. Nothing to do.' -ForegroundColor Green; Read-Host 'Press Enter to close' | Out-Null; exit 0 }
if ($types -notcontains 'Tpm') { Stop-Safely "This drive is not unlocked by the TPM (protectors: $($types -join ', ')), so TripWire will not change it." }
$recovery = @($volume.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' })
if ($recovery.Count -eq 0) {
    Stop-Safely 'This drive has no 48-digit recovery password. Without one, a forgotten PIN would lock you out for good.'
}
# A drive can have more than one recovery password; any of them is fine.
$recoveryPasswords = @($recovery | ForEach-Object { [string]$_.RecoveryPassword } | Where-Object { $_ })
if ($recoveryPasswords.Count -eq 0) { Stop-Safely 'Windows did not show the recovery password of this drive.' }
$recoveryPassword = $recoveryPasswords[-1]

# 3. Make sure the recovery key is saved somewhere else.
if ($BackupKeyPath) {
    $full = [IO.Path]::GetFullPath($BackupKeyPath)
    $root = [IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ($root -ieq $mount.TrimEnd('\')) { Stop-Safely 'The recovery key must not be saved on the Windows drive it unlocks.' }
    if (Test-Path -LiteralPath $full) { Stop-Safely "A file already exists at $full." }
    $text = "TripWire OS - BitLocker recovery key`r`nComputer: $env:COMPUTERNAME`r`nDrive: $mount`r`nSaved: $(Get-Date -Format o)`r`nRecovery key: $recoveryPassword`r`n`r`nKeep this somewhere safe and away from the laptop.`r`n"
    try {
        [IO.File]::WriteAllText($full, $text, [Text.UTF8Encoding]::new($true))
        if ([IO.File]::ReadAllText($full) -notmatch [regex]::Escape($recoveryPassword)) { throw 'The saved copy could not be read back.' }
    } catch { Stop-Safely "The recovery key could not be saved to $full`: $($_.Exception.Message)" }
    Write-Host "Recovery key saved to $full" -ForegroundColor Green
}
Write-Host ''
Write-Host 'Your 48-digit recovery key unlocks the drive if you ever forget the PIN.' -ForegroundColor Yellow
Write-Host 'You can find it in your Microsoft account (aka.ms/myrecoverykey), in a file you saved, or on paper.'
$first = Read-Host 'To prove you have it, type the FIRST 6 DIGITS of your recovery key'
$firstDigits = ($first -replace '\D', '')
if ($firstDigits.Length -ne 6 -or @($recoveryPasswords | Where-Object { $_.StartsWith($firstDigits) }).Count -eq 0) {
    Stop-Safely 'Those digits do not match this drive''s recovery key. Find your recovery key first (or re-run and save a copy to a USB drive).'
}
Write-Host 'Recovery key confirmed.' -ForegroundColor Green

# 4. Choose the PIN.
function Read-Pin {
    param([string]$Prompt)
    $secure = Read-Host $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
Write-Host ''
Write-Host 'Choose a PIN of 6 to 20 digits. Use the number keys along the top of the keyboard.'
$pin = Read-Pin 'New startup PIN'
if ($pin -notmatch '^\d{6,20}$') { Stop-Safely 'The PIN must be 6 to 20 digits, numbers only.' }
if ($pin -match '^(\d)\1+$' -or '0123456789012345678901'.Contains($pin) -or '9876543210987654321098'.Contains($pin)) {
    Stop-Safely 'That PIN is too easy to guess (all the same digit or in order). Choose another.'
}
$again = Read-Pin 'Type the PIN again'
if ($again -ne $pin) { Stop-Safely 'The two PINs did not match.' }
$securePin = ConvertTo-SecureString $pin -AsPlainText -Force
$pin = $null; $again = $null

$confirm = Read-Host "`nType ADD PIN to add the startup PIN to $mount"
if ($confirm -cne 'ADD PIN') { Stop-Safely 'Cancelled.' }

# 5. Allow a startup PIN (Windows needs this policy) and record the old values.
$fve = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
try {
    Set-TripWireRegistryValue -Path $fve -Name 'UseAdvancedStartup' -Value 1 -Description 'Allow a BitLocker startup PIN (policy)' | Out-Null
    Set-TripWireRegistryValue -Path $fve -Name 'UseTPM' -Value 2 -Description 'Allow BitLocker with TPM only (policy)' | Out-Null
    Set-TripWireRegistryValue -Path $fve -Name 'UseTPMPIN' -Value 2 -Description 'Allow BitLocker with TPM and PIN (policy)' | Out-Null
    Set-TripWireRegistryValue -Path $fve -Name 'UseTPMKey' -Value 2 -Description 'Allow BitLocker with TPM and startup key (policy)' | Out-Null
    Set-TripWireRegistryValue -Path $fve -Name 'UseTPMKeyPIN' -Value 2 -Description 'Allow BitLocker with TPM, PIN and startup key (policy)' | Out-Null
} catch {
    Write-Host "Could not set the BitLocker policy: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Any policy values already set are recorded; run Restore to put them back.'
    Read-Host 'Press Enter to close' | Out-Null
    exit 3
}

# 6. Add the PIN. Windows replaces the TPM-only protector with TPM-and-PIN.
$id = Add-TripWireJournalEntry -Kind 'bitlocker_pin' -Description "Startup PIN for BitLocker on $mount" -Data @{ mount = $mount }
try {
    Add-BitLockerKeyProtector -MountPoint $mount -TpmAndPinProtector -Pin $securePin -ErrorAction Stop | Out-Null
    $types = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
    if ($types -notcontains 'TpmPin') { throw "Windows did not add the PIN (protectors: $($types -join ', '))." }
    if ($types -contains 'Tpm') {
        # A TPM-only protector would let the drive unlock without the PIN.
        $tpmOnly = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'Tpm' })
        foreach ($protector in $tpmOnly) { Remove-BitLockerKeyProtector -MountPoint $mount -KeyProtectorId $protector.KeyProtectorId -ErrorAction Stop | Out-Null }
    }
    $types = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
    if ($types -notcontains 'RecoveryPassword') { throw 'The recovery password is missing after the change.' }
    Set-TripWireJournalEntryStatus -Id $id -Status 'active'
} catch {
    Set-TripWireJournalEntryStatus -Id $id -Status 'active' -Note $_.Exception.Message
    Write-Host "`nThe PIN could not be added cleanly: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Your recovery key still unlocks the drive. Run TripWire Restore to go back to how it was.' -ForegroundColor Yellow
    Read-Host 'Press Enter to close' | Out-Null
    exit 4
}

Write-Host "`nDone. From the next start, Windows asks for your PIN before it loads." -ForegroundColor Green
Write-Host 'Restart now to try it. If you ever forget the PIN, press Esc at the PIN screen and type your recovery key.'
Write-Host 'To remove the PIN later: TripWire > Settings > Undo changes, or double-click C:\ProgramData\TripWire\TripWire-Restore.cmd'
Read-Host 'Press Enter to close this window' | Out-Null
