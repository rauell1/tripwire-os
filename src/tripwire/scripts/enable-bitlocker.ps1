[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$RecoveryKeyPath
)

$ErrorActionPreference = 'Stop'
# Every change is recorded in the TripWire change journal, so Settings > Undo
# changes can turn BitLocker off again later (only when you ask it to).
. (Join-Path $PSScriptRoot 'TripWire-Journal.ps1')

function Stop-Safely {
    param([string]$Message)
    Write-Host "`nTripWire pre-flight stopped: $Message" -ForegroundColor Red
    Read-Host 'Press Enter to close this window' | Out-Null
    exit 2
}

Write-Host 'TripWire OS - guarded BitLocker setup' -ForegroundColor Cyan
Write-Host 'This helper changes encryption only after capability checks and two typed confirmations.'
Write-Host 'Do not close this window or power off during encryption. The recovery key is sensitive.' -ForegroundColor Yellow

if ($env:OS -ne 'Windows_NT') { Stop-Safely 'This workflow is Windows-only.' }
$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $currentIdentity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Safely 'Administrator rights are required. Re-run from an elevated account.'
}

$editionId = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
$supportedEditions = @('Professional', 'ProfessionalN', 'ProfessionalWorkstation', 'ProfessionalWorkstationN', 'ProfessionalEducation', 'ProfessionalEducationN', 'Enterprise', 'EnterpriseN', 'Education', 'EducationN', 'Ultimate')
if ($editionId -notin $supportedEditions) {
    Stop-Safely "Windows edition '$editionId' is not in the supported BitLocker enablement list. No changes were made. Use Windows Settings/device-specific guidance instead."
}
$requiredBitLockerCommands = @('Enable-BitLocker', 'Add-BitLockerKeyProtector', 'Get-BitLockerVolume', 'Remove-BitLockerKeyProtector')
$missingBitLockerCommands = @($requiredBitLockerCommands | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missingBitLockerCommands.Count -gt 0) {
    Stop-Safely "Required BitLocker PowerShell cmdlets are unavailable ($($missingBitLockerCommands -join ', ')). No changes were made."
}

try {
    $tpm = Get-Tpm -ErrorAction Stop
} catch {
    Stop-Safely "TPM readiness could not be checked: $($_.Exception.Message)"
}
if (-not $tpm.TpmPresent -or -not $tpm.TpmReady) {
    Stop-Safely 'A present and ready TPM was not detected. Do not clear or reset TPM. Review firmware/vendor guidance first; no changes were made.'
}

$systemDrive = $env:SystemDrive
try {
    $volume = Get-BitLockerVolume -MountPoint $systemDrive -ErrorAction Stop
} catch {
    Stop-Safely "Could not inspect BitLocker state for $systemDrive`: $($_.Exception.Message)"
}
if ($volume.VolumeStatus -ne 'FullyDecrypted' -or $volume.ProtectionStatus -eq 'On') {
    Stop-Safely "System volume is not fully decrypted (state=$($volume.VolumeStatus), protection=$($volume.ProtectionStatus)). Review its current state before proceeding."
}

if (-not [IO.Path]::IsPathRooted($RecoveryKeyPath)) {
    Stop-Safely 'Recovery key path must be an absolute path on a separate, available volume.'
}
try {
    $fullKeyPath = [IO.Path]::GetFullPath($RecoveryKeyPath)
    $keyParent = Split-Path -Parent $fullKeyPath
    $keyRootPath = [IO.Path]::GetPathRoot($fullKeyPath)
    $keyRoot = $keyRootPath.TrimEnd('\')
    $systemRoot = $systemDrive.TrimEnd('\')
} catch {
    Stop-Safely "Recovery key path is invalid: $($_.Exception.Message)"
}
if ($keyRoot -notmatch '^[A-Za-z]:$') {
    Stop-Safely 'Choose an absolute path on a separate local drive volume; UNC/network and relative paths are not accepted.'
}
if ($keyRoot -ieq $systemRoot) {
    Stop-Safely 'The recovery key must not be saved on the encrypted Windows system drive.'
}
if (-not (Test-Path -LiteralPath $keyParent -PathType Container)) {
    Stop-Safely "Recovery key directory does not exist or its volume is not mounted: $keyParent"
}
$currentParent = $keyParent
while ($currentParent -and ([IO.Path]::GetFullPath($currentParent) -ine [IO.Path]::GetFullPath($keyRootPath))) {
    try {
        $parentItem = Get-Item -LiteralPath $currentParent -Force -ErrorAction Stop
    } catch {
        Stop-Safely "Could not verify recovery-key directory component '$currentParent': $($_.Exception.Message)"
    }
    if (($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Safely "Recovery-key directory contains a junction/symbolic link; choose a direct directory on the separate drive: $currentParent"
    }
    $nextParent = Split-Path -Parent $currentParent
    if (-not $nextParent -or $nextParent -ieq $currentParent) { break }
    $currentParent = $nextParent
}
if (Test-Path -LiteralPath $fullKeyPath) {
    Stop-Safely "Refusing to overwrite an existing recovery-key file: $fullKeyPath"
}
$writeTestPath = Join-Path $keyParent ('.tripwire-key-write-test-' + [guid]::NewGuid().ToString('N') + '.tmp')
try {
    [IO.File]::WriteAllText($writeTestPath, 'TripWire recovery-path write test')
    Remove-Item -LiteralPath $writeTestPath -Force
} catch {
    Remove-Item -LiteralPath $writeTestPath -Force -ErrorAction SilentlyContinue
    Stop-Safely "Recovery-key destination is not writable: $($_.Exception.Message)"
}

# A laptop that runs out of battery mid-way is safe (BitLocker carries on at the
# next start), but starting on mains power avoids that pause altogether.
try {
    $battery = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop)
    # BatteryStatus 1 means the battery is discharging, so the charger is not connected.
    if (@($battery | Where-Object { $_.BatteryStatus -eq 1 }).Count -gt 0) {
        Stop-Safely 'Plug the laptop into its charger first, then run this again. No changes were made.'
    }
} catch { }

$secureBoot = 'unknown'
try { $secureBoot = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }
Write-Host "`nPre-flight passed: edition=$editionId; TPM present/ready=$($tpm.TpmPresent)/$($tpm.TpmReady); system drive=$systemDrive; Secure Boot=$secureBoot."
Write-Host 'Recovery key file will be plaintext unless the selected volume provides its own encryption.' -ForegroundColor Yellow
Write-Host 'Keep a second copy somewhere secure and off this laptop. Do not store the only copy with the encrypted device.' -ForegroundColor Yellow
$backupConfirm = Read-Host 'Type STORE KEY OFF-DEVICE to acknowledge the recovery-key plan'
if ($backupConfirm -cne 'STORE KEY OFF-DEVICE') { Stop-Safely 'Recovery-key acknowledgement did not match; no changes were made.' }
$enableConfirm = Read-Host "Type ENABLE BITLOCKER to create a recovery protector and start full-volume encryption of $systemDrive"
if ($enableConfirm -cne 'ENABLE BITLOCKER') { Stop-Safely 'Final confirmation did not match; no changes were made.' }

$recoveryPassword = $null
$recoveryProtectorId = $null
try {
    $protectorResult = Add-BitLockerKeyProtector -MountPoint $systemDrive -RecoveryPasswordProtector -ErrorAction Stop
    $recoveryProtector = @($protectorResult.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | Select-Object -Last 1)
    if ($recoveryProtector.Count -gt 0) {
        $recoveryPassword = [string]$recoveryProtector[0].RecoveryPassword
        $recoveryProtectorId = [string]$recoveryProtector[0].KeyProtectorId
    }
    if ([string]::IsNullOrWhiteSpace($recoveryPassword)) {
        $updated = Get-BitLockerVolume -MountPoint $systemDrive -ErrorAction Stop
        $recoveryProtector = @($updated.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | Select-Object -Last 1)
        if ($recoveryProtector.Count -gt 0) {
            $recoveryPassword = [string]$recoveryProtector[0].RecoveryPassword
            $recoveryProtectorId = [string]$recoveryProtector[0].KeyProtectorId
        }
    }
    if ([string]::IsNullOrWhiteSpace($recoveryPassword)) { throw 'Windows did not return the generated recovery password.' }
} catch {
    $cleanupMessage = 'A newly created protector may remain; inspect BitLocker protectors before any further changes.'
    if ($recoveryProtectorId) {
        try {
            Remove-BitLockerKeyProtector -MountPoint $systemDrive -KeyProtectorId $recoveryProtectorId -ErrorAction Stop | Out-Null
            $cleanupMessage = 'The identified new protector was removed.'
        } catch { $cleanupMessage = 'The new protector may remain; inspect BitLocker protectors before any further changes.' }
    }
    Stop-Safely "Could not create/read the recovery-password protector: $($_.Exception.Message). Encryption was not started. $cleanupMessage"
}

$keyText = @"
TripWire OS - BitLocker recovery information
Created: $(Get-Date -Format o)
Computer: $env:COMPUTERNAME
System volume: $systemDrive
Recovery protector ID: $recoveryProtectorId
Recovery password: $recoveryPassword

Sensitive: keep this file separate from the encrypted laptop and restrict access.
"@
$keyStream = $null
$keyFileCreated = $false
try {
    $utf8 = [System.Text.UTF8Encoding]::new($true)
    $keyBytes = $utf8.GetBytes($keyText)
    $keyStream = [IO.File]::Open($fullKeyPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $keyFileCreated = $true
    $keyStream.Write($keyBytes, 0, $keyBytes.Length)
    $keyStream.Flush($true)
    $keyStream.Dispose()
    $keyStream = $null
    $savedText = [IO.File]::ReadAllText($fullKeyPath)
    if ($savedText -notmatch [regex]::Escape($recoveryPassword)) { throw 'Recovery key read-back did not match.' }
} catch {
    if ($keyStream) { try { $keyStream.Dispose() } catch { } }
    $removeMessage = 'The recovery protector may remain; inspect BitLocker protectors before any further changes.'
    if ($recoveryProtectorId) {
        try {
            Remove-BitLockerKeyProtector -MountPoint $systemDrive -KeyProtectorId $recoveryProtectorId -ErrorAction Stop | Out-Null
            $removeMessage = 'The newly created recovery protector was removed because its key could not be saved/verified.'
        } catch { }
    }
    if ($keyFileCreated) { Remove-Item -LiteralPath $fullKeyPath -Force -ErrorAction SilentlyContinue }
    Stop-Safely "Recovery key could not be saved/verified at '$fullKeyPath'. Encryption was not started. $removeMessage"
}

# Best-effort file ACL hardening. Removable exFAT/FAT filesystems may not support ACLs.
try {
    $acl = Get-Acl -LiteralPath $fullKeyPath
    $acl.SetAccessRuleProtection($true, $false)
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($currentUser, [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)
    $acl.SetAccessRule($rule)
    Set-Acl -LiteralPath $fullKeyPath -AclObject $acl -ErrorAction Stop
} catch {
    Write-Warning 'This filesystem did not accept a private file ACL. Protect the recovery-key volume physically or with its own encryption.'
}

Write-Host "`nBITLOCKER RECOVERY PASSWORD (saved to $fullKeyPath):" -ForegroundColor Yellow
Write-Host $recoveryPassword -ForegroundColor Yellow
Write-Host 'Copy it to a second secure location before continuing.' -ForegroundColor Yellow
# Make sure a person has actually seen the key before the drive is encrypted.
$firstGroup = $recoveryPassword.Split('-')[0]
$matched = $false
for ($try = 1; $try -le 3 -and -not $matched; $try++) {
    $typed = Read-Host 'Type the first 6 digits of the recovery key shown above to continue'
    $matched = ($typed.Trim() -eq $firstGroup)
    if (-not $matched) { Write-Host 'Those digits do not match. Look at the key again.' -ForegroundColor Yellow }
}
if (-not $matched) {
    try { Remove-BitLockerKeyProtector -MountPoint $systemDrive -KeyProtectorId $recoveryProtectorId -ErrorAction Stop | Out-Null } catch { }
    Stop-Safely "The digits did not match the recovery key. Encryption was not started and the unused key was removed. You can delete $fullKeyPath."
}

$journalId = Add-TripWireJournalEntry -Kind 'bitlocker_os' -Description "BitLocker encryption of the Windows drive ($systemDrive)" -Data @{ mount = $systemDrive }

try {
    # A recovery-password protector is already present and saved. The TPM protector
    # gates normal boot; no TPM clear, firmware change, or hardware-test bypass occurs.
    Enable-BitLocker -MountPoint $systemDrive -EncryptionMethod XtsAes256 -TpmProtector -ErrorAction Stop | Out-Null
    Set-TripWireJournalEntryStatus -Id $journalId -Status 'active'
    $after = Get-BitLockerVolume -MountPoint $systemDrive -ErrorAction Stop
    Write-Host "`nBitLocker enablement requested. Volume state=$($after.VolumeStatus); protection=$($after.ProtectionStatus); encryption=$($after.EncryptionPercentage)%" -ForegroundColor Green
    Write-Host 'Keep the device powered and verify completion and recovery-key access in Windows before changing firmware boot settings.'
} catch {
    $state = $null
    try { $state = [string](Get-BitLockerVolume -MountPoint $systemDrive).VolumeStatus } catch { }
    if ($state -eq 'FullyDecrypted') { Set-TripWireJournalEntryStatus -Id $journalId -Status 'not_applied' -Note $_.Exception.Message }
    else { Set-TripWireJournalEntryStatus -Id $journalId -Status 'active' -Note $_.Exception.Message }
    Write-Host "`nEncryption did not start or could not be verified: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "The recovery protector/key file remain at: $fullKeyPath" -ForegroundColor Yellow
    Read-Host 'Press Enter to close this window' | Out-Null
    exit 3
}
