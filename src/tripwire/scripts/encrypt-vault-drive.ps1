[CmdletBinding()]
param(
    # Drive letter of the USB vault, for example E:
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]:$')][string]$MountPoint,
    # Where to save the drive's recovery key: any drive except the vault itself.
    [Parameter(Mandatory = $true)][string]$RecoveryKeyPath
)

# TripWire OS - encrypt the USB evidence vault with BitLocker To Go.
#
# After this, anyone who finds the USB drive needs its password to read the
# photos and logs on it. Your files on the drive are kept: Windows encrypts
# them in place, and if the drive is unplugged part way, it carries on next
# time. This PC unlocks the drive by itself, so TripWire keeps working.
# It never formats the drive. Restore can decrypt it again.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TripWire-Journal.ps1')

function Stop-Safely {
    param([string]$Message)
    Write-Host "`nStopped: $Message" -ForegroundColor Red
    Write-Host 'Nothing was changed.' -ForegroundColor Red
    Read-Host 'Press Enter to close this window' | Out-Null
    exit 2
}

Write-Host 'TripWire OS - encrypt the USB vault drive' -ForegroundColor Cyan
if (-not (Test-TripWireAdministrator)) { Stop-Safely 'Administrator rights are needed.' }
if (-not (Get-Command Enable-BitLocker -ErrorAction SilentlyContinue)) {
    Stop-Safely 'This edition of Windows cannot encrypt drives with BitLocker (Windows Pro, Education or Enterprise is needed).'
}
$MountPoint = $MountPoint.ToUpper()
if ($MountPoint -ieq $env:SystemDrive) { Stop-Safely 'That is the Windows drive, not a USB vault.' }

$cim = Get-CimInstance -ClassName Win32_Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -eq $MountPoint } | Select-Object -First 1
if (-not $cim) { Stop-Safely "Drive $MountPoint was not found. Is it plugged in?" }
if ([string]$cim.FileSystem -notin @('NTFS', 'exFAT', 'FAT32', 'FAT')) { Stop-Safely "Drive $MountPoint uses $($cim.FileSystem), which BitLocker cannot encrypt." }
if (-not (Test-Path -LiteralPath (Join-Path "$MountPoint\" 'TripWire_Vault') -PathType Container)) {
    Stop-Safely "Drive $MountPoint does not hold a TripWire_Vault folder. Set it up as the vault in TripWire first."
}
$volume = Get-BitLockerVolume -MountPoint $MountPoint
if ([string]$volume.VolumeStatus -ne 'FullyDecrypted') { Stop-Safely "Drive $MountPoint is already encrypted or encrypting ($($volume.VolumeStatus))." }

$full = [IO.Path]::GetFullPath($RecoveryKeyPath)
$keyRoot = [IO.Path]::GetPathRoot($full).TrimEnd('\')
if ($keyRoot -ieq $MountPoint) { Stop-Safely 'The recovery key must not be saved on the drive it unlocks.' }
if (-not (Test-Path -LiteralPath (Split-Path -Parent $full) -PathType Container)) { Stop-Safely "The folder for the recovery key does not exist: $(Split-Path -Parent $full)" }
if (Test-Path -LiteralPath $full) { Stop-Safely "A file already exists at $full." }

Write-Host ''
Write-Host "Drive: $MountPoint  $($cim.Label)  ($([math]::Round($cim.Capacity / 1GB, 1)) GB)"
Write-Host 'You will choose a password for the drive. This PC opens it automatically;'
Write-Host 'other computers ask for the password. Macs and Linux need extra software to open it.'
Write-Host 'Keep the drive plugged in until encryption finishes (it continues if it is unplugged by accident).' -ForegroundColor Yellow

function Read-Secret {
    param([string]$Prompt)
    $secure = Read-Host $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
$password = Read-Secret 'Choose a password for the drive (at least 8 characters)'
if ($password.Length -lt 8) { Stop-Safely 'The password must be at least 8 characters.' }
if ((Read-Secret 'Type the password again') -ne $password) { Stop-Safely 'The two passwords did not match.' }
$securePassword = ConvertTo-SecureString $password -AsPlainText -Force
$password = $null

$confirm = Read-Host "`nType ENCRYPT to encrypt drive $MountPoint"
if ($confirm -cne 'ENCRYPT') { Stop-Safely 'Cancelled.' }

# Recovery key first, saved and read back before anything is encrypted.
try {
    $recovery = Add-BitLockerKeyProtector -MountPoint $MountPoint -RecoveryPasswordProtector -ErrorAction Stop
    $protector = @($recovery.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | Select-Object -Last 1)
    $recoveryPassword = [string]$protector[0].RecoveryPassword
    if (-not $recoveryPassword) { throw 'Windows did not return the recovery key.' }
    $text = "TripWire OS - USB vault recovery key`r`nDrive: $MountPoint $($cim.Label)`r`nSaved: $(Get-Date -Format o)`r`nRecovery key: $recoveryPassword`r`n`r`nThis unlocks the USB vault if you forget its password.`r`n"
    [IO.File]::WriteAllText($full, $text, [Text.UTF8Encoding]::new($true))
    if ([IO.File]::ReadAllText($full) -notmatch [regex]::Escape($recoveryPassword)) { throw 'The saved recovery key could not be read back.' }
} catch {
    try {
        $added = @((Get-BitLockerVolume -MountPoint $MountPoint).KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' })
        foreach ($item in $added) { Remove-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $item.KeyProtectorId | Out-Null }
    } catch { }
    Stop-Safely "The recovery key could not be created and saved: $($_.Exception.Message)"
}
Write-Host "Recovery key saved to $full" -ForegroundColor Green

$id = Add-TripWireJournalEntry -Kind 'bitlocker_vault' -Description "BitLocker encryption of the USB vault drive ($($cim.Label))" -Data @{
    volume_id = [string]$cim.DeviceID; label = [string]$cim.Label
}
try {
    # Compatible AES (not XTS) so older Windows versions can open the drive too.
    # UsedSpaceOnly is quicker and still protects every file written later.
    Enable-BitLocker -MountPoint $MountPoint -EncryptionMethod Aes256 -UsedSpaceOnly -PasswordProtector -Password $securePassword -ErrorAction Stop | Out-Null
    Set-TripWireJournalEntryStatus -Id $id -Status 'active'
} catch {
    Set-TripWireJournalEntryStatus -Id $id -Status 'not_applied' -Note $_.Exception.Message
    Write-Host "Encryption did not start: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "The drive and its files are unchanged. The recovery key file at $full is no longer needed."
    Read-Host 'Press Enter to close' | Out-Null
    exit 3
}
try {
    Enable-BitLockerAutoUnlock -MountPoint $MountPoint -ErrorAction Stop | Out-Null
    Write-Host 'This PC will open the drive automatically.' -ForegroundColor Green
} catch {
    Write-Host 'This PC could not be set to open the drive by itself (BitLocker must be on for the Windows drive for that). Unlock it in File Explorer with its password after plugging it in.' -ForegroundColor Yellow
}
Write-Host "`nEncryption has started. Keep drive $MountPoint plugged in until File Explorer shows it as encrypted." -ForegroundColor Green
Write-Host 'To undo it later: TripWire > Settings > Undo changes (choose to decrypt the vault drive).'
Read-Host 'Press Enter to close this window' | Out-Null
