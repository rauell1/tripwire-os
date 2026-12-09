[CmdletBinding()]
param(
    # Undo only these journal entries (default: every change still in place).
    [string[]]$Ids,
    # Also turn BitLocker off on the Windows drive if TripWire turned it on.
    # Windows decrypts in the background; files are kept and the PC stays usable.
    [switch]$TurnOffBitLocker,
    # Also remove BitLocker from the USB vault drive if TripWire encrypted it.
    [switch]$DecryptVault,
    # Also remove the TripWireAgent sign-in task.
    [switch]$RemoveTask,
    # Skip the typed confirmation (the TripWire app already asked).
    [switch]$Confirmed,
    # Do not wait for Enter at the end (used by the app and the tests).
    [switch]$NonInteractive,
    # Show what would happen without changing anything.
    [switch]$DryRun,
    # Write the outcome of each step here as JSON, for the app to show.
    [string]$ResultPath,
    # Use another journal file (tests only).
    [string]$JournalPath
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TripWire-Journal.ps1')

$results = New-Object System.Collections.Generic.List[object]

function Write-Outcome {
    param($Entry, [string]$Outcome, [string]$Message)
    $results.Add([pscustomobject]@{
        id = if ($Entry) { [string]$Entry.id } else { '' }
        kind = if ($Entry) { [string]$Entry.kind } else { 'task' }
        description = if ($Entry) { [string]$Entry.description } else { 'TripWireAgent sign-in task' }
        outcome = $Outcome
        message = $Message
    })
    $color = switch ($Outcome) { 'undone' { 'Green' } 'kept' { 'Cyan' } 'skipped' { 'Yellow' } 'failed' { 'Red' } default { 'Gray' } }
    $label = if ($Entry) { $Entry.description } else { 'TripWireAgent sign-in task' }
    Write-Host ("  [{0}] {1}: {2}" -f $Outcome.ToUpper(), $label, $Message) -ForegroundColor $color
}

function Finish {
    param([int]$Code)
    if ($ResultPath) {
        try {
            # A plain ordered hashtable: Windows PowerShell 5.1 can fail with
            # "Argument types do not match" when casting one that holds an array.
            $payload = [ordered]@{}
            $payload['finished'] = (Get-Date).ToUniversalTime().ToString('o')
            $payload['dry_run'] = [bool]$DryRun
            $payload['results'] = [object[]]$results.ToArray()
            $json = [string](ConvertTo-Json -InputObject $payload -Depth 6)
            [IO.File]::WriteAllText($ResultPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        } catch { Write-Host "Could not write the result file: $($_.Exception.Message)" -ForegroundColor Red }
    }
    if (-not $NonInteractive) { Read-Host "`nPress Enter to close this window" | Out-Null }
    exit $Code
}

function Get-OsProtectors {
    param([string]$Mount)
    $volume = Get-BitLockerVolume -MountPoint $Mount -ErrorAction Stop
    @($volume.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
}

function Undo-RegistryValue {
    param($Entry)
    $data = $Entry.data
    $now = Get-TripWireRegistryValue -Path $data.path -Name $data.name
    if (-not $now.existed -or $now.value -ne [long]$data.new_value) {
        return @('skipped', 'It was changed after TripWire set it, so it was left as it is now.')
    }
    if ($DryRun) { return @('undone', 'Would be put back.') }
    if ($data.existed) {
        New-ItemProperty -LiteralPath $data.path -Name $data.name -PropertyType DWord -Value ([int]$data.original_value) -Force | Out-Null
        return @('undone', "Put back to $($data.original_value).")
    }
    Remove-ItemProperty -LiteralPath $data.path -Name $data.name -ErrorAction Stop
    @('undone', 'Removed; Windows uses its default again.')
}

function Undo-LockoutPolicy {
    param($Entry)
    $data = $Entry.data
    $now = Get-TripWireLockoutPolicy
    if ($now.threshold -ne [int]$data.new.threshold) {
        return @('skipped', 'The lockout setting was changed after TripWire set it, so it was left as it is now.')
    }
    if ($DryRun) { return @('undone', 'Would be put back.') }
    if (-not (Set-TripWireLockoutPolicy -Threshold ([int]$data.original.threshold) -Duration ([int]$data.original.duration) -Window ([int]$data.original.window))) {
        return @('failed', 'Windows did not accept the original lockout setting.')
    }
    $threshold = [int]$data.original.threshold
    @('undone', $(if ($threshold -eq 0) { 'Put back: accounts are never locked after wrong passwords.' } else { "Put back to $threshold attempts." }))
}

function Undo-AuditPolicy {
    param($Entry)
    $data = $Entry.data
    $now = Get-TripWireAuditSetting -Guid $data.guid
    if ($null -eq $now) { return @('failed', 'The audit setting could not be read.') }
    if ($now -ne [int]$data.new_setting) { return @('skipped', 'It was changed after TripWire set it, so it was left as it is now.') }
    if ($DryRun) { return @('undone', 'Would be put back.') }
    if (-not (Set-TripWireAuditSetting -Guid $data.guid -Setting ([int]$data.original_setting))) { return @('failed', 'auditpol did not accept the original setting.') }
    @('undone', 'Put back.')
}

function Undo-GroupMember {
    param($Entry)
    $data = $Entry.data
    $members = @(Get-LocalGroupMember -SID $data.group_sid -ErrorAction Stop | ForEach-Object { [string]$_.SID.Value })
    if ($members -notcontains [string]$data.member_sid) { return @('skipped', 'The account is no longer in the group.') }
    if ($DryRun) { return @('undone', 'Would be removed from the group.') }
    Remove-LocalGroupMember -SID $data.group_sid -Member $data.member_sid -ErrorAction Stop
    @('undone', 'Removed from the Event Log Readers group (takes effect at the next sign-in).')
}

function Undo-BitLockerPin {
    # Goes back from "TPM and PIN" to "TPM only": Windows starts without asking
    # for the PIN again. The 48-digit recovery password is never removed, so the
    # drive can always be unlocked whatever happens in between.
    param($Entry)
    $mount = [string]$Entry.data.mount
    $types = Get-OsProtectors -Mount $mount
    if ($types -notcontains 'TpmPin') { return @('skipped', 'No startup PIN is set any more.') }
    if ($types -notcontains 'RecoveryPassword') { return @('failed', 'Stopped: the drive has no recovery password, so the PIN was left in place. Add one with: manage-bde -protectors -add C: -recoverypassword') }
    if ($DryRun) { return @('undone', 'The startup PIN would be removed.') }
    try {
        Add-BitLockerKeyProtector -MountPoint $mount -TpmProtector -ErrorAction Stop | Out-Null
    } catch {
        # Some Windows versions only allow one TPM-based protector. Remove the
        # PIN protector first; the recovery password keeps the drive unlockable.
        $pin = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'TpmPin' })
        foreach ($protector in $pin) { Remove-BitLockerKeyProtector -MountPoint $mount -KeyProtectorId $protector.KeyProtectorId -ErrorAction Stop | Out-Null }
        try {
            Add-BitLockerKeyProtector -MountPoint $mount -TpmProtector -ErrorAction Stop | Out-Null
        } catch {
            return @('failed', "The PIN was removed but Windows did not add the TPM protector: $($_.Exception.Message). Windows will ask for the 48-digit recovery key at the next start. To fix it now run: manage-bde -protectors -add $mount -tpm")
        }
    }
    $types = Get-OsProtectors -Mount $mount
    if ($types -contains 'TpmPin' -and $types -contains 'Tpm') {
        $pin = @((Get-BitLockerVolume -MountPoint $mount).KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'TpmPin' })
        foreach ($protector in $pin) { Remove-BitLockerKeyProtector -MountPoint $mount -KeyProtectorId $protector.KeyProtectorId -ErrorAction Stop | Out-Null }
        $types = Get-OsProtectors -Mount $mount
    }
    if ($types -contains 'Tpm' -and $types -notcontains 'TpmPin' -and $types -contains 'RecoveryPassword') {
        return @('undone', 'The startup PIN was removed. Windows starts without it from now on.')
    }
    @('failed', "Unexpected protectors after the change: $($types -join ', '). The recovery password is still in place.")
}

function Undo-BitLockerOs {
    param($Entry)
    $mount = [string]$Entry.data.mount
    if (-not $TurnOffBitLocker) { return @('kept', 'Disk encryption stays on (recommended). It does not ask for anything at startup without a PIN.') }
    $volume = Get-BitLockerVolume -MountPoint $mount -ErrorAction Stop
    if ([string]$volume.VolumeStatus -eq 'FullyDecrypted') { return @('skipped', 'BitLocker is already off.') }
    if ($DryRun) { return @('undone', 'BitLocker would be turned off.') }
    try {
        Disable-BitLocker -MountPoint $mount -ErrorAction Stop | Out-Null
    } catch {
        # Windows refuses while it stores keys that open other drives (such as
        # the USB vault) automatically. Clearing them only means those drives
        # ask for their own password when plugged in; no data is touched.
        Clear-BitLockerAutoUnlock -ErrorAction Stop | Out-Null
        Disable-BitLocker -MountPoint $mount -ErrorAction Stop | Out-Null
    }
    @('undone', 'BitLocker is turning off. Windows decrypts in the background; your files stay and you can keep using the PC.')
}

function Find-VaultVolume {
    param([string]$VolumeId)
    $volume = Get-CimInstance -ClassName Win32_Volume -ErrorAction SilentlyContinue | Where-Object { $_.DeviceID -eq $VolumeId } | Select-Object -First 1
    if ($volume -and $volume.DriveLetter) { return [string]$volume.DriveLetter }
    $null
}

function Undo-BitLockerVault {
    param($Entry)
    if (-not $DecryptVault) { return @('kept', 'The USB vault drive stays encrypted.') }
    $letter = Find-VaultVolume -VolumeId ([string]$Entry.data.volume_id)
    if (-not $letter) { return @('skipped', 'The vault drive is not plugged in. Plug it in and run Restore again to decrypt it.') }
    $volume = Get-BitLockerVolume -MountPoint $letter -ErrorAction Stop
    if ([string]$volume.VolumeStatus -eq 'FullyDecrypted') { return @('skipped', 'The vault drive is not encrypted any more.') }
    if ([string]$volume.LockStatus -eq 'Locked') {
        if ($NonInteractive) { return @('skipped', "Drive $letter is locked. Unlock it in File Explorer and run Restore again.") }
        $password = Read-Host "Type the password of the USB vault drive $letter to unlock it" -AsSecureString
        Unlock-BitLocker -MountPoint $letter -Password $password -ErrorAction Stop | Out-Null
    }
    if ($DryRun) { return @('undone', "Drive $letter would be decrypted.") }
    Disable-BitLocker -MountPoint $letter -ErrorAction Stop | Out-Null
    @('undone', "Drive $letter is being decrypted. Leave it plugged in until File Explorer no longer shows a lock.")
}

Write-Host 'TripWire OS - put this PC back the way it was' -ForegroundColor Cyan
Write-Host 'This only undoes settings TripWire changed. It never deletes files or touches the BIOS.'

if (-not $JournalPath -and -not (Test-TripWireAdministrator)) {
    Write-Host 'Administrator rights are needed. Right-click and choose "Run as administrator", or use TripWire-Restore.cmd.' -ForegroundColor Red
    Finish 2
}

try {
    $journal = Read-TripWireJournal -JournalPath $JournalPath
} catch {
    Write-Host "The change journal could not be read: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Nothing was changed.'
    Finish 3
}

# 'kept' entries (for example disk encryption left on) are offered again so a
# later run can still undo them. 'skipped' means someone changed the setting
# after TripWire did, so it is no longer TripWire's to undo.
$entries = @($journal.entries | Where-Object { $_.status -in @('active', 'pending', 'kept', 'undo_failed') })
if ($Ids) {
    # The app passes several ids as one comma-separated argument.
    $Ids = @($Ids | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $entries = @($entries | Where-Object { $Ids -contains $_.id })
}
[array]::Reverse($entries)  # newest first: a change is undone before the ones it depended on

if ($entries.Count -eq 0 -and -not $RemoveTask) {
    Write-Host "`nThere is nothing to undo: TripWire has not changed any Windows settings on this PC." -ForegroundColor Green
    Finish 0
}

Write-Host "`nThese changes will be undone:"
foreach ($entry in $entries) { Write-Host "  - $($entry.description)" }
if ($RemoveTask) { Write-Host '  - Remove the TripWireAgent sign-in task' }
if (-not $TurnOffBitLocker -and @($entries | Where-Object { $_.kind -eq 'bitlocker_os' }).Count -gt 0) {
    Write-Host '  (Disk encryption stays on. Run again with -TurnOffBitLocker to turn it off too.)' -ForegroundColor Gray
}
if (-not $Confirmed -and -not $DryRun) {
    $answer = Read-Host "`nType YES to continue"
    if ($answer -ne 'YES') { Write-Host 'Cancelled. Nothing was changed.'; Finish 1 }
}

$bitlockerFailed = $false
foreach ($entry in $entries) {
    try { $problem = Test-TripWireJournalEntry -Entry $entry } catch { $problem = "The entry could not be read: $($_.Exception.Message)" }
    if ($problem) {
        Write-Outcome $entry 'failed' "Refused: $problem"
        continue
    }
    if ($bitlockerFailed -and $entry.kind -eq 'registry_value' -and [string]$entry.data.path -like '*\FVE') {
        Write-Outcome $entry 'skipped' 'Left in place because the BitLocker step above did not finish.'
        continue
    }
    if ($entry.status -eq 'pending') {
        # A crash between recording and applying: undo only if it did happen.
        Write-Host "  (This change was recorded but may not have finished; checking.)" -ForegroundColor Gray
    }
    try {
        $outcome = switch ([string]$entry.kind) {
            'registry_value' { Undo-RegistryValue $entry }
            'lockout_policy' { Undo-LockoutPolicy $entry }
            'audit_policy' { Undo-AuditPolicy $entry }
            'group_member' { Undo-GroupMember $entry }
            'bitlocker_pin' { Undo-BitLockerPin $entry }
            'bitlocker_os' { Undo-BitLockerOs $entry }
            'bitlocker_vault' { Undo-BitLockerVault $entry }
        }
    } catch {
        $outcome = @('failed', $_.Exception.Message)
    }
    $status, $message = $outcome
    if ($status -eq 'failed' -and $entry.kind -like 'bitlocker*') { $bitlockerFailed = $true }
    Write-Outcome $entry $status $message
    if (-not $DryRun) {
        $journalStatus = switch ($status) { 'undone' { 'undone' } 'kept' { 'kept' } 'skipped' { 'skipped' } default { 'undo_failed' } }
        if ($status -eq 'skipped' -and $message -like '*not plugged in*') { $journalStatus = 'active' }
        if ($status -eq 'skipped' -and $message -like '*is locked*') { $journalStatus = 'active' }
        try { Set-TripWireJournalEntryStatus -Id $entry.id -Status $journalStatus -Note $message -JournalPath $JournalPath } catch { }
    }
}

if ($RemoveTask) {
    $task = Get-ScheduledTask -TaskName 'TripWireAgent' -ErrorAction SilentlyContinue
    if (-not $task) { Write-Outcome $null 'skipped' 'Not registered.' }
    elseif ($DryRun) { Write-Outcome $null 'undone' 'Would be removed.' }
    else {
        try {
            Stop-ScheduledTask -TaskName 'TripWireAgent' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'TripWireAgent' -Confirm:$false -ErrorAction Stop
            Write-Outcome $null 'undone' 'Removed.'
        } catch { Write-Outcome $null 'failed' $_.Exception.Message }
    }
}

$failed = @($results | Where-Object { $_.outcome -eq 'failed' }).Count
if ($failed -gt 0) {
    Write-Host "`n$failed step(s) did not finish. Nothing else was changed, and your files are untouched." -ForegroundColor Yellow
    Write-Host 'You can run Restore again at any time.'
    Finish 4
}
Write-Host "`nDone. Your PC is back the way it was before TripWire changed it." -ForegroundColor Green
Finish 0
