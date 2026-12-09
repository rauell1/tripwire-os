# TripWire OS change journal.
#
# Every Windows setting that TripWire changes is written here first, with the
# value it had before, so "Restore" can put the computer back the way it was.
# The journal lives in %ProgramData%\TripWire, where only administrators can
# change it: the restore runs as an administrator, so a journal that anyone
# could edit would let them change system settings. As a second guard, the
# restore only accepts the exact settings TripWire knows how to change
# (see Test-TripWireJournalEntry).
#
# This file is dot-sourced by the other TripWire scripts. It changes nothing
# on its own.

$script:TripWireJournalVersion = 1
$script:TripWireRegistryAllowList = @{
    'HKLM:\SOFTWARE\Policies\Microsoft\FVE' = @('UseAdvancedStartup', 'EnableBDEWithNoTPM', 'UseTPM', 'UseTPMPIN', 'UseTPMKey', 'UseTPMKeyPIN')
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' = @('InactivityTimeoutSecs')
}
# Used only by the automated tests; values there have no effect on Windows.
$script:TripWireTestRegistryRoot = 'HKCU:\Software\TripWireTest'
$script:TripWireAuditGuids = @('{0CCE9215-69AE-11D9-BED3-505054503030}', '{0CCE921C-69AE-11D9-BED3-505054503030}')
$script:TripWireEventLogReadersSid = 'S-1-5-32-573'

function Get-TripWireDataFolder {
    Join-Path $env:ProgramData 'TripWire'
}

function Get-TripWireJournalPath {
    param([string]$JournalPath)
    if ($JournalPath) { return $JournalPath }
    Join-Path (Get-TripWireDataFolder) 'system-changes.json'
}

function Initialize-TripWireDataFolder {
    # Creates %ProgramData%\TripWire so that only SYSTEM and Administrators can
    # write to it and everyone else can only read it.
    param([string]$Folder = (Get-TripWireDataFolder))
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    }
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $none = [System.Security.AccessControl.PropagationFlags]::None
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inherit, $none, $allow)))
        }
        $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users, 'ReadAndExecute', $inherit, $none, $allow)))
        Set-Acl -LiteralPath $Folder -AclObject $acl
    } catch {
        Write-Warning "Could not restrict access to $Folder`: $($_.Exception.Message)"
    }
    $Folder
}

function Read-TripWireJournal {
    param([string]$JournalPath)
    $path = Get-TripWireJournalPath -JournalPath $JournalPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return [pscustomobject]@{ version = $script:TripWireJournalVersion; computer = $env:COMPUTERNAME; entries = @() }
    }
    $text = [IO.File]::ReadAllText($path)
    $data = $text | ConvertFrom-Json
    if (-not $data.PSObject.Properties['entries'] -or $null -eq $data.entries) {
        $data | Add-Member -NotePropertyName entries -NotePropertyValue @() -Force
    }
    $data.entries = @($data.entries)
    $data
}

function Save-TripWireJournal {
    # Writes to a temporary file first and then swaps it in, so a power cut
    # never leaves a half-written journal.
    param([Parameter(Mandatory = $true)]$Journal, [string]$JournalPath)
    $path = Get-TripWireJournalPath -JournalPath $JournalPath
    $folder = Split-Path -Parent $path
    if (-not $JournalPath) { Initialize-TripWireDataFolder -Folder $folder | Out-Null }
    elseif (-not (Test-Path -LiteralPath $folder -PathType Container)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    $Journal.entries = @($Journal.entries)
    $json = $Journal | ConvertTo-Json -Depth 8
    $temp = "$path.tmp"
    [IO.File]::WriteAllText($temp, [string]$json, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        [IO.File]::Replace($temp, $path, [NullString]::Value)
    } else {
        [IO.File]::Move($temp, $path)
    }
}

function Add-TripWireJournalEntry {
    # Records a change. Call this BEFORE making the change, then call
    # Set-TripWireJournalEntryStatus with 'active' once it worked or
    # 'not_applied' if it did not, so a crash in between is still visible.
    param(
        [Parameter(Mandatory = $true)][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][hashtable]$Data,
        [string]$JournalPath
    )
    $journal = Read-TripWireJournal -JournalPath $JournalPath
    $entry = [pscustomobject]@{
        id = [guid]::NewGuid().ToString()
        kind = $Kind
        description = $Description
        created = (Get-Date).ToUniversalTime().ToString('o')
        by = "$env:USERDOMAIN\$env:USERNAME"
        data = [pscustomobject]$Data
        status = 'pending'
        note = ''
    }
    $journal.entries = @($journal.entries) + @($entry)
    Save-TripWireJournal -Journal $journal -JournalPath $JournalPath
    if (-not $JournalPath) { Install-TripWireRestoreTools }
    $entry.id
}

function Set-TripWireJournalEntryStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][ValidateSet('pending', 'active', 'not_applied', 'undone', 'kept', 'skipped', 'undo_failed')][string]$Status,
        [string]$Note = '',
        [string]$JournalPath
    )
    $journal = Read-TripWireJournal -JournalPath $JournalPath
    foreach ($entry in $journal.entries) {
        if ($entry.id -eq $Id) {
            $entry.status = $Status
            $entry.note = $Note
            if ($entry.PSObject.Properties['updated']) { $entry.updated = (Get-Date).ToUniversalTime().ToString('o') }
            else { $entry | Add-Member -NotePropertyName updated -NotePropertyValue (Get-Date).ToUniversalTime().ToString('o') }
        }
    }
    Save-TripWireJournal -Journal $journal -JournalPath $JournalPath
}

function Install-TripWireRestoreTools {
    # Keeps a copy of the restore tool next to the journal, so the computer can
    # be put back even if the TripWire app has been deleted:
    # double-click C:\ProgramData\TripWire\TripWire-Restore.cmd
    $folder = Initialize-TripWireDataFolder
    foreach ($name in @('TripWire-Journal.ps1', 'restore-windows.ps1', 'TripWire-Restore.cmd')) {
        $source = Join-Path $PSScriptRoot $name
        if (Test-Path -LiteralPath $source -PathType Leaf) {
            try { Copy-Item -LiteralPath $source -Destination (Join-Path $folder $name) -Force } catch { }
        }
    }
    $readme = @"
TripWire OS - how to undo its changes
=====================================

TripWire recorded every Windows setting it changed in system-changes.json.

To put them all back, double-click TripWire-Restore.cmd in this folder and
click Yes when Windows asks for permission. Your files are never touched.

If you set a BitLocker startup PIN and have forgotten it, choose the recovery
option at the PIN screen (press Esc) and type your 48-digit recovery key.
"@
    try { [IO.File]::WriteAllText((Join-Path $folder 'README.txt'), $readme, [Text.UTF8Encoding]::new($false)) } catch { }
}

function Test-TripWireJournalEntry {
    # Returns $null when the entry is one TripWire could have written, or a
    # reason why the restore must refuse it.
    param([Parameter(Mandatory = $true)]$Entry)
    $data = $Entry.data
    if ($null -eq $data) { return 'The entry has no data.' }
    switch ([string]$Entry.kind) {
        'registry_value' {
            $path = [string]$data.path
            $name = [string]$data.name
            $allowed = $false
            if ($script:TripWireRegistryAllowList.ContainsKey($path)) {
                $allowed = $script:TripWireRegistryAllowList[$path] -ccontains $name
            } elseif ($path -eq $script:TripWireTestRegistryRoot -and $name -match '^[A-Za-z]{1,40}$') {
                $allowed = $true
            }
            if (-not $allowed) { return "Registry value '$path\$name' is not one TripWire changes." }
            foreach ($field in @('new_value', 'original_value')) {
                $value = $data.$field
                if ($null -ne $value -and -not ($value -is [int] -or $value -is [long])) { return "Registry $field must be a whole number." }
                if ($null -ne $value -and ($value -lt 0 -or $value -gt 1000000)) { return "Registry $field is out of range." }
            }
            if ($data.existed -isnot [bool]) { return 'Registry entry does not say whether the value existed.' }
            return $null
        }
        'lockout_policy' {
            foreach ($part in @($data.original, $data.new)) {
                if ($null -eq $part) { return 'Lockout entry is incomplete.' }
                foreach ($field in @('threshold', 'duration', 'window')) {
                    $value = $part.$field
                    if (-not ($value -is [int] -or $value -is [long]) -or $value -lt 0 -or $value -gt 99999) { return "Lockout $field is out of range." }
                }
            }
            return $null
        }
        'audit_policy' {
            if ($script:TripWireAuditGuids -notcontains [string]$data.guid) { return 'Audit policy is not one TripWire changes.' }
            foreach ($field in @('original_setting', 'new_setting')) {
                $value = $data.$field
                if (-not ($value -is [int] -or $value -is [long]) -or $value -lt 0 -or $value -gt 3) { return "Audit $field is out of range." }
            }
            return $null
        }
        'group_member' {
            if ([string]$data.group_sid -ne $script:TripWireEventLogReadersSid) { return 'Group is not one TripWire changes.' }
            if ([string]$data.member_sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -and [string]$data.member_sid -notmatch '^S-1-12-1-\d+-\d+-\d+-\d+$') { return 'Group member is not a user account.' }
            return $null
        }
        'bitlocker_os' { if ([string]$data.mount -notmatch '^[A-Za-z]:$') { return 'Drive letter is invalid.' }; return $null }
        'bitlocker_pin' { if ([string]$data.mount -notmatch '^[A-Za-z]:$') { return 'Drive letter is invalid.' }; return $null }
        'bitlocker_vault' {
            if ([string]$data.volume_id -notmatch '^\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\$') { return 'Drive ID is invalid.' }
            return $null
        }
        default { return "Unknown kind of change '$($Entry.kind)'." }
    }
}

function Get-TripWireAuditSetting {
    # 0 = no auditing, 1 = success, 2 = failure, 3 = both. Read by GUID, so it
    # works in every Windows language.
    param([Parameter(Mandatory = $true)][string]$Guid)
    $csv = auditpol.exe /get /subcategory:$Guid /r 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $csv) { return $null }
    $rows = @($csv | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv)
    if ($rows.Count -lt 1) { return $null }
    $row = $rows[0]
    $value = $null
    foreach ($property in $row.PSObject.Properties) {
        # The 'Setting Value' column is the last one and holds a number.
        if ([string]$property.Value -match '^[0-3]$') { $value = [int]$property.Value }
    }
    $value
}

function Set-TripWireAuditSetting {
    param([Parameter(Mandatory = $true)][string]$Guid, [Parameter(Mandatory = $true)][int]$Setting)
    $success = if (($Setting -band 1) -ne 0) { 'enable' } else { 'disable' }
    $failure = if (($Setting -band 2) -ne 0) { 'enable' } else { 'disable' }
    auditpol.exe /set /subcategory:$Guid /success:$success /failure:$failure | Out-Null
    $LASTEXITCODE -eq 0
}

function Get-TripWireLockoutPolicy {
    # Read through ADSI, which does not depend on the Windows language.
    $computer = [ADSI]"WinNT://$env:COMPUTERNAME"
    [pscustomobject]@{
        threshold = [int]$computer.MaxBadPasswordsAllowed.Value
        duration = [int]([int64]$computer.AutoUnlockInterval.Value / 60)
        window = [int]([int64]$computer.LockoutObservationInterval.Value / 60)
    }
}

function Set-TripWireLockoutPolicy {
    param([Parameter(Mandatory = $true)][int]$Threshold, [int]$Duration = 0, [int]$Window = 0)
    # Order matters: Windows only accepts a duration and window while a threshold is set,
    # and requires the window to be no longer than the duration.
    net.exe accounts /lockoutthreshold:$Threshold | Out-Null
    if ($LASTEXITCODE -ne 0) { return $false }
    if ($Threshold -gt 0) {
        if ($Window -gt 0) { net.exe accounts /lockoutwindow:$Window | Out-Null }
        if ($Duration -gt 0) { net.exe accounts /lockoutduration:$Duration | Out-Null }
        if ($Window -gt 0) { net.exe accounts /lockoutwindow:$Window | Out-Null }
    }
    $true
}

function Get-TripWireRegistryValue {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]@{ existed = $false; value = $null } }
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item -or -not $item.PSObject.Properties[$Name]) { return [pscustomobject]@{ existed = $false; value = $null } }
    $raw = $item.$Name
    $number = $null
    if ($raw -is [int] -or $raw -is [long]) { $number = [long]$raw }
    [pscustomobject]@{ existed = $true; value = $number }
}

function Set-TripWireRegistryValue {
    # Records the current value in the journal, then sets a DWORD.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int]$Value,
        [Parameter(Mandatory = $true)][string]$Description,
        [string]$JournalPath
    )
    $before = Get-TripWireRegistryValue -Path $Path -Name $Name
    if ($before.existed -and $before.value -eq $Value) { return $null }  # already set; nothing to undo later
    $id = Add-TripWireJournalEntry -Kind 'registry_value' -Description $Description -JournalPath $JournalPath -Data @{
        path = $Path; name = $Name; existed = [bool]$before.existed; original_value = $before.value; new_value = $Value
    }
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
        Set-TripWireJournalEntryStatus -Id $id -Status 'active' -JournalPath $JournalPath
    } catch {
        Set-TripWireJournalEntryStatus -Id $id -Status 'not_applied' -Note $_.Exception.Message -JournalPath $JournalPath
        throw
    }
    $id
}

function Test-TripWireAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
