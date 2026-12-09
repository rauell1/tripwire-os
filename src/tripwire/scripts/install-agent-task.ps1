[CmdletBinding()]
param(
    [string]$PythonPath,
    [string]$ExecutablePath,
    [string]$ConfigPath
)

$ErrorActionPreference = 'Stop'
$taskName = 'TripWireAgent'
if (-not $ConfigPath) { $ConfigPath = Join-Path $env:APPDATA 'TripWire\config.json' }

Write-Host 'TripWire OS installs a current-user interactive logon task so session-bound camera permissions remain available.' -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    Write-Host "Config not found at $ConfigPath. Run 'tripwire init' first." -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 2
}
if ($ExecutablePath) {
    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
        Write-Host "TripWire executable not found: $ExecutablePath" -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
        exit 2
    }
    $targetExe = (Resolve-Path -LiteralPath $ExecutablePath).Path
    $arguments = "agent --config `"$ConfigPath`""
} else {
    if ($PythonPath) {
        if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) {
            Write-Host "Python interpreter not found: $PythonPath" -ForegroundColor Red
            Read-Host 'Press Enter to close' | Out-Null
            exit 2
        }
        $pythonExe = (Resolve-Path -LiteralPath $PythonPath).Path
    } else {
        $python = Get-Command 'python.exe' -ErrorAction SilentlyContinue
        if (-not $python) { $python = Get-Command 'python' -ErrorAction SilentlyContinue }
        if (-not $python) {
            Write-Host 'Python was not found on PATH. Activate/install the Python environment and try again.' -ForegroundColor Red
            Read-Host 'Press Enter to close' | Out-Null
            exit 2
        }
        $pythonExe = $python.Source
    }
    & $pythonExe -m tripwire --help *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "The tripwire Python package is not available to '$pythonExe'. Install it with: python -m pip install -e ." -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
        exit 2
    }
    $pythonwExe = Join-Path (Split-Path -Parent $pythonExe) 'pythonw.exe'
    if (Test-Path -LiteralPath $pythonwExe -PathType Leaf) {
        $targetExe = $pythonwExe
    } else {
        $targetExe = $pythonExe
    }
    $arguments = "-m tripwire agent --config `"$ConfigPath`""
}
$answer = Read-Host "Type INSTALL TASK to register '$taskName' for the current interactive user"
if ($answer -cne 'INSTALL TASK') {
    Write-Host 'Cancelled; no task was changed.'
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}
$action = New-ScheduledTaskAction -Execute $targetExe -Argument $arguments -WorkingDirectory $env:USERPROFILE
$account = "$env:USERDOMAIN\$env:USERNAME"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'TripWire OS user-session intrusion monitoring agent' -Force | Out-Null
Write-Host "Registered '$taskName' for $account using $targetExe. Verify with: Get-ScheduledTask -TaskName $taskName" -ForegroundColor Green

# The task runs with standard (limited) rights. Windows only lets
# Administrators and members of the built-in 'Event Log Readers' group
# (SID S-1-5-32-573, the name is localized) read the Security log, so
# without that membership wrong-password detection cannot work.
$canReadSecurity = $true
try {
    Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null
} catch {
    if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') { $canReadSecurity = $false }
}

Write-Host ''
if ($canReadSecurity) {
    Write-Host 'This account can already read the Windows Security log.' -ForegroundColor Green
    Write-Host 'Optional: Screen Locked events need the "Other Logon/Logoff Events" audit policy, which Windows leaves off by default.'
    $auditAnswer = Read-Host 'Type ENABLE AUDIT to turn it on (administrator prompt), or press Enter to skip'
    $doGroup = $false
    $doAudit = ($auditAnswer -ceq 'ENABLE AUDIT')
} else {
    Write-Host 'This account cannot read the Windows Security log, so wrong-password detection will NOT work yet.' -ForegroundColor Yellow
    Write-Host "TripWire can add $account to the built-in 'Event Log Readers' group and make sure logon auditing is on."
    Write-Host 'This needs one administrator prompt. It does not give TripWire any other administrator rights.'
    $groupAnswer = Read-Host 'Type ALLOW EVENT LOG to do this now, or press Enter to skip'
    $doGroup = ($groupAnswer -ceq 'ALLOW EVENT LOG')
    $doAudit = $doGroup
}

if ($doGroup -or $doAudit) {
    $quotedAccount = $account.Replace("'", "''")
    $journalHelpers = (Join-Path $PSScriptRoot 'TripWire-Journal.ps1').Replace("'", "''")
    $memberSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    # Every change made below is recorded first in the TripWire change journal,
    # so TripWire > Settings > Undo changes can put it back.
    $elevated = @"
`$ErrorActionPreference = 'Continue'
. '$journalHelpers'
if (`$$doGroup) {
    `$id = Add-TripWireJournalEntry -Kind 'group_member' -Description 'Allow $quotedAccount to read the Windows Security log (Event Log Readers)' -Data @{ group_sid = 'S-1-5-32-573'; member_sid = '$memberSid' }
    try {
        Add-LocalGroupMember -SID 'S-1-5-32-573' -Member '$memberSid' -ErrorAction Stop
        Set-TripWireJournalEntryStatus -Id `$id -Status 'active'
        Write-Host 'Added $quotedAccount to Event Log Readers.' -ForegroundColor Green
    } catch {
        if (`$_.FullyQualifiedErrorId -like '*MemberExists*') {
            # It was already there before TripWire, so restore must leave it alone.
            Set-TripWireJournalEntryStatus -Id `$id -Status 'not_applied' -Note 'Already a member before TripWire.'
            Write-Host 'Already a member of Event Log Readers.' -ForegroundColor Green
        } else {
            Set-TripWireJournalEntryStatus -Id `$id -Status 'not_applied' -Note `$_.Exception.Message
            Write-Host ('Could not add group membership: ' + `$_.Exception.Message) -ForegroundColor Red
        }
    }
}
if (`$$doAudit) {
    # Logon (4624/4625) and Other Logon/Logoff Events (4800/4801), by GUID so it works in every language.
    foreach (`$guid in @('{0CCE9215-69AE-11D9-BED3-505054503030}', '{0CCE921C-69AE-11D9-BED3-505054503030}')) {
        `$before = Get-TripWireAuditSetting -Guid `$guid
        if (`$null -eq `$before) { Write-Host "Could not read audit setting `$guid; left unchanged." -ForegroundColor Yellow; continue }
        if (`$before -eq 3) { continue }
        `$id = Add-TripWireJournalEntry -Kind 'audit_policy' -Description 'Windows sign-in auditing' -Data @{ guid = `$guid; original_setting = [int]`$before; new_setting = 3 }
        if (Set-TripWireAuditSetting -Guid `$guid -Setting 3) { Set-TripWireJournalEntryStatus -Id `$id -Status 'active' }
        else { Set-TripWireJournalEntryStatus -Id `$id -Status 'not_applied' -Note 'auditpol failed' }
    }
    Write-Host 'Sign-in auditing is on.' -ForegroundColor Green
}
Read-Host 'Press Enter to close this administrator window' | Out-Null
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($elevated))
    try {
        Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -Wait -ArgumentList @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
        if ($doGroup) {
            Write-Host 'Sign out of Windows and back in so the new group membership applies to the agent.' -ForegroundColor Cyan
        }
    } catch {
        Write-Host "The administrator step was cancelled or failed: $($_.Exception.Message)" -ForegroundColor Red
    }
} elseif (-not $canReadSecurity) {
    Write-Host 'Skipped. USB monitoring still works; the agent log will keep reporting that the Security log is not readable.' -ForegroundColor Yellow
}
Read-Host 'Press Enter to close' | Out-Null
