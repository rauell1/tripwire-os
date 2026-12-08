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
Read-Host 'Press Enter to close' | Out-Null
