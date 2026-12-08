$ErrorActionPreference = 'Stop'
$taskName = 'TripWireAgent'
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host "No '$taskName' task is registered for this account."
    exit 0
}
Write-Host 'This removes only the TripWire scheduled task; it does not delete logs or evidence.' -ForegroundColor Yellow
$answer = Read-Host "Type REMOVE TASK to unregister '$taskName'"
if ($answer -cne 'REMOVE TASK') {
    Write-Host 'Cancelled; no task was changed.'
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
Write-Host "Removed '$taskName'." -ForegroundColor Green
Read-Host 'Press Enter to close' | Out-Null
