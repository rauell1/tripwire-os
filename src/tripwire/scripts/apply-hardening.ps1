[CmdletBinding()]
param(
    # LockoutPolicy: lock an account for 15 minutes after 10 wrong passwords.
    # IdleLock: lock the screen after 5 minutes without use.
    [Parameter(Mandatory = $true)][ValidateSet('LockoutPolicy', 'IdleLock')][string]$Action,
    [switch]$Confirmed
)

# TripWire OS - small Windows protection settings, each recorded first so that
# TripWire > Settings > Undo changes puts back exactly what was there before.
# Neither setting touches files, drives, BIOS or firmware.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TripWire-Journal.ps1')

function Close-Window { param([int]$Code) if (-not $Confirmed) { Read-Host 'Press Enter to close this window' | Out-Null }; exit $Code }

if (-not (Test-TripWireAdministrator)) {
    Write-Host 'Administrator rights are needed. Nothing was changed.' -ForegroundColor Red
    Close-Window 2
}

switch ($Action) {
    'LockoutPolicy' {
        Write-Host 'Account lockout: after 10 wrong passwords in a row, Windows refuses further tries for 15 minutes.' -ForegroundColor Cyan
        Write-Host 'This stops someone guessing your password. You can always sign in again after 15 minutes,'
        Write-Host 'and it never locks you out for good. It applies to local accounts on this PC.'
        $before = Get-TripWireLockoutPolicy
        Write-Host "Current setting: threshold $($before.threshold), duration $($before.duration) min, window $($before.window) min"
        if ($before.threshold -gt 0 -and $before.threshold -le 10) {
            Write-Host 'Account lockout is already on. Nothing to change.' -ForegroundColor Green
            Close-Window 0
        }
        if (-not $Confirmed) {
            if ((Read-Host 'Type LOCKOUT to turn it on') -cne 'LOCKOUT') { Write-Host 'Cancelled. Nothing was changed.'; Close-Window 1 }
        }
        $new = [pscustomobject]@{ threshold = 10; duration = 15; window = 15 }
        $id = Add-TripWireJournalEntry -Kind 'lockout_policy' -Description 'Account lockout after 10 wrong passwords' -Data @{
            original = @{ threshold = [int]$before.threshold; duration = [int]$before.duration; window = [int]$before.window }
            new = @{ threshold = $new.threshold; duration = $new.duration; window = $new.window }
        }
        if (Set-TripWireLockoutPolicy -Threshold $new.threshold -Duration $new.duration -Window $new.window) {
            Set-TripWireJournalEntryStatus -Id $id -Status 'active'
            Write-Host 'Account lockout is on.' -ForegroundColor Green
            Close-Window 0
        }
        Set-TripWireJournalEntryStatus -Id $id -Status 'not_applied' -Note 'net accounts failed'
        Write-Host 'Windows did not accept the setting. Nothing was changed.' -ForegroundColor Red
        Close-Window 3
    }
    'IdleLock' {
        Write-Host 'Idle lock: Windows locks the screen after 5 minutes without keyboard or mouse use.' -ForegroundColor Cyan
        Write-Host 'Nothing is closed or lost; you sign in again to carry on.'
        $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $before = Get-TripWireRegistryValue -Path $path -Name 'InactivityTimeoutSecs'
        if ($before.existed -and $before.value -gt 0 -and $before.value -le 300) {
            Write-Host 'Idle lock is already on. Nothing to change.' -ForegroundColor Green
            Close-Window 0
        }
        if (-not $Confirmed) {
            if ((Read-Host 'Type IDLE LOCK to turn it on') -cne 'IDLE LOCK') { Write-Host 'Cancelled. Nothing was changed.'; Close-Window 1 }
        }
        try {
            Set-TripWireRegistryValue -Path $path -Name 'InactivityTimeoutSecs' -Value 300 -Description 'Lock the screen after 5 minutes idle' | Out-Null
            Write-Host 'Idle lock is on. It takes effect after the next restart.' -ForegroundColor Green
            Close-Window 0
        } catch {
            Write-Host "Could not set idle lock: $($_.Exception.Message)" -ForegroundColor Red
            Close-Window 3
        }
    }
}
