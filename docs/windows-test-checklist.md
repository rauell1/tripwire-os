# Windows manual test checklist

The automated tests run on Windows in CI, but some behaviour needs a real PC: the Security event log, the administrator prompt in the auto-start installer, and swapping the running exe during an update. Run this list once per release on a Windows 10 or 11 machine where you can sign in with a second account or lock the screen.

Use a standard (non-administrator) account unless a step says otherwise. Tick each box and note the TripWire version and Windows build at the top of your notes.

## 1. Install and first launch

- [ ] Download `TripWireOS-<tag>-windows-x64.exe` from the release page.
- [ ] In PowerShell, run `Get-FileHash .\TripWireOS-<tag>-windows-x64.exe -Algorithm SHA256` and check that the hash matches `SHA256SUMS.txt`.
- [ ] Run `gh attestation verify .\TripWireOS-<tag>-windows-x64.exe --repo rauell1/tripwire-os` (needs the GitHub CLI). Expected: verification succeeds.
- [ ] Launch the exe. Expected: the TripWire shield icon shows in the title bar, the taskbar and Alt+Tab.
- [ ] On a display scaled to 125% or 150% (Settings, System, Display, Scale), text and icons look sharp, not blurry, and nothing is cut off.
- [ ] In Explorer, the exe shows the shield icon at every view size (Details, Medium, Large and Extra large icons). Right-click it, **Properties**, **Details**: File description and Product name are **TripWire OS**, and Product version matches the tag.
- [ ] On **Updates**, the **This app on Windows** section shows where the exe runs from. Click **Add to Start menu**. Expected: a confirmation, the button changes to **Update Start menu shortcut**, and searching "TripWire OS" in the Start menu finds it with the shield icon. **Show in folder** opens Explorer with the exe selected.

## 2. Appearance and layout

- [ ] A fresh launch (no `ui-settings.json` in the state folder) opens in light mode, even when Windows is set to dark mode.
- [ ] Click **Theme** in the sidebar footer three times. Expected: Dark, System, Light in turn; the window redraws each time and the choice is kept after a restart. With **System** chosen, the app follows Windows (Settings, Personalization, Colors, Choose your mode).
- [ ] Resize the window to its smallest size. On every page, no button is cut off, and Rules & Camera, Storage and Overview scroll with the mouse wheel.
- [ ] Ctrl+1 to Ctrl+6 switch pages, F5 refreshes, and Ctrl+S on Rules & Camera saves.

## 3. Security log access (Event Log Readers)

- [ ] Start the agent from **Overview**. If your account is not in Event Log Readers, the Monitoring Agent card shows **Running with warnings** and the warning mentions Event Log Readers.
- [ ] Click **Auto-start at sign-in...**. A PowerShell window opens and registers the `TripWireAgent` task.
- [ ] When it offers **ALLOW EVENT LOG**, type it and accept the administrator prompt. Expected: it reports that your account was added to Event Log Readers (or is already a member) and asks you to sign out and back in.
- [ ] Sign out and back in. Expected: the agent starts by itself and the card shows **Running** with no warning.
- [ ] Click **Verify auto-start**. Expected: the task is listed with a status of Ready or Running.
- [ ] In an administrator PowerShell, `auditpol /get /subcategory:"Logon","Other Logon/Logoff Events"` shows Success and Failure for both.

## 4. Detection

- [ ] Lock the screen (Windows+L) and type a wrong password once, then unlock. Expected in **Evidence** within one poll interval: one **Wrong Password Attempt**, one **Screen Locked** and one **Screen Unlocked**. The unlock appears once, not twice.
- [ ] Type a wrong password three times quickly, then sign in. Expected: the attempts are grouped into **Repeated Wrong Passwords** (with the default 10 second window), and the sign-in is flagged **Login after wrong password**.
- [ ] Plug in and remove a USB drive. Expected: **USB Drive Connected** and **USB Drive Removed**.
- [ ] Stop the agent for a few minutes, cause a wrong password, then start it again. Expected: the missed event is logged as a past event and no photo is attached to it.

## 5. Webcam and vault

- [ ] On **Storage**, pick the USB drive, click **Use Selected Drive & Set Up Vault**, then **Run Write Test**. Expected: both succeed and the top bar shows the vault as ready.
- [ ] Turn on face capture in **Rules & Camera**, save, and click **Test webcam now**. Expected: the camera light comes on briefly and the Evidence row shows the photo mark with a preview.
- [ ] Unplug the vault drive. Expected: the top bar turns amber, the sidebar shows **Saving to local queue**, and new events still appear in Evidence.

## 6. In-app update

Do this with the previous release installed, so there is something to update to.

- [ ] With the agent running from the auto-start task, open **Updates** and click **Check for updates**. Expected: the new version, its release notes and checksum are shown.
- [ ] Click **Download & install verified update**. Expected: download, SHA-256 verification and install steps all turn green, then the app restarts.
- [ ] After the restart, the sidebar shows the new version and the agent is running again (it was restarted through the scheduled task). `Get-ScheduledTask TripWireAgent` shows it as Running.
- [ ] No `.exe.old` backup is left next to the exe, and no `.part` file is left in `%LOCALAPPDATA%\TripWire\updates`.
- [ ] Starting from a versioned file name (for example `TripWireOS-v1.4.0-windows-x64.exe`), the folder now holds only the new version's file (for example `TripWireOS-v1.5.0-windows-x64.exe`). `(Get-ScheduledTask TripWireAgent).Actions[0].Execute` points at the new file, and the Start menu shortcut opens the new version.
- [ ] Rename the exe to something of your own (for example `TripWire.exe`), update again, and check that the name is kept.

## 7. Clean up

- [ ] Click **Remove auto-start...** and confirm. Expected: `Get-ScheduledTask TripWireAgent` no longer finds the task.
- [ ] Close the app while an agent it started is running and choose to stop it. Expected: the window closes within a few seconds and no TripWire process is left in Task Manager.

If anything fails, note the step number, what you saw, and attach `%LOCALAPPDATA%\TripWire\agent.log` and `agent-console.log` to the issue.
