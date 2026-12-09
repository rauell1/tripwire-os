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

- [ ] On a fresh install (no `ui-settings.json`), the **setup guide** opens a moment after the window. Step through it with **Next**: choosing the vault drive, the webcam photo, auto-start, the Start menu and alerts all work from the guide. **Finish** closes it, and it does not open again on the next launch. **Settings**, **Open the setup guide** reopens it.

## 2. Appearance and layout

- [ ] A fresh launch (no `ui-settings.json` in the state folder) opens in light mode, even when Windows is set to dark mode.
- [ ] Click **Theme** in the sidebar footer three times. Expected: Dark, System, Light in turn; the window redraws each time and the choice is kept after a restart. With **System** chosen, the app follows Windows (Settings, Personalization, Colors, Choose your mode).
- [ ] Resize the window to its smallest size. On every page, no button is cut off, and Rules & Camera, Storage and Overview scroll with the mouse wheel.
- [ ] Ctrl+1 to Ctrl+7 switch pages, Ctrl+F jumps to the Evidence search, F5 refreshes, and Ctrl+S on Rules & Camera saves.
- [ ] On **Settings**, try each accent colour, **Larger** text and the **Compact** layout. Expected: the window redraws at once, the choice is kept after a restart, and at the smallest window size no button is cut off.
- [ ] **About TripWire OS** (sidebar footer or Settings) shows the version. **Copy diagnostics**, then paste into Notepad: it lists versions and settings, and your user name appears only as `~`.

## 2a. Alerts and the notification area

- [ ] On **Settings**, click **Send a test notification**. Expected: a Windows notification from TripWire OS with the shield icon.
- [ ] With the agent running, lock the screen and type a wrong password. Expected: a **Wrong password entered** notification after you sign in (or on the lock screen if Windows shows them there). Three quick wrong passwords give one **Repeated wrong passwords** alert, not three.
- [ ] Lock the screen and plug in a USB drive. Expected: **USB drive plugged in while locked**.
- [ ] Untick **Show a notification when TripWire sees something risky** and repeat a wrong password: no notification, but the event is still in Evidence.
- [ ] Turn on **Keep TripWire in the notification area when I close the window**, then close the window. Expected: the shield appears in the notification area (it may be under the ^ overflow) and a one-time hint explains it. Left-click restores the window; right-click shows Open TripWire OS, Start agent or Stop agent, and Quit TripWire OS. **Quit TripWire OS** removes the icon. Restart Explorer from Task Manager while hidden: the icon comes back.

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
- [ ] In **Evidence**, rows with a photo show a thumbnail. Double-click one: the photo viewer opens full size, and Previous, Next and the arrow keys step through the photos in the list.
- [ ] Type an account name in the search box: the list narrows as you type. Choose **Risky only**, then a day as YYYY-MM-DD, then **Clear**.
- [ ] Click **Export...**, choose **Last 7 days** and **CSV spreadsheet**, and save. Expected: it opens in Excel with one row per event. Repeat with **PDF report**: a black and white table, with page numbers when it runs over one page.
- [ ] On **Overview**, the **Last 14 days** chart matches the events; click today's bar and Evidence shows only today's events.
- [ ] Unplug the vault drive. Expected: the top bar turns amber, the sidebar shows **Saving to local queue**, and new events still appear in Evidence.

## 6. In-app update

Do this with the previous release installed, so there is something to update to.

- [ ] With the agent running from the auto-start task, open **Updates** and click **Check for updates**. Expected: the new version, its release notes and checksum are shown.
- [ ] Click **Download & install verified update**. Expected: download, SHA-256 verification and install steps all turn green, then the app restarts.
- [ ] After the restart, the sidebar shows the new version and the agent is running again (it was restarted through the scheduled task). `Get-ScheduledTask TripWireAgent` shows it as Running.
- [ ] No `.exe.old` backup is left next to the exe, and no `.part` file is left in `%LOCALAPPDATA%\TripWire\updates`.
- [ ] Starting from a versioned file name (for example `TripWireOS-v1.4.0-windows-x64.exe`), the folder now holds only the new version's file (for example `TripWireOS-v1.5.0-windows-x64.exe`). `(Get-ScheduledTask TripWireAgent).Actions[0].Execute` points at the new file, and the Start menu shortcut opens the new version.
- [ ] Rename the exe to something of your own (for example `TripWire.exe`), update again, and check that the name is kept.

## 7. Protection, PIN and undo

Use a test laptop with Windows Pro and BitLocker already fully on, and have its 48-digit recovery key at hand.

- [ ] Open **Protection**. Expected: the checklist shows a score out of 100 and each line says OK, Improve or Fix in plain words. Without administrator rights, Disk encryption still shows its real state.
- [ ] Click **Turn on lockout**, approve the prompt and type LOCKOUT. Expected: `net accounts` shows a lockout threshold of 10, and after **Refresh checks** the line shows OK.
- [ ] Click **Lock after 5 minutes** and type IDLE LOCK. Expected: after a restart, the screen locks after 5 idle minutes.
- [ ] Click **Add startup PIN...**, choose to save a key copy to a USB drive, type the first 6 digits of the recovery key, choose a 6 digit PIN and type ADD PIN. Expected: `manage-bde -protectors -get C:` lists **TPM And PIN** and **Numerical Password**. Restart: Windows asks for the PIN before it starts. Press Esc once to check the recovery key screen appears, then restart and use the PIN.
- [ ] Type a wrong first 6 digits. Expected: it stops and says nothing was changed.
- [ ] On **Storage**, with the USB vault set up, click **Encrypt the vault drive...**, save its recovery key to another drive, choose a password and type ENCRYPT. Expected: File Explorer shows a lock on the drive, it opens by itself on this PC, and new events are still saved.
- [ ] On **Settings**, the **Changes TripWire made to this computer** list shows each change as In place.
- [ ] Click **Undo changes...** and leave both encryption boxes unticked. Expected: the lockout, idle lock and PIN are put back; `manage-bde -protectors -get C:` lists **TPM** and **Numerical Password** (no PIN); the next restart asks for nothing; BitLocker is still on.
- [ ] Change the lockout threshold yourself (`net accounts /lockoutthreshold:3`), turn on lockout in TripWire, set it to 3 again yourself, then Undo. Expected: the lockout line says **Left as it is** and the threshold stays 3.
- [ ] Delete the app file, then double-click `C:\ProgramData\TripWire\TripWire-Restore.cmd`. Expected: it asks for permission, lists anything still in place, and undoes it after you type YES.

## 8. Clean up

- [ ] Click **Remove auto-start...** and confirm. Expected: `Get-ScheduledTask TripWireAgent` no longer finds the task.
- [ ] Close the app while an agent it started is running and choose to stop it. Expected: the window closes within a few seconds and no TripWire process is left in Task Manager.
- [ ] Reinstall the task, then click **Settings > Remove TripWire from this computer...** with the delete box unticked. Expected: the task and Start menu shortcut are gone, no PIN is asked for at the next start, and `%LOCALAPPDATA%\TripWire` and `%APPDATA%\TripWire` are still there.

If anything fails, note the step number, what you saw, and attach `%LOCALAPPDATA%\TripWire\agent.log` and `agent-console.log` to the issue.
