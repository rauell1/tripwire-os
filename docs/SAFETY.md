# Safety, rollback and uninstall

TripWire OS is built so that it cannot break your computer and cannot lose your files. This page answers the questions people ask before they trust it with a laptop.

## Can TripWire damage my computer, the BIOS or my files?

No. TripWire never touches:

- the BIOS or UEFI firmware, Secure Boot keys or the boot loader
- the TPM chip (it never clears or resets it)
- disk partitions, formatting or file contents

The automated tests scan every TripWire script for commands that could do any of those things (for example `bcdedit`, `Clear-Tpm`, `Format-Volume`, `diskpart`, `Clear-Disk`, `cipher /w`) and fail the build if one appears. Firmware settings such as a BIOS password are explained in the app as instructions for you to follow, never changed automatically.

What TripWire *can* change on Windows, and only after you click a button, approve the Windows permission prompt and type a confirmation word:

| Change | What it does | Undo |
| --- | --- | --- |
| BitLocker on the Windows drive | Encrypts the drive. Files stay where they are. | Kept on by default; can be turned off (files are kept) |
| BitLocker startup PIN | Windows asks for a PIN before it starts | Removed; Windows starts without asking again |
| USB vault encryption (BitLocker To Go) | A password protects the USB evidence drive | Kept by default; can be decrypted (files are kept) |
| Wrong password lockout | 15 minute pause after 10 wrong passwords | Put back to the previous setting |
| Idle lock | Screen locks after 5 minutes without use | Put back to the previous setting |
| Sign-in auditing and Event Log Readers | Lets TripWire see wrong passwords | Put back to the previous setting |

## Can I lose my files with BitLocker or the PIN?

Only if every unlock method is lost at the same time, and TripWire is built to stop that from happening:

- **Before** BitLocker starts, the 48-digit recovery key is saved to a drive other than the Windows drive and read back to check it. You must type its first 6 digits before encryption begins.
- A PIN is only added when BitLocker is fully on **and** the drive has a recovery key, and you prove you have that key by typing its first 6 digits.
- The recovery key is **never removed** by TripWire, not even when undoing changes.
- No PIN on tablets: the PIN screen appears before Windows starts and has no on-screen keyboard.
- PINs are digits only, so they work whatever keyboard layout is active.

If you forget the PIN, press **Esc** at the PIN screen and type the recovery key. It is also in your Microsoft account at aka.ms/myrecoverykey if you signed in with one.

Encrypting or decrypting is safe if the power goes off part way: Windows carries on from where it stopped at the next start. The setup still asks you to plug in the charger first.

## How do I go back to how my computer was?

TripWire writes every Windows change to a journal (`C:\ProgramData\TripWire\system-changes.json`) **before** making it, with the value that was there before. To undo:

1. Open TripWire, go to **Settings**, and click **Undo changes...**
2. Read the list. Disk encryption stays on unless you tick the box (recommended, because it asks for nothing at startup once the PIN is gone).
3. Click **Undo changes** and say Yes to the Windows prompt.

Each step checks first: if you or someone else changed a setting after TripWire did, it is left as it is now. Steps that cannot finish leave everything else untouched, and you can run it again at any time.

**Even if the app has been deleted**, double-click `C:\ProgramData\TripWire\TripWire-Restore.cmd`. A copy of the restore tool is kept there for exactly this reason. Only administrators can change that folder, and the restore only accepts the exact settings TripWire knows how to change, so it cannot be tricked into changing anything else.

From a terminal:

```
tripwire changes                  # list what TripWire changed
tripwire restore                  # undo all of it (encryption stays on)
tripwire restore --turn-off-bitlocker --decrypt-vault
```

## If I uninstall TripWire, do I still need to type the PIN?

Not if you use **Remove TripWire from this computer...** in Settings (or `tripwire uninstall`). It undoes every change first, so the startup PIN is removed and Windows starts as it did before. It then removes the sign-in task and the Start menu shortcut.

By default it **keeps** your settings and the evidence on this computer, and it **never** deletes anything on a USB vault drive. Tick the box only if you also want TripWire's own settings and evidence folder deleted.

If you simply delete the app file instead, any PIN you added stays in place (it is a Windows setting, not part of the app). Run `C:\ProgramData\TripWire\TripWire-Restore.cmd` to remove it.

## Is the Fleet Server safe to expose?

- The first admin account can only be created with a one-time code printed in the server window, so nobody who reaches the page first can take it over.
- Wrong passwords are slowed down: after 5 failures for an account from one address, further tries wait 15 minutes.
- The server refuses to listen on the network over plain HTTP unless you give it a certificate (`--tls-cert`, `--tls-key`), run it behind an HTTPS proxy (`--secure-cookies`), or explicitly pass `--allow-insecure-http`.
- Laptops refuse to send their token over plain HTTP to another computer.
- The dashboard sends a strict Content Security Policy and refuses requests from other web sites.
- A remote lock needs the admin password again, works only on laptops where it was allowed, runs once, and expires if the laptop does not collect it within an hour. Locking only shows the Windows lock screen; it never logs anyone out or closes programs.

## How tamper-proof is the evidence log?

Each record in `logs/events.jsonl` is chained to the one before it and signed with a secret key kept on this computer (not on the vault). **Verify Log Integrity** detects records that were edited, inserted, removed from the middle or cut off the end, and unprotected records slipped in later. Someone with full control of this computer's user account could still forge records, so keep the account itself protected with a password, BitLocker and the startup PIN.
