# Instructions for Antigravity: install and test the TripWire v1.9.0 phone app

You are working on Roy's Windows PC in `D:\Coding\tripwire-os` (PowerShell). An Android phone is plugged in by USB. Your job is to install the TripWire Android app from the v1.9.0 GitHub release onto the phone with adb, check that it is the genuine signed build, make sure the Fleet Server is ready for it, and prove that real notifications reach the phone. Do every step you can yourself with adb and the terminal. Stop and ask Roy only where a step says so.

## Rules

1. Never copy, move, print or commit the signing keystore or its password. The keystore is at `C:\Users\royok\Documents\TripWire keys\tripwire-release.keystore` and must stay there. If keytool asks for the password, let Roy type it in the terminal himself.
2. Do not change, restart or redeploy the Fleet Server without asking Roy first, and tell him exactly what you will run.
3. Do not commit or push anything to the repository.
4. Do not type Roy's Fleet Console password or authenticator codes anywhere. He signs in on the phone himself.
5. Work in `$env:TEMP\tripwire-v1.9.0` for downloaded files.
6. At the end, give the report described in the last section, with the real output of each check.

## Step 1: adb and the phone

1. Run `adb version`. If adb is missing, install it with `winget install --id Google.PlatformTools -e`, open a new terminal and check again.
2. Run `adb devices`.
   - `device` next to a serial number: continue.
   - `unauthorized`: ask Roy to unlock the phone and press **Allow** on the USB debugging prompt, then run it again.
   - Nothing listed: ask Roy to turn on **Developer options** (Settings > About phone > tap **Build number** 7 times) and then **USB debugging** (Settings > System > Developer options), and to choose **File transfer** for the USB mode.
3. Record the phone details:
   ```powershell
   adb shell getprop ro.product.model
   adb shell getprop ro.build.version.release
   adb shell getprop ro.build.version.sdk
   ```
4. Check Chrome is installed and recent, because the app shows the Fleet Console through Chrome:
   ```powershell
   adb shell pm list packages com.android.chrome
   adb shell dumpsys package com.android.chrome | Select-String versionName
   ```
   If Chrome is missing or very old (below version 115), ask Roy to install or update it from the Play Store.

## Step 2: download the app and check it is genuine

```powershell
$dir = "$env:TEMP\tripwire-v1.9.0"
New-Item -ItemType Directory -Force $dir | Out-Null
gh release download v1.9.0 --repo rauell1/tripwire-os --pattern "*android.apk" --pattern "SHA256SUMS.txt" --dir $dir --clobber
$apk = Join-Path $dir "TripWireOS-v1.9.0-android.apk"
```

1. Check the checksum. The hash must equal the `TripWireOS-v1.9.0-android.apk` line in `SHA256SUMS.txt`:
   ```powershell
   (Get-FileHash $apk -Algorithm SHA256).Hash.ToLower()
   Get-Content (Join-Path $dir "SHA256SUMS.txt") | Select-String android
   ```
2. Check GitHub built it:
   ```powershell
   gh attestation verify $apk --repo rauell1/tripwire-os
   ```
3. Read the app's signing fingerprint and keep it. You need it in Step 4:
   ```powershell
   keytool -printcert -jarfile $apk | Select-String "SHA256:"
   ```
4. Ask Roy to run this himself and type the keystore password, then compare its `SHA256:` line with the one from the APK. They must be identical. If they differ, stop and tell Roy: the release was not signed with his saved key.
   ```powershell
   keytool -list -v -keystore "$HOME\Documents\TripWire keys\tripwire-release.keystore" -alias tripwire | Select-String "SHA256:"
   ```

## Step 3: install on the phone

```powershell
adb install -r $apk
```

- If it fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, an older test copy signed with a different key is on the phone. Remove it, then install again:
  ```powershell
  adb uninstall io.github.rauell1.tripwire
  adb install $apk
  ```
- Confirm the installed version is 1.9.0:
  ```powershell
  adb shell dumpsys package io.github.rauell1.tripwire | Select-String "versionName|versionCode"
  ```
- On Android 13 or newer (SDK 33 or more from Step 1), allow notifications for the app:
  ```powershell
  adb shell pm grant io.github.rauell1.tripwire android.permission.POST_NOTIFICATIONS
  ```

## Step 4: the Fleet Server at tripwire.rauell.systems

Ask Roy which computer or service runs the Fleet Server for `https://tripwire.rauell.systems`, and how it is started (a command, a Windows task, a service, a container). Then check it from the PC:

```powershell
curl.exe -s https://tripwire.rauell.systems/.well-known/assetlinks.json
curl.exe -s -o NUL -w "%{http_code}`n" https://tripwire.rauell.systems/manifest.webmanifest
curl.exe -s -o NUL -w "%{http_code}`n" https://tripwire.rauell.systems/sw.js
```

- `manifest.webmanifest` and `sw.js` must return `200`. If they return `404`, the server is still on a version older than 1.9.0: tell Roy it needs updating to v1.9.0 first.
- `assetlinks.json` must contain `io.github.rauell1.tripwire` and the fingerprint from Step 2. An empty list `[]` means the server was started without the fingerprint.

If either is not right, propose these changes to Roy and make them only after he agrees, on the server computer:

1. Install the package notifications need:
   ```powershell
   python -m pip install cryptography
   ```
2. Restart the server with its usual options plus the fingerprint from Step 2, for example:
   ```powershell
   tripwire server start <the usual options> --android-app-fingerprint <SHA256 fingerprint from Step 2>
   ```
3. Its startup output must include `Phone notifications: ready`. If it says `Phone notifications: off`, read the reason printed on the same line and fix that.
4. If the server runs behind a reverse proxy, make sure `/.well-known/assetlinks.json`, `/manifest.webmanifest` and `/sw.js` are passed through unchanged. Then run the three `curl.exe` checks again.

## Step 5: link verification on the phone

This is what removes the address bar from the app.

```powershell
adb shell pm verify-app-links --re-verify io.github.rauell1.tripwire
Start-Sleep -Seconds 10
adb shell pm get-app-links io.github.rauell1.tripwire
```

`tripwire.rauell.systems` must show `verified`. On Android 11 or older these commands do not exist; skip them and rely on the screenshot in Step 6.

## Step 6: open the app

```powershell
adb shell am force-stop io.github.rauell1.tripwire
adb shell monkey -p io.github.rauell1.tripwire -c android.intent.category.LAUNCHER 1
Start-Sleep -Seconds 6
adb exec-out screencap -p > "$dir\1-app-open.png"
```

Look at the screenshot. The Fleet Console sign-in page must fill the screen with **no browser address bar** at the top. An address bar means Step 4 or 5 is not done yet; the app still works, so continue, but report it.

## Step 7: turn on notifications (Roy does this on the phone)

Ask Roy to:

1. Sign in to the Fleet Console in the app.
2. Press **Alerts**, then **Turn on for this phone**, and allow notifications if asked.
3. Press **Send a test**.

Then check the notification arrived and which app posted it:

```powershell
Start-Sleep -Seconds 5
adb shell dumpsys notification --noredact | Select-String -Pattern "pkg=io.github.rauell1.tripwire|pkg=com.android.chrome|TripWire test notification" -Context 0,2
adb exec-out screencap -p > "$dir\2-alerts-on.png"
```

- Pass: a notification with the text `TripWire test notification`, posted by `pkg=io.github.rauell1.tripwire` (shown under the TripWire name and shield icon).
- Partial: it was posted by `pkg=com.android.chrome`. Notifications work, but through Chrome, not the app. Report it.
- Fail: nothing within 30 seconds. See the troubleshooting section.

## Step 8: a real alert from a laptop

Ask Roy to lock one of his enrolled laptops that runs the TripWire agent and type a wrong password once, then unlock it normally. Within a minute or two:

```powershell
adb shell dumpsys notification --noredact | Select-String -Pattern "Wrong password on|Someone signed in" -Context 0,3
adb exec-out screencap -p > "$dir\3-real-alert.png"
```

Expect `Wrong password on <laptop name>`. If the laptop's webcam capture is on, the notification also shows the photo. Then ask Roy to tap the notification, wait 5 seconds and take one more screenshot:

```powershell
adb exec-out screencap -p > "$dir\4-after-tap.png"
```

The app must open on that laptop, highlighted in the laptop list.

## Step 9 (optional): offline alert

Only if Roy agrees: stop the TripWire agent on one laptop (`tripwire stop` on that laptop, or close the app). Within a minute the phone should show `TripWire was stopped on <laptop name>`. Check with the same `dumpsys notification` command, looking for `stopped on`. Start the agent again afterwards.

## Troubleshooting

| What you see | What to check |
|---|---|
| **Alerts** says notifications are off on the server | `cryptography` is not installed on the server, or the server is on plain http. Step 4. |
| **Turn on for this phone** shows an error about the push service | The phone's Chrome cannot reach Google's push service. Check the phone has internet and Google Play services. |
| The test says sent, but nothing arrives | Phone battery saving. `adb shell dumpsys deviceidle whitelist` and ask Roy to set battery use for Chrome and TripWire to **Unrestricted**. Also check Do Not Disturb is off. |
| Address bar at the top of the app | Fingerprint missing from `assetlinks.json`, or link verification not done. Steps 4 and 5. |
| The app closes straight away | `adb logcat -d -t 300 \| Select-String -Pattern "androidbrowserhelper\|TrustedWebActivity\|AndroidRuntime"` and report the lines. |
| Notifications come from Chrome, not TripWire | Update Chrome on the phone, uninstall and reinstall the app (Step 3), and turn Alerts off and on again. |

Useful log for any of these:

```powershell
adb logcat -d -t 500 | Select-String -Pattern "androidbrowserhelper|TrustedWebActivity|DelegationService|tripwire" | Select-Object -Last 60
```

## Report

Finish with this table, filled in with what really happened, and the screenshots in `$env:TEMP\tripwire-v1.9.0`:

| Check | Result | Evidence |
|---|---|---|
| Phone model, Android version, Chrome version | | |
| APK checksum matches SHA256SUMS.txt | | |
| GitHub attestation verified | | |
| APK fingerprint matches Roy's keystore | | |
| Installed, version 1.9.0 | | |
| Server returns manifest and sw.js (200) | | |
| assetlinks.json has the package and fingerprint | | |
| Link verification on the phone | | |
| App opens with no address bar | | |
| Test notification arrives, posted by the TripWire app | | |
| Real wrong password alert arrives (with photo if enabled) | | |
| Tapping it opens that laptop | | |
| Optional: stopped agent alert | | |

List anything that failed, what you found, and what you think should be fixed, without changing the repository.
