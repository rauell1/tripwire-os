# The TripWire phone app

From v1.9.0 the Fleet Console is an app for your phone. It opens your own Fleet Server, such as `https://tripwire.rauell.systems`, full screen, and your phone gets a notification when something happens on one of your laptops, even when the app is closed.

You get a notification when:

| Notification | When |
|---|---|
| **Wrong password** | Someone typed a wrong password on a laptop. The webcam photo comes with it when the laptop took one. |
| **Risky sign in** | Someone signed in right after a wrong password. |
| **USB drive while locked** | A USB drive was plugged in while the screen was locked. |
| **Laptop offline** | A laptop has not reported for 30 minutes, or TripWire was stopped on it. You get this once, and again only after the laptop has been back. |

Tap a notification and the app opens on that laptop. In the app, press **Alerts** to choose which of these you want, to send a test, or to turn them off for this phone.

There are three ways to get the app. All three show the same notifications.

## Android: the TripWire app (APK)

1. Open the latest release on GitHub on your phone: https://github.com/rauell1/tripwire-os/releases/latest
2. Download `TripWireOS-v1.9.0-android.apk` (the version number changes with each release) and open it.
3. Android asks whether Chrome may install apps. Allow it for this install. You can turn it off again afterwards.
4. Open **TripWire**, sign in with your Fleet Console name and password, press **Alerts** and then **Turn on for this phone**. Allow notifications when Android asks.
5. Press **Send a test**. A notification should arrive within a few seconds.

The app uses Chrome on your phone to show the Fleet Console, so keep Chrome installed and up to date. Your sign in, the photos and the notifications stay between your phone and your own server.

**Address bar at the top?** Then the server does not yet know the app's signing key. Do the server step below. Everything still works in the meantime, the bar just shows.

## Android without the APK: install from Chrome

1. Open your Fleet Server address in Chrome.
2. Press **Install app** in the Fleet Console (or Chrome menu > **Install app**).
3. Open it from the home screen, press **Alerts** and **Turn on for this phone**.

## iPhone and iPad

Apple only lets web apps send notifications once they are on the home screen (iOS 16.4 or newer).

1. Open your Fleet Server address in **Safari**.
2. Press the Share button, then **Add to Home Screen**.
3. Open **TripWire** from the home screen, sign in, press **Alerts** and **Turn on for this phone**. Allow notifications.

The **Alerts** window shows this tip on an iPhone when it is needed.

## What the server needs

**HTTPS.** Phones only allow notifications from a secure address. A Fleet Server with a certificate, or behind an HTTPS proxy, works. A plain `http://192.168.1.20:8787` address on your home Wi-Fi can still be opened, but it cannot send notifications.

**The cryptography package.** Notifications are encrypted for each phone, which needs one extra Python package on the server computer:

```bash
python -m pip install cryptography
```

From a copy of this repository, `python -m pip install -e ".[server]"` does the same. When it is missing the server still runs, prints `Phone notifications: off` with this command, and the **Alerts** window says the same. The Windows exe already includes it.

**The app's signing key, for the Android app.** This lets the app open full screen with no address bar. Each release on GitHub shows the fingerprint in its Android build summary (Actions > Release > build-android). Start the server with it:

```bash
tripwire server start --host 0.0.0.0 --port 8787 --tls-cert fullchain.pem --tls-key privkey.pem \
  --android-app-fingerprint AB:CD:EF:...:12
```

The server then answers `https://your.server/.well-known/assetlinks.json`, which is how Android checks that the app and the server belong together. If the server runs behind a proxy, make sure that address is passed through to it.

When the server starts it prints whether phone notifications are ready.

## For maintainers: building and signing the app

The app is built by the **Android app** workflow (`.github/workflows/android.yml`) on every release tag, and on pull requests that change `android/`. The APK is attached to the GitHub release next to the Windows exe, listed in `SHA256SUMS.txt` and covered by the build attestation.

Android only installs an update when it is signed with the same key as the version already on the phone, so keep one signing key and give it to GitHub as secrets. Make the key once:

```bash
keytool -genkeypair -keystore tripwire-release.keystore -storetype PKCS12 -alias tripwire \
  -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=TripWire OS"
```

Keep the file and its password somewhere safe and off the repository. Then add the secrets:

```bash
base64 -w0 tripwire-release.keystore | gh secret set ANDROID_KEYSTORE_BASE64 --repo rauell1/tripwire-os
```

```bash
gh secret set ANDROID_KEYSTORE_PASSWORD --repo rauell1/tripwire-os
```

On Windows PowerShell, make the base64 text with `[Convert]::ToBase64String([IO.File]::ReadAllBytes("tripwire-release.keystore"))`. `ANDROID_KEY_ALIAS` (default `tripwire`) and `ANDROID_KEY_PASSWORD` (default: the keystore password) are optional.

To read the fingerprint of your key:

```bash
keytool -list -v -keystore tripwire-release.keystore -alias tripwire
```

Use the `SHA256:` line with `--android-app-fingerprint`.

Without the secrets the workflow still builds the app, with a one time key, and says so in its summary. That app works, but the next release will not install over it.

**Another server address.** The app opens `tripwire.rauell.systems` by default. Run the workflow by hand (Actions > Android app > Run workflow) with another host name, set the repository variable `TRIPWIRE_APP_HOST`, or build it yourself:

```bash
cd android
gradle assembleRelease -PtripwireHost=tripwire.example.com
```

The project needs JDK 17, Gradle 8.9 or newer and the Android SDK (Android Studio has all three). The launcher and notification icons come from `scripts/make_app_icons.py`. The package name is `io.github.rauell1.tripwire`.
