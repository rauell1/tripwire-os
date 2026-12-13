# Using TripWire from an Android phone

There are two ways to use a phone with TripWire:

1. **Open the Fleet Console on your phone.** The server runs on a PC, and you open its web page on the phone to see alerts and photos or lock a laptop.
2. **Run the Fleet Server on the phone itself.** The phone becomes the server, and your laptops send their alerts to it. You do not need a second computer that stays on.

Both work from v1.7.1. From v1.8.0 laptops pair with a short code, and you can also get alerts on your phone without any server: see [PHONE-ALERTS.md](PHONE-ALERTS.md). The Fleet Console fits a phone screen: each table becomes a list of cards, and the buttons are big enough to tap.

## Option 1: open the Fleet Console on your phone

1. On the PC, start the server so other devices on your Wi-Fi can reach it:
   ```bash
   tripwire server start --host 0.0.0.0 --port 8787 --allow-insecure-http
   ```
   The window shows a line such as `Open it from a phone or laptop on this network: http://192.168.1.20:8787`.
2. On the phone, connect to the same Wi-Fi, open Chrome and type that address.
3. The first time, type the one-time setup code shown in the server window, and choose an admin name and password.
4. Press **Install app** (or Chrome menu > Install app) so it opens like an app. For notifications on the phone, and the TripWire Android app, see [MOBILE-APP.md](MOBILE-APP.md). Notifications need the server on HTTPS.

## Option 2: run the Fleet Server on the phone

This uses Termux, a free app that runs Linux programs on Android. TripWire's server needs only Python, so it runs well on a phone.

### Install

1. Install **Termux from F-Droid** (f-droid.org). The Play Store version is old and no longer updated.
2. Open Termux and type:
   ```bash
   pkg update && pkg install python openssl-tool
   ```
3. Install TripWire from the release page:
   ```bash
   pip install https://github.com/rauell1/tripwire-os/releases/download/v1.8.0/tripwire_os-1.8.0-py3-none-any.whl
   ```

### Start the server

```bash
termux-wake-lock
tripwire server start --host 0.0.0.0 --port 8787 --allow-insecure-http
```

`termux-wake-lock` stops Android from putting the server to sleep. Also open Android Settings > Apps > Termux > Battery and choose **Unrestricted**, or the server may stop when the screen is off.

The server shows the address to use, for example `http://192.168.1.50:8787`, and a one-time setup code. Open that address in the phone's browser (or `http://127.0.0.1:8787` on the phone itself) and create the admin account.

### Connect each laptop

1. In the Fleet Console on the phone, press **+ Enroll Laptop**, give the laptop a name and press **Add laptop**. It shows a pairing code such as `K7QX-M2PW`, the server address and a QR code.
2. In the TripWire app on the laptop, go to **Storage** and press **Pair with code**. Type the server address and the code. Or press **Scan QR code** and hold the phone up to the laptop's webcam.
3. The app pairs, tests the connection and saves the settings. Restart the agent if it is already running.

The code works once and only for 15 minutes. Press **Pair again** next to a laptop to make a new one. When the server address starts with plain `http://`, pairing turns on **Allow plain http:// on my home network** for you. Even then, a laptop refuses plain `http://` to any public internet address.

### Keep the address the same

Your router can give the phone a different address after a restart, and then the laptops lose it. Either:
- in your router's settings, reserve an address for the phone (often called "DHCP reservation" or "static lease"), or
- use **Tailscale** (free) on the phone and the laptops. Each device gets a fixed address starting with `100.`, which also works when the laptop is away from home. TripWire treats Tailscale addresses as your own network.

## Safer: use HTTPS instead of plain http

On plain `http://`, anyone on the same Wi-Fi could read the traffic, including photos. At home this is usually acceptable. On shared Wi-Fi, use HTTPS with a certificate you make yourself:

1. In Termux, make a certificate for the phone's address (change the address to yours):
   ```bash
   openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout key.pem -out cert.pem -subj "/CN=TripWire Fleet" -addext "subjectAltName=IP:192.168.1.50"
   ```
2. Start the server with it:
   ```bash
   tripwire server start --host 0.0.0.0 --port 8787 --tls-cert cert.pem --tls-key key.pem
   ```
3. Copy `cert.pem` (not `key.pem`) to each laptop, and connect with `--ca-file` so the laptop checks it is really your phone:
   ```bash
   tripwire server connect --url "https://192.168.1.50:8787" --device-id "dev-..." --token "tw_..." --allow-remote-lock --ca-file cert.pem
   ```

The phone's browser warns that the certificate is not trusted, because you made it yourself. That is expected: choose **Advanced > Proceed**.

## What happens when the phone is off

Nothing is lost. Each laptop keeps its alerts and photos in its own vault and queues them, then sends them when the server is back. A remote lock sent while a laptop is offline waits for up to one hour.

## Questions

**Is my data stored on the phone?** Yes, in Termux's own private folder, which other apps cannot read. Removing Termux removes it.

**Does this change anything on my laptops?** No. Connecting to a server only adds settings to TripWire's own config file. Disconnect any time with `tripwire server disconnect`, or untick **Sync events & photos** in the app.

**Can someone lock my laptop from the phone?** Only someone who can sign in to the Fleet Console, and only on laptops where you ticked **Allow ... remotely lock this laptop**. The admin password is asked again before every lock.
