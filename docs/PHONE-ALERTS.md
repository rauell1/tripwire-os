# Alerts on your phone

TripWire can send an alert to the phone you carry every day when someone types a wrong password on your laptop, signs in right after a wrong password, or plugs in a USB drive while the screen is locked. When the camera took a photo, the photo comes with the alert.

The laptop sends the alert itself, straight over the internet. You do not need a Fleet Server, and it does not matter where your phone is. Each person who uses TripWire sets up their own phone on their own laptop, so everyone gets only their own alerts.

Choose one of three ways. All are free.

| Way | What you need | Photo | Best for |
|---|---|---|---|
| **ntfy app** | The free ntfy app. No account. | Yes | Most people. The quickest to set up. |
| **Telegram** | Telegram, and a bot you make in one minute. | Yes | People who already use Telegram. |
| **Email** | Any mail account that can send mail. | Attached | People who want a copy in their inbox. |

Text messages (SMS) are not offered because every service that sends them charges per message.

## Set it up in the app

Open TripWire, go to **Settings > Phone alerts**, tick **Send an alert to my phone**, choose a way, follow the steps on screen, press **Save phone alerts**, then **Send test alert**. Restart the agent (Overview, Stop then Start) so it begins sending alerts.

### ntfy

1. Install **ntfy** on your phone from the Play Store or the App Store.
2. In TripWire press **New topic name**. It makes a long random name such as `tripwire-k3h8w2m9q4x7p1z5`.
3. In the ntfy app press **+** and type that topic name, or scan the QR code TripWire shows with your phone camera and press **Subscribe**.
4. Press **Send test alert**.

Keep the topic name secret. On the public ntfy.sh server anyone who knows the name can read your alerts, which is why TripWire makes a long random one. If you run your own ntfy server, type its address under **Server** and an access token if it needs one.

### Telegram

1. In Telegram open **@BotFather**, send `/newbot` and follow the steps. Copy the token it gives you (it looks like `123456789:AA...`).
2. Open your new bot and press **Start**, or send it any message.
3. In TripWire paste the token, press **Find my chat ID**, then **Send test alert**.

### Email

Fill in your mail server, port, user name, password and the address to send alerts to.

For **Gmail**: server `smtp.gmail.com`, port `587`, your Gmail address as the user name, and an **app password** as the password (Google Account > Security > 2-Step Verification > App passwords). Your normal Gmail password does not work here.

For **Outlook.com**: server `smtp-mail.outlook.com`, port `587`.

TripWire always encrypts the connection to the mail server (STARTTLS, or SSL on port 465) and refuses to send the password if the server does not offer encryption.

## Set it up from a terminal

```bash
tripwire phone-alerts setup-ntfy                          # makes a secret topic and sends a test
tripwire phone-alerts setup-telegram --bot-token "123456789:AA..."
MAILPW='app-password' tripwire phone-alerts setup-email --smtp-host smtp.gmail.com --username me@gmail.com --password-env MAILPW --to me@gmail.com
tripwire phone-alerts status
tripwire phone-alerts test
tripwire phone-alerts off
```

Add `--no-photo` to any setup command to send text only.

## Good to know

- **No internet?** Alerts wait on the laptop and go out when the connection is back. An alert that arrives late says so.
- **Only real sign-in attempts:** some programs, such as Chrome, check the Windows password by themselves. TripWire keeps these in Evidence as **Password Check by an App** (one per program and hour) and sends no alert and takes no photo.
- **Not too many:** at most 20 alerts an hour (`phone_alerts.max_per_hour`). A burst of wrong passwords is sent as one summary. Everything is still kept in the vault.
- **Where settings are kept:** in your TripWire `config.json`, which only your user account can read.
- **Photos leave the laptop:** with **Attach the camera photo** on, the photo is sent to the service you chose. Untick it to send text only.
