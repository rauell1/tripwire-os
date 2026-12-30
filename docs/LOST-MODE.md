# Lost Mode

Lost Mode is for a laptop that is really gone. It shows a full screen message with an alarm, and comes back after a restart until you clear it. **It is off unless you turn it on.**

## Turn it on or off for a laptop

Run these on the laptop, then restart the TripWire agent:

```
tripwire lost-mode set-pin --pin "your own PIN"   # clears Lost Mode without internet
tripwire lost-mode allow                          # lets the Fleet Console switch it on
tripwire lost-mode allow --lock-screen            # the same, and also changes the Windows lock screen picture
tripwire lost-mode disallow                       # back to the default
```

Allowing **Alarm** does not allow Lost Mode. Set the PIN before you need it: without one, a laptop with no internet can only be cleared once it is online again.

## Clear it

- In the Fleet Console, press **Clear Lost Mode**, or
- type the PIN on the red screen, or run `tripwire lost-mode clear --pin "your own PIN"`.

`tripwire lost-mode status` says whether it is on.

## A red picture stays on the lock screen

The agent puts your own picture back when Lost Mode is off, and checks for a leftover red one each time it starts. If your picture no longer exists, a standard Windows picture is used. To do it by hand:

```
tripwire lost-mode restore-lock-screen
```

You can also choose a picture yourself in Windows **Settings > Personalization > Lock screen**.

## Automatic triggers

These are all off. They are set under `lost_mode` in `config.json`, and work only when a PIN is set:

- `failed_login_threshold`: this many wrong passwords in a row, with no correct one between them. Your own typing mistakes count too.
- `trigger_on_untrusted_usb`: a USB drive that is not in `usb_guard.trusted_devices`. Ignored while that list is empty.
- `offline_deadman_days`: days without reaching your Fleet Server. After a start, the laptop first gets 15 minutes to connect.
