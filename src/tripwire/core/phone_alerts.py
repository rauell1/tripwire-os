"""Alerts sent from this laptop straight to the owner's phone or email.

No Fleet Server is needed: the laptop sends the alert itself over the
internet, so it arrives wherever the owner's phone is. Three services:

* ntfy: the free ntfy app (Android and iPhone). No account; you pick a secret
  topic name and subscribe to it in the app.
* Telegram: a bot you create with @BotFather sends you a message.
* Email: any mail account that allows sending (SMTP), for example a Gmail
  app password.

Sending happens on a background thread. If the internet is down, alerts wait
in a small queue file and are sent when it comes back. A limit per hour stops
a flood of alerts from a burst of wrong passwords.
"""

from __future__ import annotations

import base64
import json
import logging
import mimetypes
import queue
import secrets
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable

from ..config import PhoneAlertSettings

MAX_PHOTO_BYTES = 8 * 1024 * 1024
MAX_QUEUED = 30
RETRY_SECONDS = 120.0


@dataclass
class PhoneAlert:
    title: str
    message: str
    photo: str | None = None
    created: float = field(default_factory=time.time)
    alert_id: str = field(default_factory=lambda: uuid.uuid4().hex)


def new_ntfy_topic() -> str:
    """A hard-to-guess topic name: on ntfy.sh anyone who knows the name can read it."""
    return "tripwire-" + "".join(ch for ch in secrets.token_urlsafe(18) if ch.isalnum())[:20].lower()


def _header_text(value: str) -> str:
    """HTTP headers must be plain ASCII; ntfy reads RFC 2047 for anything else."""
    value = " ".join(value.split())
    try:
        value.encode("ascii")
        return value
    except UnicodeEncodeError:
        return "=?UTF-8?B?" + base64.b64encode(value.encode("utf-8")).decode("ascii") + "?="


def _multipart(fields: dict[str, str], file_field: str, file_name: str, file_bytes: bytes,
               content_type: str) -> tuple[bytes, str]:
    boundary = "tripwire" + secrets.token_hex(12)
    lines: list[bytes] = []
    for name, value in fields.items():
        lines += [f"--{boundary}".encode(), f'Content-Disposition: form-data; name="{name}"'.encode(), b"",
                  value.encode("utf-8")]
    lines += [f"--{boundary}".encode(),
              f'Content-Disposition: form-data; name="{file_field}"; filename="{file_name}"'.encode(),
              f"Content-Type: {content_type}".encode(), b"", file_bytes, f"--{boundary}--".encode(), b""]
    return b"\r\n".join(lines), f"multipart/form-data; boundary={boundary}"


def describe_problem(settings: PhoneAlertSettings) -> str | None:
    """What is missing before alerts can be sent, in plain words; None when ready."""
    if settings.service == "ntfy":
        if not settings.ntfy_topic:
            return "Choose a topic name (press 'New topic name')."
    elif settings.service == "telegram":
        if not settings.telegram_bot_token:
            return "Paste the bot token from @BotFather."
        if not settings.telegram_chat_id:
            return "Send your bot a message on Telegram, then press 'Find my chat ID'."
    elif settings.service == "email":
        if not settings.email_smtp_host:
            return "Fill in the mail server (for Gmail: smtp.gmail.com)."
        if not settings.email_to:
            return "Fill in the address to send alerts to."
    else:
        return "Choose a service."
    return None


class PhoneAlertSender:
    def __init__(
        self,
        settings: PhoneAlertSettings,
        state_dir: str | Path,
        *,
        logger: logging.Logger | None = None,
        opener: Callable[..., Any] = urllib.request.urlopen,
        smtp_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.time,
        hostname: str | None = None,
    ) -> None:
        self.settings = settings
        self.state_dir = Path(state_dir).expanduser()
        self.queue_path = self.state_dir / "phone-alerts-queue.jsonl"
        self.logger = logger or logging.getLogger("tripwire.agent")
        self._open = opener
        self._smtp_factory = smtp_factory
        self._clock = clock
        self.hostname = hostname or socket.gethostname()
        self._sent_times: list[float] = []
        self._warned_limit = False
        self._lock = threading.Lock()
        self._work: queue.Queue[PhoneAlert | None] = queue.Queue()
        self._thread: threading.Thread | None = None
        self.last_error: str | None = None

    @property
    def is_configured(self) -> bool:
        return bool(self.settings.enabled) and describe_problem(self.settings) is None

    # ---- Public API ------------------------------------------------------
    def send(self, title: str, message: str, photo: str | Path | None = None) -> bool:
        """Queue an alert for the background thread. False when it was dropped (off, or over the limit)."""
        if not self.is_configured:
            return False
        with self._lock:
            now = self._clock()
            self._sent_times = [stamp for stamp in self._sent_times if now - stamp < 3600]
            if len(self._sent_times) >= self.settings.max_per_hour:
                if not self._warned_limit:
                    self._warned_limit = True
                    self.logger.warning("Phone alert limit reached (%s per hour); later alerts this hour are only "
                                        "kept in the vault.", self.settings.max_per_hour)
                return False
            self._warned_limit = False
            self._sent_times.append(now)
        self._ensure_thread()
        self._work.put(PhoneAlert(title, message, str(photo) if photo else None))
        return True

    def send_now(self, alert: PhoneAlert) -> tuple[bool, str]:
        """Send one alert and wait for the answer."""
        problem = describe_problem(self.settings)
        if problem:
            return False, problem
        photo = self._photo_bytes(alert.photo) if self.settings.include_photo else None
        try:
            if self.settings.service == "ntfy":
                self._send_ntfy(alert, photo)
            elif self.settings.service == "telegram":
                self._send_telegram(alert, photo)
            else:
                self._send_email(alert, photo)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:200]
            except Exception:
                pass
            if exc.code in (401, 403):
                return False, f"The service refused the login or token ({exc.code}). Check it is copied exactly."
            return False, f"The service answered with an error ({exc.code}) {detail}".strip()
        except smtplib.SMTPAuthenticationError:
            return False, ("The mail server refused the user name or password. For Gmail, use an app password "
                           "(Google Account > Security > App passwords), not your normal password.")
        except (urllib.error.URLError, TimeoutError, OSError, smtplib.SMTPException) as exc:
            return False, f"Could not send: {getattr(exc, 'reason', exc)}. Is this computer online?"
        except ValueError as exc:
            return False, str(exc)
        return True, "Sent. Check your phone."

    def send_test(self) -> tuple[bool, str]:
        return self.send_now(PhoneAlert("TripWire test alert",
                                        f"Phone alerts from {self.hostname} are working. You will get a message like "
                                        "this when someone types a wrong password or the camera takes a photo."))

    def stop(self) -> None:
        if self._thread and self._thread.is_alive():
            self._work.put(None)
            self._thread.join(timeout=5)

    def retry_queued(self) -> int:
        """Send alerts that waited for the internet. Returns how many went out."""
        items = self._read_queue()
        if not items:
            return 0
        sent, keep = 0, []
        for item in items:
            ok, message = self.send_now(item)
            if ok:
                sent += 1
            elif "Could not send" in message:
                keep.append(item)  # still offline: try again later
                keep.extend(items[items.index(item) + 1:])
                break
            else:
                self.logger.info("Dropped a queued phone alert: %s", message)
        self._write_queue(keep)
        return sent

    # ---- Background thread ----------------------------------------------
    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="tripwire-phone-alerts", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        while True:
            try:
                item = self._work.get(timeout=RETRY_SECONDS)
            except queue.Empty:
                if self._read_queue():
                    self.retry_queued()
                continue
            if item is None:
                return
            if self._read_queue():
                self.retry_queued()
            ok, message = self.send_now(item)
            if ok:
                self.last_error = None
                continue
            self.last_error = message
            if "Could not send" in message:
                self._write_queue(self._read_queue() + [item])
                self.logger.info("Phone alert waits for the internet: %s", message)
            else:
                self.logger.warning("Phone alert failed: %s", message)

    def _read_queue(self) -> list[PhoneAlert]:
        try:
            lines = self.queue_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        items = []
        for line in lines:
            try:
                data = json.loads(line)
                items.append(PhoneAlert(str(data["title"]), str(data["message"]), data.get("photo"),
                                        float(data.get("created", 0)), str(data.get("alert_id", ""))))
            except (ValueError, KeyError, TypeError):
                continue
        return items

    def _write_queue(self, items: list[PhoneAlert]) -> None:
        items = items[-MAX_QUEUED:]
        try:
            if not items:
                self.queue_path.unlink(missing_ok=True)
                return
            self.state_dir.mkdir(parents=True, exist_ok=True)
            text = "".join(json.dumps(item.__dict__) + "\n" for item in items)
            self.queue_path.write_text(text, encoding="utf-8")
        except OSError as exc:
            self.logger.info("Could not save the phone alert queue: %s", exc)

    # ---- Services --------------------------------------------------------
    def _photo_bytes(self, photo: str | None) -> tuple[str, bytes] | None:
        if not photo:
            return None
        path = Path(photo)
        try:
            if path.is_file() and path.stat().st_size <= MAX_PHOTO_BYTES:
                return path.name, path.read_bytes()
        except OSError:
            pass
        return None

    def _when_text(self, alert: PhoneAlert) -> str:
        return time.strftime("%H:%M on %d %b", time.localtime(alert.created))

    def _body_text(self, alert: PhoneAlert) -> str:
        delay = ""
        if self._clock() - alert.created > 300:
            delay = f" (sent late: the laptop was offline since {self._when_text(alert)})"
        return f"{alert.message}\nLaptop: {self.hostname}{delay}"

    def _request(self, url: str, data: bytes, headers: dict[str, str], method: str = "POST") -> Any:
        request = urllib.request.Request(url, data=data, headers={"User-Agent": "TripWireOS", **headers}, method=method)
        with self._open(request, timeout=20) as response:
            raw = response.read()
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _send_ntfy(self, alert: PhoneAlert, photo: tuple[str, bytes] | None) -> None:
        server = self.settings.ntfy_server.strip().rstrip("/")
        if not server.startswith("https://") and not server.startswith("http://"):
            raise ValueError("The ntfy server must start with https://.")
        url = f"{server}/{urllib.parse.quote(str(self.settings.ntfy_topic), safe='')}"
        headers = {"Title": _header_text(alert.title), "Priority": "high", "Tags": "rotating_light"}
        if self.settings.ntfy_token:
            headers["Authorization"] = f"Bearer {self.settings.ntfy_token}"
        if photo:
            headers["Filename"] = photo[0]
            headers["Message"] = _header_text(self._body_text(alert).replace("\n", " | "))
            headers["Content-Type"] = mimetypes.guess_type(photo[0])[0] or "image/jpeg"
            self._request(url, photo[1], headers, method="PUT")
        else:
            headers["Content-Type"] = "text/plain; charset=utf-8"
            self._request(url, self._body_text(alert).encode("utf-8"), headers)

    def _send_telegram(self, alert: PhoneAlert, photo: tuple[str, bytes] | None) -> None:
        token = str(self.settings.telegram_bot_token).strip()
        base = f"https://api.telegram.org/bot{urllib.parse.quote(token, safe=':')}"
        text = f"{alert.title}\n{self._body_text(alert)}"
        if photo:
            body, content_type = _multipart({"chat_id": str(self.settings.telegram_chat_id), "caption": text[:1000]},
                                            "photo", photo[0], photo[1], "image/jpeg")
            answer = self._request(f"{base}/sendPhoto", body, {"Content-Type": content_type})
        else:
            answer = self._request(f"{base}/sendMessage",
                                   json.dumps({"chat_id": str(self.settings.telegram_chat_id), "text": text}).encode("utf-8"),
                                   {"Content-Type": "application/json"})
        if isinstance(answer, dict) and answer.get("ok") is False:
            raise ValueError(f"Telegram refused the message: {answer.get('description', 'unknown reason')}")

    def _send_email(self, alert: PhoneAlert, photo: tuple[str, bytes] | None) -> None:
        settings = self.settings
        message = EmailMessage()
        message["Subject"] = f"TripWire: {alert.title}"
        message["From"] = settings.email_from or settings.email_username or str(settings.email_to)
        message["To"] = str(settings.email_to)
        message.set_content(self._body_text(alert))
        if photo:
            maintype, _, subtype = (mimetypes.guess_type(photo[0])[0] or "image/jpeg").partition("/")
            message.add_attachment(photo[1], maintype=maintype, subtype=subtype, filename=photo[0])
        host, port = str(settings.email_smtp_host).strip(), int(settings.email_smtp_port)
        context = ssl.create_default_context()
        if self._smtp_factory is not None:
            client = self._smtp_factory(host, port)
        elif port == 465:
            client = smtplib.SMTP_SSL(host, port, timeout=20, context=context)
        else:
            client = smtplib.SMTP(host, port, timeout=20)
        with client:
            if port != 465:
                client.ehlo()
                if client.has_extn("starttls"):
                    client.starttls(context=context)
                    client.ehlo()
                elif host not in {"localhost", "127.0.0.1"}:
                    raise ValueError("The mail server does not offer encryption (STARTTLS), so the password was not sent.")
            if settings.email_username:
                client.login(settings.email_username, settings.email_password or "")
            client.send_message(message)


def telegram_chat_ids(token: str, opener: Callable[..., Any] = urllib.request.urlopen) -> tuple[list[tuple[str, str]], str]:
    """Chats that recently messaged the bot, as (chat ID, name). The owner messages the bot first."""
    token = token.strip()
    if not token:
        return [], "Paste the bot token first."
    url = f"https://api.telegram.org/bot{urllib.parse.quote(token, safe=':')}/getUpdates"
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "TripWireOS"})
        with opener(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return [], "Telegram did not accept that bot token." if exc.code in (401, 404) else f"Telegram error {exc.code}."
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return [], f"Could not reach Telegram: {getattr(exc, 'reason', exc)}."
    found: dict[str, str] = {}
    for update in data.get("result", []) if isinstance(data, dict) else []:
        message = update.get("message") or update.get("channel_post") or {}
        chat = message.get("chat") or {}
        if "id" in chat:
            name = chat.get("first_name") or chat.get("title") or chat.get("username") or ""
            found[str(chat["id"])] = str(name)
    if not found:
        return [], "No messages yet. Open your bot in Telegram, press Start or send it 'hi', then try again."
    return list(found.items()), "Found."
