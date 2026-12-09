"""Find my laptop: where the laptop is and which network it is on.

Only runs when the owner turned on ``server.share_location``. The exact
position comes from the operating system's own location service when it is
available and allowed (Windows Location). Otherwise an approximate place (the
city of the internet connection) is looked up at ipinfo.io, which sees the
laptop's public internet address.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import sys
import urllib.request
from typing import Any

from .process import hidden_subprocess_kwargs

IP_LOOKUP_URL = "https://ipinfo.io/json"

_WINDOWS_LOCATION = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Device
$w = New-Object System.Device.Location.GeoCoordinateWatcher([System.Device.Location.GeoPositionAccuracy]::High)
$w.Start()
$deadline = (Get-Date).AddSeconds(12)
while ($w.Status -ne 'Ready' -and $w.Permission -ne 'Denied' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
$c = $w.Position.Location
if ($w.Status -eq 'Ready' -and -not $c.IsUnknown) {
  [pscustomobject]@{ latitude = $c.Latitude; longitude = $c.Longitude; accuracy_m = $c.HorizontalAccuracy } | ConvertTo-Json -Compress
} else {
  [pscustomobject]@{ status = [string]$w.Status; permission = [string]$w.Permission } | ConvertTo-Json -Compress
}
$w.Stop()
"""


def _run(command: list[str], timeout: float = 8.0) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False,
                                **hidden_subprocess_kwargs())
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout or ""


def local_address() -> str | None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))  # sends nothing; picks the outgoing interface
        return probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()


def parse_netsh_wlan(text: str) -> dict[str, str]:
    """SSID, access point and signal from ``netsh wlan show interfaces``."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "ssid" and value:
            found["wifi"] = value
        elif key in {"bssid", "ap bssid"} and value:
            found["access_point"] = value
        elif key == "signal" and value:
            found["signal"] = value
    return found


def network_info() -> dict[str, str]:
    """The Wi-Fi name and local address, read from the operating system."""
    info: dict[str, str] = {"hostname": socket.gethostname()}
    address = local_address()
    if address:
        info["local_ip"] = address
    if sys.platform == "win32":
        info.update(parse_netsh_wlan(_run(["netsh", "wlan", "show", "interfaces"])))
    elif sys.platform == "darwin":
        out = _run(["networksetup", "-getairportnetwork", "en0"])
        match = re.search(r"Network:\s*(.+)", out)
        if match:
            info["wifi"] = match.group(1).strip()
    else:
        if shutil.which("iwgetid"):
            ssid = _run(["iwgetid", "-r"]).strip()
            if ssid:
                info["wifi"] = ssid
        elif shutil.which("nmcli"):
            for line in _run(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"]).splitlines():
                if line.startswith("yes:"):
                    info["wifi"] = line[4:].strip()
                    break
    return info


def device_position() -> dict[str, Any] | None:
    """The position from the OS location service, or None if it is off or not available."""
    if sys.platform != "win32":
        return None
    out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                _WINDOWS_LOCATION], timeout=20)
    try:
        data = json.loads(out.strip().splitlines()[-1]) if out.strip() else {}
    except (json.JSONDecodeError, IndexError):
        return None
    if isinstance(data, dict) and "latitude" in data and "longitude" in data:
        try:
            return {"latitude": float(data["latitude"]), "longitude": float(data["longitude"]),
                    "accuracy_m": float(data.get("accuracy_m") or 0) or None, "source": "windows_location"}
        except (TypeError, ValueError):
            return None
    return None


def approximate_position(timeout: float = 8.0) -> dict[str, Any] | None:
    """The city of the internet connection, from ipinfo.io."""
    request = urllib.request.Request(IP_LOOKUP_URL, headers={"Accept": "application/json",
                                                              "User-Agent": "TripWireOS"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return parse_ipinfo(data)


def parse_ipinfo(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    result: dict[str, Any] = {"source": "internet_address"}
    place = ", ".join(str(data[key]) for key in ("city", "region", "country") if data.get(key))
    if place:
        result["place"] = place
    if data.get("ip"):
        result["public_ip"] = str(data["ip"])
    loc = str(data.get("loc") or "")
    if "," in loc:
        try:
            lat, lon = (float(part) for part in loc.split(",", 1))
            result.update({"latitude": lat, "longitude": lon, "accuracy_m": 25000.0})
        except ValueError:
            pass
    return result if len(result) > 1 else None


def locate(*, allow_online_lookup: bool = True) -> dict[str, Any]:
    """Everything known about where the laptop is right now."""
    network = network_info()
    report: dict[str, Any] = {"network": network}
    position = device_position()
    approx = approximate_position() if allow_online_lookup else None
    if approx and approx.get("public_ip"):
        network["public_ip"] = approx["public_ip"]
    if position:
        report.update(position)
        if approx and approx.get("place"):
            report["place"] = approx["place"]
    elif approx:
        report.update({key: value for key, value in approx.items() if key != "public_ip"})
    else:
        report["source"] = "network_only"
    return report


def describe(report: dict[str, Any]) -> str:
    parts = []
    if report.get("place"):
        parts.append(f"near {report['place']}")
    if report.get("latitude") is not None and report.get("longitude") is not None:
        accuracy = report.get("accuracy_m")
        spot = f"{report['latitude']:.5f}, {report['longitude']:.5f}"
        parts.append(spot + (f" (within {int(accuracy)} m)" if accuracy else ""))
    wifi = (report.get("network") or {}).get("wifi")
    if wifi:
        parts.append(f"on Wi-Fi '{wifi}'")
    return "Located " + ", ".join(parts) + "." if parts else "Network details sent; no position was available."
