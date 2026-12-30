"""Trusted Wi-Fi SSID and geographic radius (geofence) evaluation."""

from __future__ import annotations

import math
from typing import Any

from ..config import GeofenceSettings


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two WGS-84 points in kilometres."""
    earth_km = 6371.0088
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    return 2.0 * earth_km * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def evaluate_geofence(settings: GeofenceSettings, location: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Return (risk_flags, details) when a laptop violates its trusted Wi-Fi or safe zone."""
    if not settings.enabled:
        return [], {}
    flags: list[str] = []
    details: dict[str, Any] = {}

    trusted_ssids = {s.strip().casefold() for s in settings.trusted_wifi_ssids if s and s.strip()}
    wifi = str(location.get("wifi") or location.get("ssid") or "").strip()
    if trusted_ssids and wifi and wifi.casefold() not in trusted_ssids:
        flags.append("untrusted_wifi")
        details["wifi"] = wifi

    lat = location.get("latitude")
    lon = location.get("longitude")
    if (
        settings.safe_latitude is not None
        and settings.safe_longitude is not None
        and isinstance(lat, (int, float))
        and isinstance(lon, (int, float))
    ):
        dist = haversine_km(float(settings.safe_latitude), float(settings.safe_longitude), float(lat), float(lon))
        details["distance_km"] = round(dist, 2)
        details["safe_radius_km"] = float(settings.safe_radius_km)
        if dist > float(settings.safe_radius_km):
            flags.append("outside_geofence")

    return flags, details
