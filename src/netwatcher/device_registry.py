from __future__ import annotations

import time
from dataclasses import dataclass
from threading import RLock
from typing import Dict, Optional

from .analytics import PacketEvent
from .manuf_map import OUI_PREFIX_MAP


def _norm_mac(mac: str) -> str:
    return mac.upper()


def guess_vendor(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    mac = _norm_mac(mac)
    prefix = mac[:8]  # first 3 bytes
    return OUI_PREFIX_MAP.get(prefix)


@dataclass
class DeviceInfo:
    mac: str
    last_seen: float
    vendor: Optional[str]


class DeviceRegistry:
    """Tracks IP->MAC and vendor hints passively from observed packets."""

    def __init__(self) -> None:
        self._ip_to_device: Dict[str, DeviceInfo] = {}
        self._lock = RLock()

    def observe(self, event: PacketEvent) -> None:
        with self._lock:
            self._maybe_record(event.src_ip, event.src_mac, event.timestamp)
            self._maybe_record(event.dst_ip, event.dst_mac, event.timestamp)

    def _maybe_record(self, ip: Optional[str], mac: Optional[str], ts: float) -> None:
        if not ip or not mac:
            return
        mac_norm = _norm_mac(mac)
        vendor = guess_vendor(mac_norm)
        existing = self._ip_to_device.get(ip)
        if not existing or ts >= existing.last_seen:
            self._ip_to_device[ip] = DeviceInfo(mac=mac_norm, last_seen=ts, vendor=vendor)

    def lookup(self, ip: str) -> Optional[DeviceInfo]:
        with self._lock:
            return self._ip_to_device.get(ip)

    def snapshot(self) -> Dict[str, object]:
        with self._lock:
            return {
                "devices": {ip: {
                    "mac": info.mac,
                    "last_seen": info.last_seen,
                    "vendor": info.vendor,
                } for ip, info in self._ip_to_device.items()}
            }
