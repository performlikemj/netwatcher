from __future__ import annotations

import asyncio
import time
from typing import Dict, Iterable, List, Optional

import apprise

Alert = Dict[str, object]
Devices = Dict[str, Dict[str, object]]


class Notifier:
    """Sends notifications with cooldown-based dedupe using Apprise targets."""

    def __init__(self, targets: List[str], cooldown_seconds: int = 300, time_fn=time.time) -> None:
        self.cooldown_seconds = cooldown_seconds
        self.time_fn = time_fn
        self.targets = [t for t in (targets or []) if t]
        self._last_sent: Dict[str, float] = {}
        self._apprise = apprise.Apprise()
        for t in self.targets:
            self._apprise.add(t)

    def _eligible(self, key: str) -> bool:
        now = self.time_fn()
        last = self._last_sent.get(key, 0)
        if now - last >= self.cooldown_seconds:
            self._last_sent[key] = now
            return True
        return False

    def _alert_key(self, alert: Alert) -> str:
        parts = [str(alert.get("type", "")), str(alert.get("src_ip", ""))]
        if alert.get("type") == "port_scan":
            parts.append(str(alert.get("unique_ports")))
        return "|".join(parts)

    def _fmt_alert(self, alert: Alert, devices: Devices) -> str:
        src = alert.get("src_ip", "")
        dev = devices.get(src, {}) if devices else {}
        mac = dev.get("mac")
        vendor = dev.get("vendor")
        mac_vendor = f" ({mac}{' · ' + vendor if vendor else ''})" if mac else ""
        if alert.get("type") == "port_scan":
            return f"Port scan: {src}{mac_vendor} hit {alert.get('unique_ports')} ports in {alert.get('window_seconds')}s"
        if alert.get("type") == "bytes_spike":
            return f"Bytes spike: {src}{mac_vendor} sent {int(alert.get('max_packet',0))}B (thr {int(alert.get('threshold',0))}B)"
        # Generic rendering for detector/rule alerts carrying title/description.
        title = alert.get("title")
        if title:
            description = alert.get("description")
            body = f"{title}{mac_vendor}"
            if description:
                body += f" — {description}"
            return body
        return f"Alert: {src}{mac_vendor} {alert}"

    async def notify(self, alerts: Iterable[Alert], devices: Devices | None = None) -> None:
        if not self.targets:
            return
        messages: List[str] = []
        for alert in alerts:
            key = self._alert_key(alert)
            if not self._eligible(key):
                continue
            messages.append(self._fmt_alert(alert, devices or {}))
        if messages:
            body = "\n".join(messages)
            await asyncio.to_thread(self._apprise.notify, title="Netwatcher alert", body=body)

    async def send_text(self, title: str, body: str) -> None:
        """Send a free-form notification, bypassing alert dedupe/cooldown."""
        if not self.targets:
            return
        await asyncio.to_thread(self._apprise.notify, title=title, body=body)
