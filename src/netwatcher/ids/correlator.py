"""Alert correlator for enriching IDS alerts with device/traffic context."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .base import BaseIDSSource, IDSAlert, AlertCallback

if TYPE_CHECKING:
    from ..storage.repositories import (
        AlertRepository,
        DeviceRepository,
        ConnectionRepository,
    )

logger = logging.getLogger(__name__)


@dataclass
class EnrichedAlert:
    """IDS alert enriched with local context."""

    alert: IDSAlert
    src_device_mac: str | None = None
    src_device_vendor: str | None = None
    src_device_label: str | None = None
    dst_device_mac: str | None = None
    dst_device_vendor: str | None = None
    dst_device_label: str | None = None
    related_connections: list[dict] = field(default_factory=list)
    related_alerts: list[dict] = field(default_factory=list)
    is_internal_src: bool = False
    is_internal_dst: bool = False

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        base = self.alert.to_dict()
        base.update({
            "src_device": {
                "mac": self.src_device_mac,
                "vendor": self.src_device_vendor,
                "label": self.src_device_label,
                "is_internal": self.is_internal_src,
            } if self.src_device_mac else None,
            "dst_device": {
                "mac": self.dst_device_mac,
                "vendor": self.dst_device_vendor,
                "label": self.dst_device_label,
                "is_internal": self.is_internal_dst,
            } if self.dst_device_mac else None,
            "related_connections_count": len(self.related_connections),
            "related_alerts_count": len(self.related_alerts),
        })
        return base


class AlertCorrelator:
    """Correlates IDS alerts with device and traffic context.

    This class manages multiple IDS sources and enriches their alerts
    with context from the local network analysis (device info, recent
    connections, related alerts).

    Configuration:
        correlation_window: Time window (seconds) to look for related events
        internal_networks: List of CIDR ranges considered internal
    """

    def __init__(
        self,
        alert_repo: AlertRepository | None = None,
        device_repo: DeviceRepository | None = None,
        connection_repo: ConnectionRepository | None = None,
        correlation_window: float = 5.0,
        internal_networks: list[str] | None = None,
    ):
        self.alert_repo = alert_repo
        self.device_repo = device_repo
        self.connection_repo = connection_repo
        self.correlation_window = correlation_window
        self.internal_networks = internal_networks or [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]

        self._sources: list[BaseIDSSource] = []
        self._running = False
        self._callback: AlertCallback | None = None
        self._recent_alerts: list[EnrichedAlert] = []
        self._alert_counts: dict[str, int] = defaultdict(int)

        # IP to device cache (refreshed periodically)
        self._ip_device_cache: dict[str, dict] = {}
        self._cache_refresh_task: asyncio.Task | None = None

    def add_source(self, source: BaseIDSSource) -> None:
        """Add an IDS source to correlate."""
        self._sources.append(source)
        logger.info(f"Added IDS source: {source.name}")

    def remove_source(self, source: BaseIDSSource) -> None:
        """Remove an IDS source."""
        if source in self._sources:
            self._sources.remove(source)
            logger.info(f"Removed IDS source: {source.name}")

    async def start(self, callback: AlertCallback) -> None:
        """Start all IDS sources and correlation."""
        self._callback = callback
        self._running = True

        # Start cache refresh task
        self._cache_refresh_task = asyncio.create_task(self._refresh_cache_loop())

        # Start all sources with our internal callback
        for source in self._sources:
            try:
                await source.start(self._handle_alert)
                logger.info(f"Started IDS source: {source.name}")
            except Exception as e:
                logger.error(f"Failed to start IDS source {source.name}: {e}")

        logger.info(f"AlertCorrelator started with {len(self._sources)} sources")

    async def stop(self) -> None:
        """Stop all IDS sources."""
        self._running = False

        # Stop cache refresh
        if self._cache_refresh_task:
            self._cache_refresh_task.cancel()
            try:
                await self._cache_refresh_task
            except asyncio.CancelledError:
                pass
            self._cache_refresh_task = None

        # Stop all sources
        for source in self._sources:
            try:
                await source.stop()
            except Exception as e:
                logger.error(f"Error stopping IDS source {source.name}: {e}")

        logger.info("AlertCorrelator stopped")

    def is_running(self) -> bool:
        """Check if correlator is running."""
        return self._running

    def get_stats(self) -> dict:
        """Get correlation statistics."""
        return {
            "running": self._running,
            "sources": [
                {
                    "name": s.name,
                    "running": s.is_running(),
                    "alert_count": self._alert_counts.get(s.name, 0),
                }
                for s in self._sources
            ],
            "recent_alerts": len(self._recent_alerts),
            "cache_size": len(self._ip_device_cache),
        }

    async def _handle_alert(self, alert: IDSAlert) -> None:
        """Process an alert from any IDS source."""
        try:
            # Enrich the alert with context
            enriched = await self._enrich_alert(alert)

            # Track statistics
            self._alert_counts[alert.source] += 1

            # Store in recent alerts (for correlation)
            self._recent_alerts.append(enriched)

            # Trim old alerts
            cutoff = time.time() - self.correlation_window * 10
            self._recent_alerts = [
                a for a in self._recent_alerts
                if a.alert.timestamp > cutoff
            ]

            # Persist to database if available
            if self.alert_repo:
                await self._persist_alert(enriched)

            # Forward to callback
            if self._callback:
                await self._callback(alert)

        except Exception as e:
            logger.error(f"Error handling IDS alert: {e}")

    async def _enrich_alert(self, alert: IDSAlert) -> EnrichedAlert:
        """Enrich an alert with device and traffic context."""
        enriched = EnrichedAlert(alert=alert)

        # Check if IPs are internal
        enriched.is_internal_src = self._is_internal(alert.src_ip)
        enriched.is_internal_dst = self._is_internal(alert.dst_ip)

        # Look up source device
        if alert.src_ip and alert.src_ip in self._ip_device_cache:
            device = self._ip_device_cache[alert.src_ip]
            enriched.src_device_mac = device.get("mac")
            enriched.src_device_vendor = device.get("vendor")
            enriched.src_device_label = device.get("label")

        # Look up destination device
        if alert.dst_ip and alert.dst_ip in self._ip_device_cache:
            device = self._ip_device_cache[alert.dst_ip]
            enriched.dst_device_mac = device.get("mac")
            enriched.dst_device_vendor = device.get("vendor")
            enriched.dst_device_label = device.get("label")

        # Find related connections (fetch recent host connections, then filter
        # to those whose start time falls within the correlation window).
        if self.connection_repo and alert.src_ip:
            try:
                connections = await self.connection_repo.get_for_host(
                    alert.src_ip,
                    hours=24,
                    limit=100,
                )
                window = self.correlation_window
                enriched.related_connections = [
                    self._connection_to_dict(c)
                    for c in connections
                    if abs(c.start_time - alert.timestamp) <= window
                ][:10]
            except Exception as e:
                logger.debug(f"Error fetching related connections: {e}")

        # Find related alerts (same src/dst in correlation window)
        enriched.related_alerts = [
            a.alert.to_dict()
            for a in self._recent_alerts
            if (
                a.alert.timestamp > alert.timestamp - self.correlation_window
                and a.alert.timestamp < alert.timestamp
                and (
                    a.alert.src_ip == alert.src_ip
                    or a.alert.dst_ip == alert.dst_ip
                    or a.alert.src_ip == alert.dst_ip
                    or a.alert.dst_ip == alert.src_ip
                )
            )
        ]

        return enriched

    async def _persist_alert(self, enriched: EnrichedAlert) -> None:
        """Persist enriched alert to database."""
        if not self.alert_repo:
            return

        from ..storage.repositories import Alert

        try:
            alert = enriched.alert

            # Build raw_data payload with signature + enrichment context
            raw_data = {
                "ids_source": alert.source,
                "signature_id": alert.signature_id,
                "signature_name": alert.signature_name,
                "classification": alert.classification,
                "category": alert.raw_data.get("category") if alert.raw_data else None,
                "priority": alert.priority,
                "ids_raw": alert.raw_data,
            }

            if enriched.src_device_mac:
                raw_data["src_device"] = {
                    "mac": enriched.src_device_mac,
                    "vendor": enriched.src_device_vendor,
                    "label": enriched.src_device_label,
                }

            if enriched.dst_device_mac:
                raw_data["dst_device"] = {
                    "mac": enriched.dst_device_mac,
                    "vendor": enriched.dst_device_vendor,
                    "label": enriched.dst_device_label,
                }

            if enriched.related_alerts:
                raw_data["related_alert_count"] = len(enriched.related_alerts)

            record = Alert(
                alert_type=f"ids_{alert.source}",
                title=alert.signature_name,
                timestamp=alert.timestamp,
                severity=self._priority_to_severity(alert.priority),
                src_ip=alert.src_ip,
                dst_ip=alert.dst_ip,
                src_port=alert.src_port,
                dst_port=alert.dst_port,
                protocol=alert.protocol,
                description=f"IDS alert from {alert.source}: {alert.signature_name}",
                raw_data=raw_data,
            )
            await self.alert_repo.create(record)
        except Exception as e:
            logger.error(f"Failed to persist IDS alert: {e}")

    def _priority_to_severity(self, priority: int) -> int:
        """Convert IDS priority (1=most severe) to Alert severity int (4=critical).

        Suricata/Snort priority 1 is the most severe, so it maps to the highest
        severity (4); priority 4 and above map to the lowest (1).
        """
        mapping = {1: 4, 2: 3, 3: 2}
        return mapping.get(priority, 1)

    @staticmethod
    def _connection_to_dict(conn) -> dict:
        """Serialize a Connection dataclass for enrichment output."""
        return {
            "src_ip": conn.src_ip,
            "dst_ip": conn.dst_ip,
            "src_port": conn.src_port,
            "dst_port": conn.dst_port,
            "protocol": conn.protocol,
            "bytes_sent": conn.bytes_sent,
            "bytes_recv": conn.bytes_recv,
            "packet_count": conn.packet_count,
            "start_time": conn.start_time,
            "end_time": conn.end_time,
        }

    def _is_internal(self, ip: str) -> bool:
        """Check if an IP is in internal networks."""
        if not ip:
            return False

        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)

            for network in self.internal_networks:
                if ip_obj in ipaddress.ip_network(network, strict=False):
                    return True
            return False
        except ValueError:
            return False

    async def _refresh_cache_loop(self) -> None:
        """Periodically refresh IP-to-device cache."""
        while self._running:
            try:
                await self._refresh_ip_cache()
            except Exception as e:
                logger.error(f"Error refreshing IP cache: {e}")

            await asyncio.sleep(60)  # Refresh every minute

    async def _refresh_ip_cache(self) -> None:
        """Refresh the IP to device mapping cache."""
        if not self.device_repo:
            return

        try:
            devices = await self.device_repo.get_all(limit=10000)
            new_cache: dict[str, dict] = {}

            for device in devices:
                device_info = {
                    "mac": device.mac,
                    "vendor": device.vendor,
                    "label": device.user_label,
                }

                # device.ips is a list of {"ip", "first_seen", "last_seen"} dicts
                for ip_info in device.ips:
                    ip = ip_info.get("ip") if isinstance(ip_info, dict) else ip_info
                    if ip:
                        new_cache[ip] = device_info

            self._ip_device_cache = new_cache
            logger.debug(f"Refreshed IP cache with {len(new_cache)} entries")

        except Exception as e:
            logger.error(f"Failed to refresh IP cache: {e}")


async def create_correlator_from_config(
    config: dict,
    alert_repo: AlertRepository | None = None,
    device_repo: DeviceRepository | None = None,
    connection_repo: ConnectionRepository | None = None,
) -> AlertCorrelator:
    """Create and configure AlertCorrelator from config dict.

    Config format:
        ids:
            enabled: true
            source: suricata_eve  # or snort_unified2, snort_fast
            suricata:
                eve_path: /var/log/suricata/eve.json
            snort:
                spool_dir: /var/log/snort
                prefix: unified2.alert
            correlation_window: 5.0
            min_priority: 3
    """
    ids_config = config.get("ids", {})

    if not ids_config.get("enabled", False):
        logger.info("IDS integration disabled in config")
        return AlertCorrelator(alert_repo, device_repo, connection_repo)

    correlator = AlertCorrelator(
        alert_repo=alert_repo,
        device_repo=device_repo,
        connection_repo=connection_repo,
        correlation_window=ids_config.get("correlation_window", 5.0),
    )

    source_type = ids_config.get("source", "suricata_eve")
    min_priority = ids_config.get("min_priority", 3)

    if source_type == "suricata_eve":
        from .suricata import SuricataEveSource

        suricata_config = ids_config.get("suricata", {})
        source = SuricataEveSource(
            eve_path=suricata_config.get("eve_path", "/var/log/suricata/eve.json"),
            min_priority=min_priority,
        )
        correlator.add_source(source)

    elif source_type == "snort_unified2":
        from .snort import SnortUnified2Source

        snort_config = ids_config.get("snort", {})
        source = SnortUnified2Source(
            spool_dir=snort_config.get("spool_dir", "/var/log/snort"),
            prefix=snort_config.get("prefix", "unified2.alert"),
            min_priority=min_priority,
        )
        correlator.add_source(source)

    elif source_type == "snort_fast":
        from .snort import SnortAlertFastSource

        snort_config = ids_config.get("snort", {})
        source = SnortAlertFastSource(
            alert_file=snort_config.get("alert_file", "/var/log/snort/alert"),
            min_priority=min_priority,
        )
        correlator.add_source(source)

    else:
        logger.warning(f"Unknown IDS source type: {source_type}")

    return correlator
