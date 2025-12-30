"""Snort unified2 and alert_fast sources."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from pathlib import Path

from .base import BaseIDSSource, IDSAlert, AlertCallback

logger = logging.getLogger(__name__)


class SnortUnified2Source(BaseIDSSource):
    """Reads Snort unified2 binary format alerts.

    Snort can output alerts in unified2 format which contains
    full packet data and alert metadata. This source uses the
    idstools library to parse these files.

    Configuration:
        spool_dir: Directory containing unified2 files
        prefix: Filename prefix (default: unified2.alert)
    """

    def __init__(
        self,
        spool_dir: str | Path = "/var/log/snort",
        prefix: str = "unified2.alert",
        min_priority: int = 3,
    ):
        self.spool_dir = Path(spool_dir)
        self.prefix = prefix
        self.min_priority = min_priority
        self._running = False
        self._task: asyncio.Task | None = None
        self._callback: AlertCallback | None = None
        self._processed_files: set[str] = set()

    @property
    def name(self) -> str:
        return "snort_unified2"

    async def start(self, callback: AlertCallback) -> None:
        """Start reading unified2 files."""
        self._callback = callback
        self._running = True

        if not self.spool_dir.exists():
            logger.warning(f"Snort spool directory not found: {self.spool_dir}")
            self.spool_dir.mkdir(parents=True, exist_ok=True)

        self._task = asyncio.create_task(self._watch_loop())
        logger.info(f"Started Snort unified2 source: {self.spool_dir}")

    async def stop(self) -> None:
        """Stop reading."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("Stopped Snort unified2 source")

    def is_running(self) -> bool:
        return self._running

    async def _watch_loop(self) -> None:
        """Watch for new unified2 files and process them."""
        try:
            from idstools import unified2
        except ImportError:
            logger.error("idstools not installed. Run: pip install idstools")
            return

        while self._running:
            try:
                # Find unified2 files
                files = sorted(
                    self.spool_dir.glob(f"{self.prefix}*"),
                    key=lambda f: f.stat().st_mtime
                )

                for filepath in files:
                    if str(filepath) in self._processed_files:
                        continue

                    # Process file
                    await self._process_file(filepath, unified2)
                    self._processed_files.add(str(filepath))

                    # Clean up old entries
                    if len(self._processed_files) > 100:
                        # Keep only recent files
                        existing = {str(f) for f in self.spool_dir.glob(f"{self.prefix}*")}
                        self._processed_files &= existing

                await asyncio.sleep(1)

            except Exception as e:
                logger.error(f"Error in unified2 watch loop: {e}")
                await asyncio.sleep(5)

    async def _process_file(self, filepath: Path, unified2) -> None:
        """Process a single unified2 file."""
        try:
            reader = unified2.FileRecordReader(str(filepath))

            for record in reader:
                if not self._running:
                    break

                # Check if it's an event record
                if not hasattr(record, 'signature-id'):
                    continue

                priority = getattr(record, 'priority', 3)
                if priority > self.min_priority:
                    continue

                # Create normalized alert
                ids_alert = IDSAlert(
                    timestamp=getattr(record, 'event-second', time.time()),
                    signature_id=getattr(record, 'signature-id', 0),
                    signature_name=f"Snort SID:{getattr(record, 'signature-id', 0)}",
                    classification=getattr(record, 'classification-id', ''),
                    priority=priority,
                    src_ip=_int_to_ip(getattr(record, 'ip-source', 0)),
                    dst_ip=_int_to_ip(getattr(record, 'ip-destination', 0)),
                    src_port=getattr(record, 'sport-itype', None),
                    dst_port=getattr(record, 'dport-icode', None),
                    protocol=_proto_num_to_name(getattr(record, 'protocol', 0)),
                    source="snort",
                    raw_data=dict(record) if hasattr(record, '__iter__') else {},
                )

                if self._callback:
                    try:
                        await self._callback(ids_alert)
                    except Exception as e:
                        logger.error(f"Alert callback failed: {e}")

        except Exception as e:
            logger.error(f"Error processing unified2 file {filepath}: {e}")


class SnortAlertFastSource(BaseIDSSource):
    """Reads Snort alert_fast text format.

    This is simpler than unified2 but contains less data.
    Useful when unified2 is not available.

    Format:
        01/15-10:30:45.123456  [**] [1:2000001:1] Signature [**] [Priority: 1] {TCP} 192.168.1.1:12345 -> 10.0.0.1:80
    """

    def __init__(
        self,
        alert_file: str | Path = "/var/log/snort/alert",
        min_priority: int = 3,
    ):
        self.alert_file = Path(alert_file)
        self.min_priority = min_priority
        self._running = False
        self._task: asyncio.Task | None = None
        self._callback: AlertCallback | None = None

    @property
    def name(self) -> str:
        return "snort_fast"

    async def start(self, callback: AlertCallback) -> None:
        """Start tailing alert file."""
        self._callback = callback
        self._running = True

        if not self.alert_file.exists():
            logger.warning(f"Alert file not found: {self.alert_file}")
            self.alert_file.parent.mkdir(parents=True, exist_ok=True)
            self.alert_file.touch()

        self._task = asyncio.create_task(self._tail_loop())
        logger.info(f"Started Snort alert_fast source: {self.alert_file}")

    async def stop(self) -> None:
        """Stop tailing."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("Stopped Snort alert_fast source")

    def is_running(self) -> bool:
        return self._running

    async def _tail_loop(self) -> None:
        """Tail the alert file."""
        import aiofiles

        try:
            position = self.alert_file.stat().st_size
        except FileNotFoundError:
            position = 0

        while self._running:
            try:
                async with aiofiles.open(self.alert_file, mode='r') as f:
                    await f.seek(position)

                    while self._running:
                        line = await f.readline()

                        if not line:
                            await asyncio.sleep(0.5)

                            # Check for rotation
                            try:
                                if self.alert_file.stat().st_size < position:
                                    position = 0
                                    break
                            except FileNotFoundError:
                                await asyncio.sleep(1)
                                continue

                            continue

                        position = await f.tell()
                        alert = self._parse_line(line.strip())

                        if alert and alert.priority <= self.min_priority:
                            if self._callback:
                                try:
                                    await self._callback(alert)
                                except Exception as e:
                                    logger.error(f"Alert callback failed: {e}")

            except FileNotFoundError:
                await asyncio.sleep(5)
            except Exception as e:
                logger.error(f"Error reading alert file: {e}")
                await asyncio.sleep(1)

    def _parse_line(self, line: str) -> IDSAlert | None:
        """Parse a single alert_fast line."""
        import re

        # Pattern for alert_fast format
        pattern = r'^(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.+?)\s+\[\*\*\]\s+.*?Priority:\s*(\d+).*?\{(\w+)\}\s+(\S+)\s+->\s+(\S+)'

        match = re.match(pattern, line)
        if not match:
            return None

        timestamp_str = match.group(1)
        gen_id = int(match.group(2))
        sig_id = int(match.group(3))
        rev = int(match.group(4))
        signature = match.group(5)
        priority = int(match.group(6))
        protocol = match.group(7)
        src = match.group(8)
        dst = match.group(9)

        # Parse IPs and ports
        src_ip, src_port = self._parse_endpoint(src)
        dst_ip, dst_port = self._parse_endpoint(dst)

        return IDSAlert(
            timestamp=time.time(),  # Would need better timestamp parsing
            signature_id=sig_id,
            signature_name=signature,
            priority=priority,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol.lower(),
            source="snort",
            raw_data={"line": line, "gen_id": gen_id, "rev": rev},
        )

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int | None]:
        """Parse IP:port or just IP."""
        if ":" in endpoint:
            ip, port = endpoint.rsplit(":", 1)
            return ip, int(port)
        return endpoint, None


def _int_to_ip(ip_int: int) -> str:
    """Convert integer IP to dotted string."""
    if ip_int == 0:
        return "0.0.0.0"
    return f"{(ip_int >> 24) & 0xFF}.{(ip_int >> 16) & 0xFF}.{(ip_int >> 8) & 0xFF}.{ip_int & 0xFF}"


def _proto_num_to_name(proto: int) -> str:
    """Convert protocol number to name."""
    protos = {1: "icmp", 6: "tcp", 17: "udp"}
    return protos.get(proto, str(proto))
