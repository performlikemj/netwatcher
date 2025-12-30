"""Suricata eve.json alert source."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import aiofiles

from .base import BaseIDSSource, IDSAlert, AlertCallback

logger = logging.getLogger(__name__)


class SuricataEveSource(BaseIDSSource):
    """Watches Suricata eve.json for alerts.

    Suricata logs events in JSON format (EVE) to a log file.
    This source tails the file and extracts alert events.

    Configuration:
        eve_path: Path to eve.json (default: /var/log/suricata/eve.json)
        min_priority: Only process alerts with priority <= this value
    """

    def __init__(
        self,
        eve_path: str | Path = "/var/log/suricata/eve.json",
        min_priority: int = 3,
    ):
        self.eve_path = Path(eve_path)
        self.min_priority = min_priority
        self._running = False
        self._task: asyncio.Task | None = None
        self._callback: AlertCallback | None = None

    @property
    def name(self) -> str:
        return "suricata_eve"

    async def start(self, callback: AlertCallback) -> None:
        """Start tailing eve.json for alerts."""
        self._callback = callback
        self._running = True

        if not self.eve_path.exists():
            logger.warning(f"Eve.json not found at {self.eve_path}")
            # Create parent dirs and empty file to allow watching
            self.eve_path.parent.mkdir(parents=True, exist_ok=True)
            self.eve_path.touch()

        self._task = asyncio.create_task(self._tail_loop())
        logger.info(f"Started Suricata EVE source: {self.eve_path}")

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
        logger.info("Stopped Suricata EVE source")

    def is_running(self) -> bool:
        return self._running

    async def _tail_loop(self) -> None:
        """Continuously tail the eve.json file."""
        # Start from end of file
        try:
            file_size = self.eve_path.stat().st_size
        except FileNotFoundError:
            file_size = 0

        position = file_size

        while self._running:
            try:
                async with aiofiles.open(self.eve_path, mode='r') as f:
                    await f.seek(position)

                    while self._running:
                        line = await f.readline()

                        if not line:
                            # No new data, wait and check for file rotation
                            await asyncio.sleep(0.5)

                            # Check for file rotation
                            try:
                                current_size = self.eve_path.stat().st_size
                                if current_size < position:
                                    # File was rotated, start from beginning
                                    logger.info("Detected eve.json rotation")
                                    position = 0
                                    break
                            except FileNotFoundError:
                                await asyncio.sleep(1)
                                continue

                            continue

                        position = await f.tell()

                        # Parse and process the line
                        try:
                            event = json.loads(line.strip())
                            await self._process_event(event)
                        except json.JSONDecodeError:
                            continue

            except FileNotFoundError:
                logger.warning(f"Eve.json disappeared: {self.eve_path}")
                await asyncio.sleep(5)
            except Exception as e:
                logger.error(f"Error reading eve.json: {e}")
                await asyncio.sleep(1)

    async def _process_event(self, event: dict) -> None:
        """Process a single EVE event."""
        # Only process alert events
        event_type = event.get("event_type")
        if event_type != "alert":
            return

        # Extract alert data
        alert_data = event.get("alert", {})
        priority = alert_data.get("severity", 3)

        # Filter by priority
        if priority > self.min_priority:
            return

        # Parse timestamp
        timestamp_str = event.get("timestamp", "")
        try:
            from datetime import datetime
            # Suricata format: 2024-01-15T10:30:45.123456+0000
            dt = datetime.fromisoformat(timestamp_str.replace("+0000", "+00:00"))
            timestamp = dt.timestamp()
        except (ValueError, AttributeError):
            import time
            timestamp = time.time()

        # Create normalized alert
        ids_alert = IDSAlert(
            timestamp=timestamp,
            signature_id=alert_data.get("signature_id", 0),
            signature_name=alert_data.get("signature", "Unknown"),
            classification=alert_data.get("category", ""),
            priority=priority,
            src_ip=event.get("src_ip", ""),
            dst_ip=event.get("dest_ip", ""),
            src_port=event.get("src_port"),
            dst_port=event.get("dest_port"),
            protocol=event.get("proto", "").lower(),
            source="suricata",
            raw_data=event,
        )

        # Invoke callback
        if self._callback:
            try:
                await self._callback(ids_alert)
            except Exception as e:
                logger.error(f"Alert callback failed: {e}")


class SuricataSocketSource(BaseIDSSource):
    """Alternative: Read alerts from Suricata unix socket.

    This is more efficient than tailing eve.json but requires
    Suricata to be configured with unix-command output.

    Not implemented yet - use SuricataEveSource for now.
    """

    def __init__(self, socket_path: str = "/var/run/suricata/suricata-command.socket"):
        self.socket_path = socket_path
        self._running = False

    @property
    def name(self) -> str:
        return "suricata_socket"

    async def start(self, callback: AlertCallback) -> None:
        raise NotImplementedError("Socket source not yet implemented")

    async def stop(self) -> None:
        self._running = False

    def is_running(self) -> bool:
        return self._running
