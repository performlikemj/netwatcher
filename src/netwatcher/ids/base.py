"""Base classes for IDS alert sources."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Callable, Awaitable
import time


@dataclass
class IDSAlert:
    """Normalized IDS alert from Snort or Suricata.

    This provides a common format regardless of the IDS source.
    """
    timestamp: float
    signature_id: int
    signature_name: str
    src_ip: str
    dst_ip: str
    source: str  # 'snort' or 'suricata'
    classification: str | None = None
    priority: int = 3  # 1=high, 2=medium, 3=low
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    payload: bytes | None = None
    raw_data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "timestamp": self.timestamp,
            "signature_id": self.signature_id,
            "signature_name": self.signature_name,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "classification": self.classification,
            "priority": self.priority,
            "source": self.source,
        }


# Type for alert callback
AlertCallback = Callable[[IDSAlert], Awaitable[None]]


class BaseIDSSource(ABC):
    """Abstract base class for IDS alert sources.

    Implementations should watch for alerts from an IDS
    and invoke the callback for each alert.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Source name for identification."""
        ...

    @abstractmethod
    async def start(self, callback: AlertCallback) -> None:
        """Start monitoring for alerts.

        Args:
            callback: Async function to call for each alert
        """
        ...

    @abstractmethod
    async def stop(self) -> None:
        """Stop monitoring."""
        ...

    @abstractmethod
    def is_running(self) -> bool:
        """Check if source is currently running."""
        ...
