"""Base classes for detection modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
import time


@dataclass
class DetectorAlert:
    """Standardized alert from any detector."""
    alert_type: str
    title: str
    src_ip: str
    severity: int = 2  # 1=low, 2=medium, 3=high, 4=critical
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    description: str | None = None
    details: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class BaseDetector(ABC):
    """Abstract base class for all detectors.

    Detectors analyze network events and generate alerts when
    anomalous behavior is detected.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Detector name for logging and identification."""
        ...

    @abstractmethod
    def observe(self, event: Any) -> list[DetectorAlert]:
        """Process an event and return any generated alerts.

        Args:
            event: Network event to analyze (PacketEvent or similar)

        Returns:
            List of alerts generated (empty if no anomaly detected)
        """
        ...

    @abstractmethod
    def snapshot(self) -> dict:
        """Return current detector state for debugging/monitoring.

        Returns:
            Dictionary with detector-specific metrics and state
        """
        ...
