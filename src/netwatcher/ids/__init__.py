"""IDS integration for Snort and Suricata."""

from .base import BaseIDSSource, IDSAlert
from .suricata import SuricataEveSource
from .snort import SnortUnified2Source
from .correlator import AlertCorrelator

__all__ = [
    "BaseIDSSource",
    "IDSAlert",
    "SuricataEveSource",
    "SnortUnified2Source",
    "AlertCorrelator",
]
