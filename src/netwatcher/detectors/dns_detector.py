"""DNS anomaly detection for DGA, tunneling, and query floods."""

from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from threading import RLock
from typing import Any

from .base import BaseDetector, DetectorAlert


@dataclass
class DNSQuery:
    """DNS query event."""
    timestamp: float
    src_ip: str
    query_name: str
    query_type: str | None = None
    response_ip: str | None = None


class DNSAnomalyDetector(BaseDetector):
    """Detects DNS-based anomalies.

    Detection capabilities:
    - Query flood: Excessive DNS queries from a single host
    - High entropy domains: Potential DGA or DNS tunneling
    - Suspicious TLDs: Known-abused top-level domains
    - Long subdomains: Potential data exfiltration via DNS

    Note: This detector requires DNS traffic to be visible.
    On encrypted DNS (DoH/DoT), detection will be limited.
    """

    # TLDs commonly abused for malicious purposes
    SUSPICIOUS_TLDS = {
        "tk", "ml", "ga", "cf", "gq",  # Free TLDs
        "top", "xyz", "club", "work", "buzz",
        "surf", "monster", "quest", "live",
    }

    def __init__(
        self,
        window_seconds: int = 60,
        query_threshold: int = 100,
        entropy_threshold: float = 3.5,
        subdomain_length_threshold: int = 50,
    ):
        """Initialize DNS detector.

        Args:
            window_seconds: Time window for query rate analysis
            query_threshold: Queries per window to trigger flood alert
            entropy_threshold: Shannon entropy above which domain is suspicious
            subdomain_length_threshold: Subdomain length triggering exfil alert
        """
        self.window_seconds = window_seconds
        self.query_threshold = query_threshold
        self.entropy_threshold = entropy_threshold
        self.subdomain_length_threshold = subdomain_length_threshold

        self._queries: dict[str, deque[DNSQuery]] = defaultdict(deque)
        self._lock = RLock()
        self._stats = {
            "total_queries": 0,
            "flood_alerts": 0,
            "entropy_alerts": 0,
            "suspicious_tld_alerts": 0,
            "exfil_alerts": 0,
        }

    @property
    def name(self) -> str:
        return "dns_anomaly"

    def observe(self, event: Any) -> list[DetectorAlert]:
        """Process a DNS query event."""
        # Accept DNSQuery directly or extract from PacketEvent
        if isinstance(event, DNSQuery):
            query = event
        elif hasattr(event, "dns_query"):
            query = event.dns_query
        else:
            return []  # Not a DNS event

        alerts = []
        now = time.time()

        with self._lock:
            self._stats["total_queries"] += 1

            # Add query to per-host queue
            host_queries = self._queries[query.src_ip]
            host_queries.append(query)

            # Prune old queries
            cutoff = now - self.window_seconds
            while host_queries and host_queries[0].timestamp < cutoff:
                host_queries.popleft()

            # Check for query flood
            if len(host_queries) >= self.query_threshold:
                alerts.append(self._flood_alert(query.src_ip, len(host_queries)))
                self._stats["flood_alerts"] += 1

            # Check domain for anomalies
            domain_alerts = self._analyze_domain(query)
            alerts.extend(domain_alerts)

        return alerts

    def _analyze_domain(self, query: DNSQuery) -> list[DetectorAlert]:
        """Analyze domain name for anomalies."""
        alerts = []
        domain = query.query_name.lower().rstrip(".")

        if not domain:
            return alerts

        parts = domain.split(".")
        if len(parts) < 2:
            return alerts

        tld = parts[-1]
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""

        # Check for suspicious TLD
        if tld in self.SUSPICIOUS_TLDS:
            alerts.append(DetectorAlert(
                alert_type="dns_suspicious_tld",
                title=f"Query to suspicious TLD from {query.src_ip}",
                src_ip=query.src_ip,
                severity=1,  # Low - just informational
                description=f"DNS query to .{tld} domain: {domain}",
                details={
                    "domain": domain,
                    "tld": tld,
                    "query_type": query.query_type,
                },
            ))
            self._stats["suspicious_tld_alerts"] += 1

        # Check subdomain entropy (DGA/tunneling detection)
        if subdomain:
            entropy = self._calculate_entropy(subdomain.replace(".", ""))
            if entropy > self.entropy_threshold:
                alerts.append(DetectorAlert(
                    alert_type="dns_high_entropy",
                    title=f"High-entropy DNS query from {query.src_ip}",
                    src_ip=query.src_ip,
                    severity=3,  # High - potential DGA or tunneling
                    description=f"Possible DGA or DNS tunneling detected",
                    details={
                        "domain": domain,
                        "subdomain": subdomain,
                        "entropy": round(entropy, 2),
                        "threshold": self.entropy_threshold,
                    },
                ))
                self._stats["entropy_alerts"] += 1

            # Check for excessively long subdomain (data exfiltration)
            if len(subdomain) > self.subdomain_length_threshold:
                alerts.append(DetectorAlert(
                    alert_type="dns_exfiltration",
                    title=f"Potential DNS exfiltration from {query.src_ip}",
                    src_ip=query.src_ip,
                    severity=3,  # High
                    description=f"Unusually long subdomain may indicate data exfiltration",
                    details={
                        "domain": domain,
                        "subdomain_length": len(subdomain),
                        "threshold": self.subdomain_length_threshold,
                    },
                ))
                self._stats["exfil_alerts"] += 1

        return alerts

    def _flood_alert(self, src_ip: str, query_count: int) -> DetectorAlert:
        """Generate query flood alert."""
        return DetectorAlert(
            alert_type="dns_flood",
            title=f"DNS query flood from {src_ip}",
            src_ip=src_ip,
            severity=2,  # Medium
            description=f"{query_count} DNS queries in {self.window_seconds}s",
            details={
                "query_count": query_count,
                "window_seconds": self.window_seconds,
                "threshold": self.query_threshold,
            },
        )

    @staticmethod
    def _calculate_entropy(s: str) -> float:
        """Calculate Shannon entropy of a string.

        Higher entropy indicates more randomness, which is
        characteristic of DGA domains and DNS tunneling.
        """
        if not s:
            return 0.0

        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1

        length = len(s)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    def snapshot(self) -> dict:
        """Return current detector state."""
        with self._lock:
            active_hosts = len(self._queries)
            total_queries_in_window = sum(len(q) for q in self._queries.values())

            return {
                "detector": self.name,
                "active_hosts": active_hosts,
                "queries_in_window": total_queries_in_window,
                "stats": dict(self._stats),
                "config": {
                    "window_seconds": self.window_seconds,
                    "query_threshold": self.query_threshold,
                    "entropy_threshold": self.entropy_threshold,
                },
            }

    def extract_dns_from_packet(self, packet_event: Any) -> DNSQuery | None:
        """Helper to extract DNS query from scapy packet.

        Call this from packet handler if you have raw packet access.
        """
        # This would need scapy import and DNS layer inspection
        # For now, return None - actual implementation depends on
        # how DNS packets are captured and parsed
        return None
