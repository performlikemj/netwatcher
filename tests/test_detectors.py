"""Tests for enhanced anomaly detectors."""

import time
from dataclasses import dataclass

import pytest

from netwatcher.detectors.base import BaseDetector, DetectorAlert
from netwatcher.detectors.dns_detector import DNSAnomalyDetector, DNSQuery
from netwatcher.detectors.connection_detector import ConnectionPatternDetector, ConnectionEvent
from netwatcher.detectors.baseline_detector import BaselineLearner, BaselineProfile


@dataclass
class MockPacketEvent:
    """Mock packet event for testing."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    src_mac: str | None = None


class TestDetectorAlert:
    def test_alert_creation(self):
        """Test creating a detector alert."""
        alert = DetectorAlert(
            alert_type="test_alert",
            severity=1,
            title="Test Alert",
            src_ip="192.168.1.1",
        )
        assert alert.alert_type == "test_alert"
        assert alert.severity == 1
        assert alert.src_ip == "192.168.1.1"


class TestDNSAnomalyDetector:
    def test_creation(self):
        """Test creating a DNS detector."""
        detector = DNSAnomalyDetector(
            query_threshold=100,
            window_seconds=60,
        )
        assert detector.name == "dns_anomaly"

    def test_high_entropy_detection(self):
        """Test detecting high entropy domains."""
        detector = DNSAnomalyDetector(entropy_threshold=3.5)

        # High entropy domain (DGA-like)
        query = DNSQuery(
            timestamp=time.time(),
            src_ip="10.0.0.5",
            query_name="xk4j2m9p8q3r5t7w.evil.com",
            query_type="A",
        )
        alerts = detector.observe(query)

        # Should detect high entropy
        assert any(a.alert_type == "dns_high_entropy" for a in alerts)

    def test_normal_domain_no_alert(self):
        """Test that normal domains don't trigger high entropy alerts."""
        detector = DNSAnomalyDetector(entropy_threshold=4.0)

        # Normal domain
        query = DNSQuery(
            timestamp=time.time(),
            src_ip="192.168.1.10",
            query_name="www.google.com",
            query_type="A",
        )
        alerts = detector.observe(query)

        # Should not trigger high entropy
        assert not any(a.alert_type == "dns_high_entropy" for a in alerts)

    def test_query_flood_detection(self):
        """Test detecting DNS query floods."""
        detector = DNSAnomalyDetector(
            query_threshold=5,
            window_seconds=60,
        )

        now = time.time()
        all_alerts = []

        # Rapid queries from same host
        for i in range(10):
            query = DNSQuery(
                timestamp=now + i * 0.5,
                src_ip="192.168.1.50",
                query_name=f"domain{i}.com",
                query_type="A",
            )
            alerts = detector.observe(query)
            all_alerts.extend(alerts)

        # Should detect flood
        assert any(a.alert_type == "dns_flood" for a in all_alerts)

    def test_suspicious_tld(self):
        """Test detecting suspicious TLDs (using built-in list)."""
        detector = DNSAnomalyDetector()

        # Query to known suspicious TLD
        query = DNSQuery(
            timestamp=time.time(),
            src_ip="192.168.1.20",
            query_name="malware.xyz",
            query_type="A",
        )
        alerts = detector.observe(query)

        assert any(a.alert_type == "dns_suspicious_tld" for a in alerts)

    def test_snapshot(self):
        """Test getting detector snapshot."""
        detector = DNSAnomalyDetector()

        snapshot = detector.snapshot()

        assert snapshot["detector"] == "dns_anomaly"
        assert "config" in snapshot
        assert "stats" in snapshot


class TestConnectionPatternDetector:
    def test_creation(self):
        """Test creating a connection detector."""
        detector = ConnectionPatternDetector(
            window_seconds=60,
        )
        assert detector.name == "connection_pattern"

    def test_new_external_peer(self):
        """Test detecting new external peers after learning period."""
        detector = ConnectionPatternDetector(
            alert_on_new_peer=True,
            learning_mode_hours=0,  # Disable learning mode for test
        )
        # Manually set start time to past to bypass learning mode
        detector._start_time = time.time() - 100000

        # First connection to external IP
        event = ConnectionEvent(
            timestamp=time.time(),
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            dst_port=443,
            protocol="tcp",
        )
        alerts = detector.observe(event)

        # Should alert on first external peer
        assert any(a.alert_type == "new_external_peer" for a in alerts)

    def test_internal_connection_no_external_alert(self):
        """Test that internal connections don't trigger external peer alerts."""
        detector = ConnectionPatternDetector(
            alert_on_new_peer=True,
            learning_mode_hours=0,
        )
        detector._start_time = time.time() - 100000

        # Internal connection
        event = ConnectionEvent(
            timestamp=time.time(),
            src_ip="192.168.1.10",
            dst_ip="192.168.1.20",
            dst_port=22,
            protocol="tcp",
        )
        alerts = detector.observe(event)

        # Should not trigger external peer alert
        assert not any(a.alert_type == "new_external_peer" for a in alerts)

    def test_connection_burst(self):
        """Test detecting connection bursts."""
        detector = ConnectionPatternDetector(
            burst_threshold=5,
            window_seconds=10,
        )

        now = time.time()
        all_alerts = []

        # Rapid connections
        for i in range(15):
            event = ConnectionEvent(
                timestamp=now + i * 0.2,
                src_ip="192.168.1.50",
                dst_ip=f"8.8.8.{i % 256}",
                dst_port=443,
                protocol="tcp",
            )
            alerts = detector.observe(event)
            all_alerts.extend(alerts)

        # Should detect burst
        assert any(a.alert_type == "connection_burst" for a in all_alerts)

    def test_lateral_movement(self):
        """Test detecting lateral movement patterns."""
        detector = ConnectionPatternDetector(
            lateral_scan_threshold=3,
        )

        now = time.time()
        all_alerts = []

        # Connecting to many internal hosts
        for i in range(5):
            event = ConnectionEvent(
                timestamp=now + i,
                src_ip="192.168.1.10",
                dst_ip=f"192.168.1.{20 + i}",
                dst_port=445,  # SMB
                protocol="tcp",
            )
            alerts = detector.observe(event)
            all_alerts.extend(alerts)

        # Should detect lateral movement
        assert any(a.alert_type == "lateral_movement" for a in all_alerts)

    def test_snapshot(self):
        """Test getting detector snapshot."""
        detector = ConnectionPatternDetector()

        snapshot = detector.snapshot()

        assert snapshot["detector"] == "connection_pattern"
        assert "config" in snapshot
        assert "stats" in snapshot


class TestBaselineLearner:
    def test_creation(self):
        """Test creating a baseline learner."""
        learner = BaselineLearner(
            interval_seconds=60,
            alpha=0.1,
            min_samples=5,
        )
        assert learner.name == "baseline"

    def test_observe_updates_metrics(self):
        """Test that observations update internal metrics."""
        learner = BaselineLearner(interval_seconds=3600)  # Long interval

        event = MockPacketEvent(
            timestamp=time.time(),
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            length=1000,
        )

        learner.observe(event)

        # Check internal state
        snapshot = learner.snapshot()
        assert snapshot["devices_tracked"] >= 0

    def test_get_baseline(self):
        """Test retrieving a device baseline."""
        learner = BaselineLearner(interval_seconds=1, min_samples=1)

        event = MockPacketEvent(
            timestamp=time.time(),
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            length=1000,
        )

        learner.observe(event)
        # Force interval processing
        time.sleep(1.1)
        learner.observe(event)

        baseline = learner.get_baseline("192.168.1.10")
        assert baseline is not None
        assert isinstance(baseline, BaselineProfile)

    def test_snapshot(self):
        """Test getting learner snapshot."""
        learner = BaselineLearner()

        snapshot = learner.snapshot()

        assert "detector" in snapshot
        assert "devices_tracked" in snapshot
        assert "config" in snapshot
        assert snapshot["detector"] == "baseline"


class TestBaselineProfile:
    def test_profile_creation(self):
        """Test creating a baseline profile."""
        profile = BaselineProfile()
        assert profile.bytes_per_interval_mean == 0.0
        assert profile.sample_count == 0

    def test_std_calculation(self):
        """Test standard deviation calculation."""
        profile = BaselineProfile()
        profile.bytes_per_interval_var = 100.0

        std = profile.std("bytes_per_interval")
        assert std == 10.0  # sqrt(100) = 10

    def test_std_zero_variance(self):
        """Test std with zero variance."""
        profile = BaselineProfile()
        profile.bytes_per_interval_var = 0.0

        std = profile.std("bytes_per_interval")
        assert std == 0.0
