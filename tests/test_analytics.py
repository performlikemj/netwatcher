import time

from netwatcher.analytics import PacketEvent, TrafficAnalyzer


def test_port_scan_detects_many_ports():
    analyzer = TrafficAnalyzer(window_seconds=10, portscan_port_threshold=5, bytes_spike_sigma=3)
    now = time.time()
    for i, port in enumerate(range(20, 25)):
        analyzer.observe(PacketEvent(timestamp=now + i * 0.5, src_ip="10.0.0.9", dst_ip="10.0.0.1", src_port=40000+i, dst_port=port, protocol="TCP", length=60))
    flags = analyzer.snapshot()
    assert any(alert["type"] == "port_scan" and alert["src_ip"] == "10.0.0.9" for alert in flags["alerts"])


def test_anomaly_bytes_spike():
    # Use lower thresholds for testing: min 5 samples, min 1000 bytes
    analyzer = TrafficAnalyzer(
        window_seconds=30,
        portscan_port_threshold=10,
        bytes_spike_sigma=2.5,
        bytes_spike_min_samples=5,
        bytes_spike_min_bytes=1000,
    )
    now = time.time()
    # baseline small packets (need at least min_samples)
    for i in range(10):
        analyzer.observe(PacketEvent(timestamp=now + i, src_ip="192.168.1.50", dst_ip="1.1.1.1", src_port=1234, dst_port=53, protocol="UDP", length=120))
    # spike packet - must exceed min_bytes threshold
    analyzer.observe(PacketEvent(timestamp=now + 11, src_ip="192.168.1.50", dst_ip="8.8.8.8", src_port=1234, dst_port=53, protocol="UDP", length=5000))
    flags = analyzer.snapshot()
    assert any(alert["type"] == "bytes_spike" and alert["src_ip"] == "192.168.1.50" for alert in flags["alerts"])


def test_bytes_spike_requires_min_samples():
    """Bytes spike should not trigger with too few packets."""
    analyzer = TrafficAnalyzer(
        window_seconds=30,
        bytes_spike_min_samples=10,
        bytes_spike_min_bytes=1000,
    )
    now = time.time()
    # Only 5 packets - below the threshold
    for i in range(4):
        analyzer.observe(PacketEvent(timestamp=now + i, src_ip="192.168.1.50", dst_ip="1.1.1.1", src_port=1234, dst_port=53, protocol="UDP", length=100))
    analyzer.observe(PacketEvent(timestamp=now + 5, src_ip="192.168.1.50", dst_ip="8.8.8.8", src_port=1234, dst_port=53, protocol="UDP", length=50000))
    flags = analyzer.snapshot()
    # Should NOT trigger because we don't have enough samples
    assert not any(alert["type"] == "bytes_spike" for alert in flags["alerts"])


def test_bytes_spike_requires_min_bytes():
    """Bytes spike should not trigger for small packets even if statistically anomalous."""
    analyzer = TrafficAnalyzer(
        window_seconds=30,
        bytes_spike_sigma=2.0,
        bytes_spike_min_samples=5,
        bytes_spike_min_bytes=10000,  # Require large packets
    )
    now = time.time()
    # Many tiny packets
    for i in range(10):
        analyzer.observe(PacketEvent(timestamp=now + i, src_ip="192.168.1.50", dst_ip="1.1.1.1", src_port=1234, dst_port=53, protocol="UDP", length=50))
    # "Spike" of 500 bytes - statistically anomalous but below min_bytes
    analyzer.observe(PacketEvent(timestamp=now + 11, src_ip="192.168.1.50", dst_ip="8.8.8.8", src_port=1234, dst_port=53, protocol="UDP", length=500))
    flags = analyzer.snapshot()
    # Should NOT trigger because max packet is below min_bytes threshold
    assert not any(alert["type"] == "bytes_spike" for alert in flags["alerts"])


def test_window_eviction():
    analyzer = TrafficAnalyzer(window_seconds=5, portscan_port_threshold=3, bytes_spike_sigma=2)
    now = time.time()
    analyzer.observe(PacketEvent(timestamp=now, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=1111, dst_port=80, protocol="TCP", length=1000))
    analyzer.observe(PacketEvent(timestamp=now + 6, src_ip="10.0.0.3", dst_ip="10.0.0.1", src_port=1112, dst_port=80, protocol="TCP", length=1000))
    snapshot = analyzer.snapshot()
    # first event should have aged out, so bytes_per_host should only contain second host
    assert "10.0.0.2" not in snapshot["bytes_per_host"]
    assert snapshot["bytes_per_host"].get("10.0.0.3") == 1000
