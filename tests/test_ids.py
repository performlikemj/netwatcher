"""Tests for IDS integration (Snort/Suricata)."""

import asyncio
import json
import os
import tempfile
import time

import pytest

from netwatcher.ids.base import BaseIDSSource, IDSAlert
from netwatcher.ids.suricata import SuricataEveSource
from netwatcher.ids.snort import SnortAlertFastSource, _int_to_ip, _proto_num_to_name
from netwatcher.ids.correlator import AlertCorrelator, EnrichedAlert


@pytest.fixture
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


class TestIDSAlert:
    def test_alert_creation(self):
        """Test creating an IDS alert."""
        alert = IDSAlert(
            timestamp=time.time(),
            signature_id=1000001,
            signature_name="ET MALWARE Known Botnet",
            src_ip="192.168.1.100",
            dst_ip="1.2.3.4",
            source="suricata",
            priority=1,
            classification="trojan-activity",
        )
        assert alert.signature_id == 1000001
        assert alert.source == "suricata"
        assert alert.priority == 1

    def test_alert_to_dict(self):
        """Test converting alert to dictionary."""
        alert = IDSAlert(
            timestamp=1234567890.0,
            signature_id=2000001,
            signature_name="Test Signature",
            src_ip="10.0.0.1",
            dst_ip="8.8.8.8",
            src_port=54321,
            dst_port=443,
            protocol="tcp",
            source="snort",
        )
        d = alert.to_dict()
        assert d["timestamp"] == 1234567890.0
        assert d["signature_id"] == 2000001
        assert d["protocol"] == "tcp"
        assert d["source"] == "snort"


class TestSnortHelpers:
    def test_int_to_ip(self):
        """Test converting integer IP to string."""
        # 192.168.1.1 = (192 << 24) + (168 << 16) + (1 << 8) + 1
        ip_int = (192 << 24) + (168 << 16) + (1 << 8) + 1
        assert _int_to_ip(ip_int) == "192.168.1.1"

        # 0 should return 0.0.0.0
        assert _int_to_ip(0) == "0.0.0.0"

        # 8.8.8.8
        ip_int = (8 << 24) + (8 << 16) + (8 << 8) + 8
        assert _int_to_ip(ip_int) == "8.8.8.8"

    def test_proto_num_to_name(self):
        """Test converting protocol number to name."""
        assert _proto_num_to_name(1) == "icmp"
        assert _proto_num_to_name(6) == "tcp"
        assert _proto_num_to_name(17) == "udp"
        assert _proto_num_to_name(47) == "47"  # Unknown protocol


class TestSnortAlertFastSource:
    @pytest.fixture
    def temp_alert_file(self):
        """Create a temporary alert file."""
        fd, path = tempfile.mkstemp(suffix=".alert")
        os.close(fd)
        yield path
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    def test_parse_line(self):
        """Test parsing a single alert_fast line."""
        source = SnortAlertFastSource()

        line = '01/15-10:30:45.123456  [**] [1:2000001:1] ET MALWARE Known Botnet [**] [Priority: 1] {TCP} 192.168.1.100:12345 -> 10.0.0.1:80'

        alert = source._parse_line(line)

        assert alert is not None
        assert alert.signature_id == 2000001
        assert alert.signature_name == "ET MALWARE Known Botnet"
        assert alert.priority == 1
        assert alert.protocol == "tcp"
        assert alert.src_ip == "192.168.1.100"
        assert alert.src_port == 12345
        assert alert.dst_ip == "10.0.0.1"
        assert alert.dst_port == 80

    def test_parse_line_invalid(self):
        """Test parsing invalid line returns None."""
        source = SnortAlertFastSource()

        # Invalid format
        result = source._parse_line("not a valid alert line")
        assert result is None

        # Empty line
        result = source._parse_line("")
        assert result is None

    def test_parse_endpoint(self):
        """Test parsing IP:port endpoint."""
        assert SnortAlertFastSource._parse_endpoint("192.168.1.1:8080") == ("192.168.1.1", 8080)
        assert SnortAlertFastSource._parse_endpoint("10.0.0.1") == ("10.0.0.1", None)


class TestSuricataEveSource:
    @pytest.fixture
    def temp_eve_file(self):
        """Create a temporary eve.json file."""
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        yield path
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    def test_process_event_filters_non_alerts(self, event_loop):
        """Test that non-alert events are filtered."""
        source = SuricataEveSource()
        source._callback = None  # No callback

        async def run_test():
            # Non-alert event should be ignored
            event = {
                "event_type": "dns",
                "timestamp": "2024-01-15T10:30:45.123456+0000",
                "src_ip": "192.168.1.10",
            }
            await source._process_event(event)
            # Should complete without error

        event_loop.run_until_complete(run_test())

    def test_process_alert_event(self, event_loop):
        """Test processing an alert event."""
        source = SuricataEveSource(min_priority=3)
        received_alerts = []

        async def callback(alert: IDSAlert):
            received_alerts.append(alert)

        source._callback = callback

        async def run_test():
            event = {
                "event_type": "alert",
                "timestamp": "2024-01-15T10:30:45.123456+0000",
                "src_ip": "192.168.1.100",
                "dest_ip": "10.0.0.1",
                "src_port": 54321,
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2000001,
                    "signature": "ET MALWARE Test",
                    "severity": 1,
                    "category": "trojan-activity",
                },
            }
            await source._process_event(event)
            return received_alerts

        alerts = event_loop.run_until_complete(run_test())
        assert len(alerts) == 1
        assert alerts[0].signature_id == 2000001
        assert alerts[0].source == "suricata"

    def test_priority_filtering(self, event_loop):
        """Test that low priority alerts are filtered."""
        source = SuricataEveSource(min_priority=2)  # Only priority 1-2
        received_alerts = []

        async def callback(alert: IDSAlert):
            received_alerts.append(alert)

        source._callback = callback

        async def run_test():
            # High priority (1) - should pass
            high_priority = {
                "event_type": "alert",
                "timestamp": "2024-01-15T10:30:45.123456+0000",
                "src_ip": "1.1.1.1",
                "dest_ip": "2.2.2.2",
                "alert": {"signature_id": 1, "signature": "High", "severity": 1},
            }
            await source._process_event(high_priority)

            # Low priority (3) - should be filtered
            low_priority = {
                "event_type": "alert",
                "timestamp": "2024-01-15T10:30:46.123456+0000",
                "src_ip": "1.1.1.1",
                "dest_ip": "2.2.2.2",
                "alert": {"signature_id": 2, "signature": "Low", "severity": 3},
            }
            await source._process_event(low_priority)

            return received_alerts

        alerts = event_loop.run_until_complete(run_test())
        assert len(alerts) == 1
        assert alerts[0].signature_name == "High"


class TestEnrichedAlert:
    def test_enriched_alert_to_dict(self):
        """Test converting enriched alert to dictionary."""
        base_alert = IDSAlert(
            timestamp=time.time(),
            signature_id=1000,
            signature_name="Test Alert",
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            source="suricata",
        )

        enriched = EnrichedAlert(
            alert=base_alert,
            src_device_mac="AA:BB:CC:DD:EE:FF",
            src_device_vendor="Apple",
            src_device_label="iPhone",
            is_internal_src=True,
            is_internal_dst=False,
        )

        d = enriched.to_dict()
        assert d["signature_id"] == 1000
        assert d["src_device"]["mac"] == "AA:BB:CC:DD:EE:FF"
        assert d["src_device"]["is_internal"] is True
        assert d["dst_device"] is None


class TestAlertCorrelator:
    def test_add_source(self):
        """Test adding an IDS source."""
        correlator = AlertCorrelator()

        # Create a mock source
        class MockSource(BaseIDSSource):
            @property
            def name(self):
                return "mock"

            async def start(self, callback):
                pass

            async def stop(self):
                pass

            def is_running(self):
                return False

        source = MockSource()
        correlator.add_source(source)

        stats = correlator.get_stats()
        assert len(stats["sources"]) == 1
        assert stats["sources"][0]["name"] == "mock"

    def test_is_internal(self):
        """Test internal network checking."""
        correlator = AlertCorrelator(
            internal_networks=["192.168.0.0/16", "10.0.0.0/8"]
        )

        assert correlator._is_internal("192.168.1.1") is True
        assert correlator._is_internal("10.0.0.1") is True
        assert correlator._is_internal("8.8.8.8") is False
        assert correlator._is_internal("172.16.0.1") is False  # Not in our list

    def test_priority_to_severity(self):
        """Test IDS priority to Alert severity int conversion.

        Priority 1 is most severe (maps to severity 4); priority 4+ maps to 1.
        """
        correlator = AlertCorrelator()

        assert correlator._priority_to_severity(1) == 4
        assert correlator._priority_to_severity(2) == 3
        assert correlator._priority_to_severity(3) == 2
        assert correlator._priority_to_severity(4) == 1
        assert correlator._priority_to_severity(5) == 1

    def test_get_stats(self):
        """Test getting correlator statistics."""
        correlator = AlertCorrelator()

        stats = correlator.get_stats()
        assert "running" in stats
        assert "sources" in stats
        assert "recent_alerts" in stats
        assert "cache_size" in stats

    def test_enrich_alert(self, event_loop):
        """Test enriching an alert with context."""
        correlator = AlertCorrelator(
            internal_networks=["192.168.0.0/16"]
        )

        # Pre-populate IP cache
        correlator._ip_device_cache = {
            "192.168.1.10": {
                "mac": "AA:BB:CC:DD:EE:FF",
                "vendor": "Apple",
                "label": "Test Device",
            }
        }

        async def run_test():
            alert = IDSAlert(
                timestamp=time.time(),
                signature_id=1000,
                signature_name="Test",
                src_ip="192.168.1.10",
                dst_ip="8.8.8.8",
                source="suricata",
            )
            enriched = await correlator._enrich_alert(alert)
            return enriched

        enriched = event_loop.run_until_complete(run_test())

        assert enriched.src_device_mac == "AA:BB:CC:DD:EE:FF"
        assert enriched.src_device_vendor == "Apple"
        assert enriched.is_internal_src is True
        assert enriched.is_internal_dst is False

    def test_handle_alert_tracks_stats(self, event_loop):
        """Test that handling alerts updates statistics."""
        correlator = AlertCorrelator()
        received = []

        async def callback(alert):
            received.append(alert)

        correlator._callback = callback
        correlator._running = True

        async def run_test():
            alert = IDSAlert(
                timestamp=time.time(),
                signature_id=1000,
                signature_name="Test",
                src_ip="1.1.1.1",
                dst_ip="2.2.2.2",
                source="test_source",
            )
            await correlator._handle_alert(alert)
            return correlator._alert_counts["test_source"]

        count = event_loop.run_until_complete(run_test())
        assert count == 1
        assert len(received) == 1


class TestCreateCorrelatorFromConfig:
    def test_disabled_config(self, event_loop):
        """Test creating correlator with IDS disabled."""
        from netwatcher.ids.correlator import create_correlator_from_config

        config = {"ids": {"enabled": False}}

        async def run_test():
            correlator = await create_correlator_from_config(config)
            return correlator

        correlator = event_loop.run_until_complete(run_test())
        assert len(correlator._sources) == 0

    def test_suricata_config(self, event_loop):
        """Test creating correlator with Suricata source."""
        from netwatcher.ids.correlator import create_correlator_from_config

        config = {
            "ids": {
                "enabled": True,
                "source": "suricata_eve",
                "suricata": {
                    "eve_path": "/tmp/test_eve.json",
                },
                "min_priority": 2,
            }
        }

        async def run_test():
            correlator = await create_correlator_from_config(config)
            return correlator

        correlator = event_loop.run_until_complete(run_test())
        assert len(correlator._sources) == 1
        assert correlator._sources[0].name == "suricata_eve"

    def test_snort_fast_config(self, event_loop):
        """Test creating correlator with Snort fast source."""
        from netwatcher.ids.correlator import create_correlator_from_config

        config = {
            "ids": {
                "enabled": True,
                "source": "snort_fast",
                "snort": {
                    "alert_file": "/tmp/test_alert",
                },
            }
        }

        async def run_test():
            correlator = await create_correlator_from_config(config)
            return correlator

        correlator = event_loop.run_until_complete(run_test())
        assert len(correlator._sources) == 1
        assert correlator._sources[0].name == "snort_fast"


class TestApiIdsWiring:
    """Tests for the api.py startup glue that builds/wires the correlator."""

    def test_build_ids_config_reflects_settings(self):
        import netwatcher.api as api

        cfg = api._build_ids_config()["ids"]
        assert cfg["enabled"] == api.settings.ids_enabled
        assert cfg["source"] == api.settings.ids_source
        assert cfg["suricata"]["eve_path"] == api.settings.ids_suricata_eve_path
        assert cfg["snort"]["spool_dir"] == api.settings.ids_snort_spool_dir
        assert cfg["snort"]["prefix"] == api.settings.ids_snort_prefix
        assert cfg["snort"]["alert_file"] == api.settings.ids_snort_alert_file
        assert cfg["correlation_window"] == api.settings.ids_correlation_window
        assert cfg["min_priority"] == api.settings.ids_min_priority

    def test_config_builds_suricata_source(self, event_loop):
        import netwatcher.api as api
        from netwatcher.ids.correlator import create_correlator_from_config

        config = {
            "ids": {
                "enabled": True,
                "source": "suricata_eve",
                "suricata": {"eve_path": "/tmp/eve.json"},
                "min_priority": 2,
                "correlation_window": 7.0,
            }
        }

        async def run_test():
            return await create_correlator_from_config(config)

        correlator = event_loop.run_until_complete(run_test())
        assert len(correlator._sources) == 1
        assert correlator._sources[0].name == "suricata_eve"
        assert correlator.correlation_window == 7.0


class TestCorrelatorRealRepositories:
    """Regression tests wiring the correlator to the REAL repositories.

    These would have caught the API drift the mock-based tests missed:
    AlertRepository.create takes a single Alert dataclass (int severity,
    raw_data JSON), ConnectionRepository exposes get_for_host, and
    DeviceRepository.get_all returns Device dataclasses.
    """

    def _make_repos(self, temp_db_path, event_loop):
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import (
            AlertRepository,
            DeviceRepository,
            ConnectionRepository,
        )

        db = Database(temp_db_path)
        event_loop.run_until_complete(db.initialize())
        return (
            db,
            AlertRepository(db),
            DeviceRepository(db),
            ConnectionRepository(db),
        )

    def test_handle_alert_persists_row(self, temp_db_path, event_loop):
        """An IDS alert run through the correlator lands in the alerts table."""
        db, alert_repo, device_repo, conn_repo = self._make_repos(temp_db_path, event_loop)
        correlator = AlertCorrelator(
            alert_repo=alert_repo,
            device_repo=device_repo,
            connection_repo=conn_repo,
        )
        correlator._running = True

        async def run_test():
            alert = IDSAlert(
                timestamp=time.time(),
                signature_id=2000001,
                signature_name="ET MALWARE Test Signature",
                src_ip="192.168.1.100",
                dst_ip="1.2.3.4",
                src_port=54321,
                dst_port=443,
                protocol="tcp",
                source="suricata",
                priority=1,
                classification="trojan-activity",
                raw_data={"category": "A Network Trojan was detected"},
            )
            await correlator._handle_alert(alert)
            return await alert_repo.search(alert_type="ids_suricata")

        rows = event_loop.run_until_complete(run_test())
        event_loop.run_until_complete(db.close())

        assert len(rows) == 1
        row = rows[0]
        # Priority 1 (most severe) maps to severity int 4.
        assert row.severity == 4
        assert row.alert_type == "ids_suricata"
        assert row.src_ip == "192.168.1.100"
        assert row.dst_ip == "1.2.3.4"
        assert row.protocol == "tcp"
        # Enrichment context is stored in raw_data (JSON column), not "metadata".
        assert row.raw_data["signature_id"] == 2000001
        assert row.raw_data["signature_name"] == "ET MALWARE Test Signature"
        assert row.raw_data["classification"] == "trojan-activity"
        assert row.raw_data["category"] == "A Network Trojan was detected"

    def test_refresh_ip_cache_real_device_repo(self, temp_db_path, event_loop):
        """Cache refresh reads Device dataclasses and their IP list."""
        db, alert_repo, device_repo, conn_repo = self._make_repos(temp_db_path, event_loop)
        correlator = AlertCorrelator(device_repo=device_repo)

        async def run_test():
            from netwatcher.storage.repositories import Device

            device_id = await device_repo.upsert(Device(
                mac="AA:BB:CC:DD:EE:FF",
                vendor="Apple",
                user_label="iPhone",
            ))
            await device_repo.add_ip(device_id, "192.168.1.10", time.time())
            await correlator._refresh_ip_cache()

        event_loop.run_until_complete(run_test())
        event_loop.run_until_complete(db.close())

        assert "192.168.1.10" in correlator._ip_device_cache
        entry = correlator._ip_device_cache["192.168.1.10"]
        assert entry["mac"] == "AA:BB:CC:DD:EE:FF"
        assert entry["vendor"] == "Apple"
        assert entry["label"] == "iPhone"

    def test_enrich_pulls_related_connections(self, temp_db_path, event_loop):
        """Enrichment fetches host connections and filters by the window."""
        db, alert_repo, device_repo, conn_repo = self._make_repos(temp_db_path, event_loop)
        correlator = AlertCorrelator(connection_repo=conn_repo, correlation_window=5.0)
        now = time.time()

        async def run_test():
            from netwatcher.storage.repositories import Connection

            # In-window connection should be included.
            await conn_repo.record(Connection(
                src_ip="192.168.1.100",
                dst_ip="1.2.3.4",
                protocol="tcp",
                start_time=now,
                dst_port=443,
                bytes_sent=500,
                packet_count=3,
            ))
            # Out-of-window connection (1 hour earlier) should be excluded.
            await conn_repo.record(Connection(
                src_ip="192.168.1.100",
                dst_ip="5.6.7.8",
                protocol="tcp",
                start_time=now - 3600,
                dst_port=80,
                bytes_sent=100,
                packet_count=1,
            ))
            alert = IDSAlert(
                timestamp=now,
                signature_id=1,
                signature_name="Test",
                src_ip="192.168.1.100",
                dst_ip="1.2.3.4",
                source="suricata",
            )
            return await correlator._enrich_alert(alert)

        enriched = event_loop.run_until_complete(run_test())
        event_loop.run_until_complete(db.close())

        assert len(enriched.related_connections) == 1
        assert enriched.related_connections[0]["dst_ip"] == "1.2.3.4"
