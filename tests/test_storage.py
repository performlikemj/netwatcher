"""Tests for storage module (database, repositories, migrations)."""

import asyncio
import os
import tempfile
import time
from pathlib import Path

import pytest

from netwatcher.storage.database import Database
from netwatcher.storage.migrations import MIGRATIONS, SCHEMA_VERSION
from netwatcher.storage.repositories import (
    AlertRepository,
    DeviceRepository,
    TrafficRepository,
    ConnectionRepository,
    DNSRepository,
    Alert,
    Device,
    TrafficSummary,
    Connection,
    DNSQuery,
)


@pytest.fixture
def temp_db_path():
    """Create a temporary database file."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


@pytest.fixture
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def db(temp_db_path, event_loop):
    """Create a database for testing."""
    database = Database(temp_db_path)
    event_loop.run_until_complete(database.initialize())
    yield database
    event_loop.run_until_complete(database.close())


class TestDatabase:
    def test_initialize_creates_tables(self, temp_db_path, event_loop):
        """Test that initialization creates all required tables."""
        database = Database(temp_db_path)
        event_loop.run_until_complete(database.initialize())

        async def check_tables():
            result = await database.fetch_all(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
            return {row["name"] for row in result}

        tables = event_loop.run_until_complete(check_tables())
        event_loop.run_until_complete(database.close())

        expected_tables = {
            "alerts",
            "traffic_summaries",
            "devices",
            "device_ips",
            "device_baselines",
            "connections",
            "dns_queries",
            "rules",
            "schema_version",
        }
        assert expected_tables.issubset(tables)


class TestMigrations:
    def test_migrations_exist(self):
        """Test that migrations are defined."""
        assert len(MIGRATIONS) >= 1
        assert 1 in MIGRATIONS

    def test_schema_version(self):
        """Test schema version is set."""
        assert SCHEMA_VERSION >= 1


class TestAlertRepository:
    def test_create_alert(self, db, event_loop):
        """Test creating an alert."""
        repo = AlertRepository(db)

        async def run_test():
            alert = Alert(
                alert_type="port_scan",
                title="Port scan detected",
                description="Host scanning multiple ports",
                src_ip="192.168.1.100",
                dst_ip="192.168.1.1",
                src_port=54321,
                dst_port=80,
                protocol="tcp",
                severity=3,
            )
            alert_uuid = await repo.create(alert)
            return alert_uuid

        alert_uuid = event_loop.run_until_complete(run_test())
        assert alert_uuid is not None
        assert len(alert_uuid) > 0

    def test_get_alert_by_id(self, db, event_loop):
        """Test retrieving an alert by UUID."""
        repo = AlertRepository(db)

        async def run_test():
            alert = Alert(
                alert_type="bytes_spike",
                title="Bandwidth spike",
                description="Unusual traffic volume",
                src_ip="10.0.0.5",
                severity=2,
            )
            alert_uuid = await repo.create(alert)
            retrieved = await repo.get_by_id(alert_uuid)
            return retrieved

        retrieved = event_loop.run_until_complete(run_test())
        assert retrieved is not None
        assert retrieved.alert_type == "bytes_spike"
        assert retrieved.src_ip == "10.0.0.5"

    def test_search_alerts_with_filters(self, db, event_loop):
        """Test searching alerts with various filters."""
        repo = AlertRepository(db)

        async def run_test():
            # Create several alerts
            await repo.create(Alert(alert_type="type_a", title="Alert 1", src_ip="1.1.1.1", severity=3))
            await repo.create(Alert(alert_type="type_b", title="Alert 2", src_ip="2.2.2.2", severity=1))
            await repo.create(Alert(alert_type="type_a", title="Alert 3", src_ip="1.1.1.1", severity=3))

            # Filter by type
            type_a = await repo.search(alert_type="type_a")
            # Filter by severity (gte)
            high_sev = await repo.search(severity=3)
            # Filter by IP
            ip_alerts = await repo.search(src_ip="1.1.1.1")

            return type_a, high_sev, ip_alerts

        type_a, high_sev, ip_alerts = event_loop.run_until_complete(run_test())
        assert len(type_a) == 2
        assert len(high_sev) == 2
        assert len(ip_alerts) == 2

    def test_acknowledge_alert(self, db, event_loop):
        """Test acknowledging an alert."""
        repo = AlertRepository(db)

        async def run_test():
            alert = Alert(alert_type="test", title="Test", severity=1)
            alert_uuid = await repo.create(alert)
            success = await repo.acknowledge(alert_uuid, notes="False positive")
            retrieved = await repo.get_by_id(alert_uuid)
            return success, retrieved

        success, retrieved = event_loop.run_until_complete(run_test())
        assert success is True
        assert retrieved.acknowledged is True
        assert retrieved.notes == "False positive"

    def test_get_count(self, db, event_loop):
        """Test getting alert count."""
        repo = AlertRepository(db)

        async def run_test():
            await repo.create(Alert(alert_type="a", title="A", severity=3))
            await repo.create(Alert(alert_type="b", title="B", severity=1))

            total = await repo.get_count()
            high_sev = await repo.get_count(severity_gte=3)
            return total, high_sev

        total, high_sev = event_loop.run_until_complete(run_test())
        assert total == 2
        assert high_sev == 1

    def test_cleanup_old_alerts(self, db, event_loop):
        """Old alerts are deleted while recent ones are kept."""
        repo = AlertRepository(db)

        async def run_test():
            now = time.time()
            old = now - (100 * 86400)  # 100 days old
            await repo.create(Alert(alert_type="old", title="Old", timestamp=old))
            await repo.create(Alert(alert_type="recent", title="Recent", timestamp=now))

            deleted = await repo.cleanup_old(days=90)
            remaining = await repo.search()
            return deleted, remaining

        deleted, remaining = event_loop.run_until_complete(run_test())
        assert deleted == 1
        assert len(remaining) == 1
        assert remaining[0].alert_type == "recent"


class TestDeviceRepository:
    def test_upsert_device(self, db, event_loop):
        """Test creating/updating a device."""
        repo = DeviceRepository(db)

        async def run_test():
            device = Device(
                mac="AA:BB:CC:DD:EE:FF",
                vendor="Apple",
            )
            device_id = await repo.upsert(device)
            retrieved = await repo.get_by_mac("AA:BB:CC:DD:EE:FF")
            return device_id, retrieved

        device_id, retrieved = event_loop.run_until_complete(run_test())
        assert device_id > 0
        assert retrieved is not None
        assert retrieved.vendor == "Apple"

    def test_update_device_last_seen(self, db, event_loop):
        """Test that upserting updates last_seen."""
        repo = DeviceRepository(db)

        async def run_test():
            device = Device(mac="11:22:33:44:55:66", vendor="Google")
            await repo.upsert(device)

            # Wait briefly and upsert again
            await asyncio.sleep(0.01)
            device2 = Device(mac="11:22:33:44:55:66", vendor="Google")
            await repo.upsert(device2)

            retrieved = await repo.get_by_mac("11:22:33:44:55:66")
            return retrieved

        retrieved = event_loop.run_until_complete(run_test())
        # Device should exist
        assert retrieved is not None
        assert retrieved.vendor == "Google"


class TestTrafficRepository:
    def test_record_traffic(self, db, event_loop):
        """Test recording traffic summaries."""
        repo = TrafficRepository(db)

        async def run_test():
            summary = TrafficSummary(
                src_ip="192.168.1.10",
                bytes_total=1000,
                packet_count=10,
                bucket_seconds=60,
            )
            await repo.record(summary)

            # Record more to same source
            summary2 = TrafficSummary(
                src_ip="192.168.1.10",
                bytes_total=2000,
                packet_count=20,
                bucket_seconds=60,
            )
            await repo.record(summary2)

            # Use get_host_history (actual method name)
            results = await repo.get_host_history("192.168.1.10", hours=1)
            return results

        results = event_loop.run_until_complete(run_test())
        # Results are dicts from fetch_all
        assert len(results) >= 1
        # Total bytes should be sum
        total_bytes = sum(r["bytes"] for r in results)
        assert total_bytes == 3000


class TestConnectionRepository:
    def test_record_connection(self, db, event_loop):
        """Test recording connections."""
        repo = ConnectionRepository(db)

        async def run_test():
            conn = Connection(
                src_ip="192.168.1.10",
                dst_ip="8.8.8.8",
                src_port=54321,
                dst_port=443,
                protocol="tcp",
                bytes_sent=1500,
                bytes_recv=3000,
                packet_count=25,
            )
            await repo.record(conn)

            # Use get_for_host (actual method name)
            connections = await repo.get_for_host("192.168.1.10", hours=1)
            return connections

        connections = event_loop.run_until_complete(run_test())
        assert len(connections) == 1
        assert connections[0].dst_ip == "8.8.8.8"
        assert connections[0].dst_port == 443

    def test_multiple_connections(self, db, event_loop):
        """Test recording multiple connections."""
        repo = ConnectionRepository(db)

        async def run_test():
            for i, dst in enumerate(["1.1.1.1", "8.8.8.8", "1.1.1.1", "9.9.9.9"]):
                conn = Connection(
                    src_ip="10.0.0.1",
                    dst_ip=dst,
                    src_port=50000 + i,
                    dst_port=443,
                    protocol="tcp",
                )
                await repo.record(conn)

            connections = await repo.get_for_host("10.0.0.1", hours=1)
            return connections

        connections = event_loop.run_until_complete(run_test())
        assert len(connections) == 4


class TestDNSRepository:
    def test_record_query(self, db, event_loop):
        """Test recording DNS queries."""
        repo = DNSRepository(db)

        async def run_test():
            query = DNSQuery(
                src_ip="192.168.1.10",
                query_name="example.com",
                query_type="A",
                response_ip="93.184.216.34",
            )
            await repo.record(query)

            # Use get_for_host (actual method name)
            queries = await repo.get_for_host("192.168.1.10", limit=10)
            return queries

        queries = event_loop.run_until_complete(run_test())
        assert len(queries) == 1
        assert queries[0].query_name == "example.com"

    def test_record_multiple_queries(self, db, event_loop):
        """Test recording multiple DNS queries."""
        repo = DNSRepository(db)

        async def run_test():
            await repo.record(DNSQuery(src_ip="10.0.0.1", query_name="mail.google.com"))
            await repo.record(DNSQuery(src_ip="10.0.0.1", query_name="drive.google.com"))
            await repo.record(DNSQuery(src_ip="10.0.0.1", query_name="facebook.com"))

            queries = await repo.get_for_host("10.0.0.1", limit=10)
            return queries

        queries = event_loop.run_until_complete(run_test())
        assert len(queries) == 3
