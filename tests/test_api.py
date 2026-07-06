"""Tests for API endpoints."""

import asyncio
import json
import os
import tempfile
import time

import pytest
from fastapi.testclient import TestClient

# Import will be done after we ensure the app is importable
# from netwatcher.api import app


@pytest.fixture
def temp_db():
    """Create a temporary database for testing."""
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


class TestHealthEndpoint:
    def test_healthz(self):
        """Test health check endpoint."""
        from netwatcher.api import app

        client = TestClient(app)
        response = client.get("/healthz")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"


class TestAlertEndpoints:
    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        """Create test client with database initialized."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import AlertRepository, Alert

        # Initialize database
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        # Set module-level globals that the API uses
        api_module.db = db
        api_module.alert_repo = AlertRepository(db)

        client = TestClient(app)
        yield client, api_module.alert_repo

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.alert_repo = None

    def test_list_alerts_empty(self, client_with_db):
        """Test listing alerts when empty."""
        client, _ = client_with_db
        response = client.get("/api/alerts")

        assert response.status_code == 200
        data = response.json()
        assert data["alerts"] == []
        assert data["total"] == 0

    def test_list_alerts_with_data(self, client_with_db, event_loop):
        """Test listing alerts with data."""
        from netwatcher.storage.repositories import Alert
        client, alert_repo = client_with_db

        # Create some alerts
        async def create_alerts():
            await alert_repo.create(Alert(alert_type="type_a", title="Alert 1", severity=3, src_ip="1.1.1.1"))
            await alert_repo.create(Alert(alert_type="type_b", title="Alert 2", severity=1, src_ip="2.2.2.2"))

        event_loop.run_until_complete(create_alerts())

        response = client.get("/api/alerts")

        assert response.status_code == 200
        data = response.json()
        assert len(data["alerts"]) == 2
        assert data["total"] == 2

    def test_list_alerts_with_filters(self, client_with_db, event_loop):
        """Test listing alerts with filters."""
        from netwatcher.storage.repositories import Alert
        client, alert_repo = client_with_db

        async def create_alerts():
            await alert_repo.create(Alert(alert_type="port_scan", title="Port Scan", severity=3, src_ip="1.1.1.1"))
            await alert_repo.create(Alert(alert_type="bytes_spike", title="Spike", severity=1, src_ip="2.2.2.2"))
            await alert_repo.create(Alert(alert_type="port_scan", title="Port Scan 2", severity=3, src_ip="3.3.3.3"))

        event_loop.run_until_complete(create_alerts())

        # Filter by type
        response = client.get("/api/alerts?alert_type=port_scan")
        data = response.json()
        assert len(data["alerts"]) == 2

        # Filter by severity
        response = client.get("/api/alerts?severity=3")
        data = response.json()
        assert len(data["alerts"]) == 2

    def test_get_alert_by_id(self, client_with_db, event_loop):
        """Test getting a single alert by ID."""
        from netwatcher.storage.repositories import Alert
        client, alert_repo = client_with_db

        async def create_alert():
            return await alert_repo.create(Alert(
                alert_type="test_type",
                title="Test Alert",
                description="Description",
                severity=2,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2"
            ))

        alert_uuid = event_loop.run_until_complete(create_alert())

        response = client.get(f"/api/alerts/{alert_uuid}")

        assert response.status_code == 200
        data = response.json()
        assert data["alert_uuid"] == alert_uuid
        assert data["alert_type"] == "test_type"

    def test_get_alert_not_found(self, client_with_db):
        """Test getting non-existent alert."""
        client, _ = client_with_db
        response = client.get("/api/alerts/nonexistent-uuid")

        assert response.status_code == 404

    def test_acknowledge_alert(self, client_with_db, event_loop):
        """Test acknowledging an alert."""
        from netwatcher.storage.repositories import Alert
        client, alert_repo = client_with_db

        async def create_alert():
            return await alert_repo.create(Alert(alert_type="test", title="Test", severity=1))

        alert_uuid = event_loop.run_until_complete(create_alert())

        response = client.post(
            f"/api/alerts/{alert_uuid}/ack",
            json={"notes": "Investigated - false positive"}
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "acknowledged"

        # Verify alert is acknowledged
        async def check_alert():
            return await alert_repo.get_by_id(alert_uuid)

        alert = event_loop.run_until_complete(check_alert())
        assert alert.acknowledged is True
        assert alert.notes == "Investigated - false positive"


class TestAlertContextEndpoint:
    @pytest.fixture
    def client_with_repos(self, temp_db, event_loop):
        """Create test client with all repositories needed for context."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import (
            AlertRepository, DeviceRepository, ConnectionRepository, DNSRepository,
        )

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db
        api_module.alert_repo = AlertRepository(db)
        api_module.device_repo = DeviceRepository(db)
        api_module.connection_repo = ConnectionRepository(db)
        api_module.dns_repo = DNSRepository(db)

        client = TestClient(app)
        yield client, api_module

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.alert_repo = None
        api_module.device_repo = None
        api_module.connection_repo = None
        api_module.dns_repo = None

    def test_context_shape_and_filtering(self, client_with_repos, event_loop):
        from netwatcher.storage.repositories import (
            Alert, Connection, DNSQuery, Device,
        )
        client, api_module = client_with_repos

        anchor_ts = time.time() - 3600  # anchor an hour ago
        window = 15 * 60

        async def setup_data():
            # Anchor alert
            anchor_uuid = await api_module.alert_repo.create(Alert(
                alert_type="port_scan", title="Anchor scan", severity=4,
                src_ip="192.168.1.50", dst_ip="10.0.0.9", timestamp=anchor_ts,
            ))
            # Device for src
            device_id = await api_module.device_repo.upsert(
                Device(mac="AA:BB:CC:DD:EE:01", vendor="Apple")
            )
            await api_module.device_repo.add_ip(device_id, "192.168.1.50", anchor_ts)

            # In-window connection + out-of-window connection
            await api_module.connection_repo.record(Connection(
                src_ip="192.168.1.50", dst_ip="8.8.8.8", dst_port=443, protocol="tcp",
                bytes_sent=1000, packet_count=10, start_time=anchor_ts + 60,
            ))
            await api_module.connection_repo.record(Connection(
                src_ip="192.168.1.50", dst_ip="9.9.9.9", dst_port=80, protocol="tcp",
                bytes_sent=1, packet_count=1, start_time=anchor_ts - 4 * window,
            ))

            # In-window DNS + out-of-window DNS
            await api_module.dns_repo.record(DNSQuery(
                src_ip="192.168.1.50", query_name="in.example.com", timestamp=anchor_ts + 30,
            ))
            await api_module.dns_repo.record(DNSQuery(
                src_ip="192.168.1.50", query_name="out.example.com", timestamp=anchor_ts - 4 * window,
            ))

            # Sibling alert in-window + out-of-window
            await api_module.alert_repo.create(Alert(
                alert_type="bytes_spike", title="Sibling", severity=2,
                src_ip="192.168.1.50", timestamp=anchor_ts + 120,
            ))
            await api_module.alert_repo.create(Alert(
                alert_type="bytes_spike", title="Far sibling", severity=2,
                src_ip="192.168.1.50", timestamp=anchor_ts - 4 * window,
            ))
            return anchor_uuid

        anchor_uuid = event_loop.run_until_complete(setup_data())

        resp = client.get(f"/api/alerts/{anchor_uuid}/context?window_minutes=15")
        assert resp.status_code == 200
        data = resp.json()

        # Exact top-level keys
        assert set(data.keys()) == {
            "alert", "device", "dst_device", "window_minutes",
            "related_connections", "related_dns", "related_alerts", "traffic",
        }
        assert data["window_minutes"] == 15

        # Anchor alert carries device_info
        assert data["alert"]["alert_uuid"] == anchor_uuid
        assert data["alert"]["device_info"]["mac"] == "AA:BB:CC:DD:EE:01"

        # Device shape
        assert data["device"]["mac"] == "AA:BB:CC:DD:EE:01"
        assert set(data["device"].keys()) == {
            "mac", "vendor", "label", "is_known", "first_seen", "last_seen",
        }

        # Filtering: only in-window items
        assert len(data["related_connections"]) == 1
        assert data["related_connections"][0]["dst_ip"] == "8.8.8.8"
        assert set(data["related_connections"][0].keys()) == {
            "start_time", "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "bytes_sent", "packet_count",
        }

        assert len(data["related_dns"]) == 1
        assert data["related_dns"][0]["query_name"] == "in.example.com"
        assert set(data["related_dns"][0].keys()) == {
            "timestamp", "query_name", "query_type", "response_ip",
            "is_anomalous", "anomaly_reason",
        }

        # Sibling alert in-window, anchor excluded
        assert len(data["related_alerts"]) == 1
        assert data["related_alerts"][0]["title"] == "Sibling"
        assert set(data["related_alerts"][0].keys()) == {
            "alert_uuid", "timestamp", "alert_type", "severity", "title",
            "src_ip", "dst_ip", "acknowledged", "suppressed",
        }

        # Traffic block present with mapped keys
        assert set(data["traffic"].keys()) == {
            "bytes_in", "bytes_out", "packets", "unique_peers",
        }

    def test_context_unknown_uuid_404(self, client_with_repos):
        client, _ = client_with_repos
        resp = client.get("/api/alerts/nonexistent/context")
        assert resp.status_code == 404


class TestDeviceEndpoints:
    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        """Create test client with database initialized."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import DeviceRepository

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db
        api_module.device_repo = DeviceRepository(db)

        client = TestClient(app)
        yield client, api_module.device_repo

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.device_repo = None

    def test_list_devices_empty(self, client_with_db):
        """Test listing devices when empty."""
        client, _ = client_with_db
        response = client.get("/api/devices")

        assert response.status_code == 200
        data = response.json()
        assert data["devices"] == []

    def test_list_devices_with_data(self, client_with_db, event_loop):
        """Test listing devices with data."""
        from netwatcher.storage.repositories import Device
        client, device_repo = client_with_db

        async def create_devices():
            await device_repo.upsert(Device(mac="AA:BB:CC:DD:EE:FF", vendor="Apple"))
            await device_repo.upsert(Device(mac="11:22:33:44:55:66", vendor="Google"))

        event_loop.run_until_complete(create_devices())

        response = client.get("/api/devices")

        assert response.status_code == 200
        data = response.json()
        assert len(data["devices"]) == 2

    def test_update_device_label(self, client_with_db, event_loop):
        """Test updating a device label."""
        from netwatcher.storage.repositories import Device
        client, device_repo = client_with_db

        async def create_device():
            await device_repo.upsert(Device(mac="AA:BB:CC:11:22:33", vendor="Samsung"))

        event_loop.run_until_complete(create_device())

        response = client.patch(
            "/api/devices/AA:BB:CC:11:22:33",
            json={"label": "Living Room TV"}
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "updated"
        assert data["mac"] == "AA:BB:CC:11:22:33"


class TestHostEndpoints:
    @pytest.fixture
    def client_with_repos(self, temp_db, event_loop):
        """Create test client with all repositories."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import (
            AlertRepository, DeviceRepository, TrafficRepository,
            ConnectionRepository
        )

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db
        api_module.alert_repo = AlertRepository(db)
        api_module.device_repo = DeviceRepository(db)
        api_module.traffic_repo = TrafficRepository(db)
        api_module.connection_repo = ConnectionRepository(db)

        client = TestClient(app)
        yield client, {
            "alert": api_module.alert_repo,
            "device": api_module.device_repo,
            "traffic": api_module.traffic_repo,
            "connection": api_module.connection_repo,
        }

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.alert_repo = None
        api_module.device_repo = None
        api_module.traffic_repo = None
        api_module.connection_repo = None

    def test_get_host_profile(self, client_with_repos, event_loop):
        """Test getting host profile."""
        from netwatcher.storage.repositories import Device, Alert
        client, repos = client_with_repos

        async def setup_data():
            now = time.time()
            # Create device and get its ID
            device_id = await repos["device"].upsert(Device(mac="AA:BB:CC:DD:EE:FF", vendor="Apple"))
            # Add IP mapping
            await repos["device"].add_ip(device_id, "192.168.1.10", now)

            # Create some alerts for this IP
            await repos["alert"].create(Alert(
                alert_type="test",
                title="Test Alert",
                severity=3,
                src_ip="192.168.1.10"
            ))

        event_loop.run_until_complete(setup_data())

        response = client.get("/api/hosts/192.168.1.10")

        assert response.status_code == 200
        data = response.json()
        assert data["ip"] == "192.168.1.10"
        assert data["mac"] == "AA:BB:CC:DD:EE:FF"

    def test_get_host_connections(self, client_with_repos, event_loop):
        """Test getting host connections."""
        from netwatcher.storage.repositories import Connection
        client, repos = client_with_repos

        async def setup_data():
            await repos["connection"].record(Connection(
                src_ip="192.168.1.10",
                dst_ip="8.8.8.8",
                src_port=54321,
                dst_port=443,
                protocol="tcp",
                bytes_sent=1000,
                bytes_recv=2000,
                packet_count=15,
            ))

        event_loop.run_until_complete(setup_data())

        response = client.get("/api/hosts/192.168.1.10/connections")

        assert response.status_code == 200
        data = response.json()
        assert len(data["connections"]) == 1
        assert data["connections"][0]["dst_ip"] == "8.8.8.8"

    def test_get_host_alerts(self, client_with_repos, event_loop):
        """Test getting alerts for a host."""
        from netwatcher.storage.repositories import Alert
        client, repos = client_with_repos

        async def setup_data():
            await repos["alert"].create(Alert(alert_type="a", title="Alert 1", severity=3, src_ip="192.168.1.10"))
            await repos["alert"].create(Alert(alert_type="b", title="Alert 2", severity=1, dst_ip="192.168.1.10"))
            await repos["alert"].create(Alert(alert_type="c", title="Alert 3", severity=2, src_ip="10.0.0.1"))

        event_loop.run_until_complete(setup_data())

        response = client.get("/api/hosts/192.168.1.10/alerts")

        assert response.status_code == 200
        data = response.json()
        # Should find alerts where IP is src or dst
        assert len(data["alerts"]) >= 1


class TestSearchEndpoint:
    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        """Create test client with database."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import AlertRepository

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db
        api_module.alert_repo = AlertRepository(db)

        client = TestClient(app)
        yield client, api_module.alert_repo

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.alert_repo = None

    def test_search_by_ip(self, client_with_db, event_loop):
        """Test searching by IP."""
        from netwatcher.storage.repositories import Alert
        client, alert_repo = client_with_db

        async def setup_data():
            await alert_repo.create(Alert(alert_type="a", title="Alert 1", severity=3, src_ip="192.168.1.10"))
            await alert_repo.create(Alert(alert_type="b", title="Alert 2", severity=1, src_ip="10.0.0.1"))

        event_loop.run_until_complete(setup_data())

        response = client.get("/api/search?q=ip:192.168.1.10")

        assert response.status_code == 200
        data = response.json()
        assert len(data["results"]) >= 1

    def test_search_by_severity(self, client_with_db, event_loop):
        """Test searching by severity."""
        from netwatcher.storage.repositories import Alert
        client, alert_repo = client_with_db

        async def setup_data():
            await alert_repo.create(Alert(alert_type="a", title="High Alert", severity=3, src_ip="1.1.1.1"))
            await alert_repo.create(Alert(alert_type="b", title="Low Alert", severity=1, src_ip="2.2.2.2"))

        event_loop.run_until_complete(setup_data())

        response = client.get("/api/search?q=severity:3")

        assert response.status_code == 200
        data = response.json()
        assert len(data["results"]) == 1


class TestStatsEndpoint:
    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        """Create test client with database."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import AlertRepository, DeviceRepository

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db
        api_module.alert_repo = AlertRepository(db)
        api_module.device_repo = DeviceRepository(db)

        client = TestClient(app)
        yield client

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.alert_repo = None
        api_module.device_repo = None

    def test_stats_summary(self, client_with_db):
        """Test getting stats summary."""
        client = client_with_db
        response = client.get("/api/stats/summary")

        assert response.status_code == 200
        data = response.json()
        assert "total_alerts_24h" in data
        assert "critical_alerts_24h" in data
        assert "total_devices" in data


class TestRulesEndpoints:
    """Tests for rules API endpoints.

    Note: The /api/rules endpoints are not yet implemented, so these tests are skipped.
    """

    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        """Create test client with database and rule engine."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.rules.engine import RuleEngine

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db

        client = TestClient(app)
        yield client, RuleEngine()

        event_loop.run_until_complete(db.close())
        api_module.db = None

    @pytest.mark.skip(reason="/api/rules endpoints not yet implemented")
    def test_list_rules_empty(self, client_with_db):
        """Test listing rules when empty."""
        client, _ = client_with_db
        response = client.get("/api/rules")

        assert response.status_code == 200
        data = response.json()
        assert data["rules"] == []

    @pytest.mark.skip(reason="/api/rules endpoints not yet implemented")
    def test_create_rule(self, client_with_db):
        """Test creating a new rule."""
        client, _ = client_with_db

        rule_data = {
            "id": "test_rule",
            "name": "Test Rule",
            "type": "detection",
            "severity": 3,
            "conditions": [
                {"field": "src_ip", "operator": "eq", "value": "1.1.1.1"}
            ],
            "actions": ["notify"],
        }

        response = client.post("/api/rules", json=rule_data)

        assert response.status_code in [200, 201]
        data = response.json()
        assert data["rule_id"] == "test_rule"


class TestTrendsEndpoint:
    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        """Create test client with database."""
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import TrafficRepository

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())

        api_module.db = db
        api_module.traffic_repo = TrafficRepository(db)

        client = TestClient(app)
        yield client, api_module.traffic_repo

        event_loop.run_until_complete(db.close())
        api_module.db = None
        api_module.traffic_repo = None

    def test_traffic_trends(self, client_with_db, event_loop):
        """Test getting traffic trends."""
        from netwatcher.storage.repositories import TrafficSummary
        client, traffic_repo = client_with_db

        async def setup_data():
            await traffic_repo.record(TrafficSummary(
                src_ip="192.168.1.10",
                bytes_total=1000,
                packet_count=10,
            ))

        event_loop.run_until_complete(setup_data())

        response = client.get("/api/trends/traffic")

        assert response.status_code == 200
        data = response.json()
        # TrafficTrendResponse has timestamps, bytes, packets fields
        assert "timestamps" in data
        assert "bytes" in data
        assert "packets" in data
