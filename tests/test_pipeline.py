"""Tests for the detector -> alert pipeline and the rules suppression gate."""

import asyncio
import os
import tempfile
import time

import pytest

from netwatcher.analytics import DNSQueryInfo, PacketEvent
from netwatcher.detectors.base import DetectorAlert


@pytest.fixture
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _dns_event(query_name, src_ip="10.0.0.5"):
    now = time.time()
    return PacketEvent(
        timestamp=now,
        src_ip=src_ip,
        dst_ip="192.168.1.1",
        src_port=51000,
        dst_port=53,
        protocol="UDP",
        length=80,
        dns_query=DNSQueryInfo(
            timestamp=now,
            src_ip=src_ip,
            query_name=query_name,
            query_type="A",
        ),
    )


class TestHandleFeedsDetectors:
    def test_handle_queues_detector_alerts(self):
        import netwatcher.api as api

        api._detector_alert_q.clear()
        assert api.settings.detectors_enabled is True

        # High-entropy subdomain should trip the DNS detector.
        ev = _dns_event("xk4j2m9p8q3r5t7w.evil.com")
        api._handle(ev)

        assert len(api._detector_alert_q) > 0
        types = {a.alert_type for a in api._detector_alert_q}
        assert "dns_high_entropy" in types
        api._detector_alert_q.clear()

    def test_handle_buffers_dns_query(self):
        import netwatcher.api as api

        api._dns_buffer.clear()
        ev = _dns_event("example.com")
        api._handle(ev)
        assert len(api._dns_buffer) == 1
        assert api._dns_buffer[0].query_name == "example.com"
        api._dns_buffer.clear()


class TestDrainDetectorAlerts:
    def _setup_db(self, api, temp_db, event_loop):
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import AlertRepository

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        api.db = db
        api.alert_repo = AlertRepository(db)
        return db

    def test_drain_persists_alert(self, temp_db, event_loop):
        import netwatcher.api as api

        db = self._setup_db(api, temp_db, event_loop)
        api.rule_engine = None
        api._detector_alert_q.clear()
        api._detector_alert_q.append(DetectorAlert(
            alert_type="dns_high_entropy",
            title="High entropy from 10.0.0.5",
            src_ip="10.0.0.5",
            severity=3,
            description="Possible DGA",
            details={"entropy": 3.9},
        ))

        notifications = event_loop.run_until_complete(api._drain_detector_alerts())

        assert len(notifications) == 1
        assert notifications[0]["type"] == "dns_high_entropy"

        async def fetch():
            return await api.alert_repo.search(alert_type="dns_high_entropy")

        rows = event_loop.run_until_complete(fetch())
        assert len(rows) == 1
        assert rows[0].severity == 3
        assert rows[0].raw_data == {"entropy": 3.9}

        event_loop.run_until_complete(db.close())
        api.db = None
        api.alert_repo = None

    def test_rules_gate_suppresses(self, temp_db, event_loop, temp_dir_rules):
        import netwatcher.api as api
        from netwatcher.rules.engine import RuleEngine

        db = self._setup_db(api, temp_db, event_loop)

        engine = RuleEngine(rules_path=temp_dir_rules)
        engine.load_rules()
        api.rule_engine = engine

        original = api.settings.rules_enabled
        api.settings.rules_enabled = True

        api._detector_alert_q.clear()
        api._detector_alert_q.append(DetectorAlert(
            alert_type="dns_high_entropy",
            title="High entropy from 10.0.0.5",
            src_ip="10.0.0.5",
            severity=3,
        ))

        notifications = event_loop.run_until_complete(api._drain_detector_alerts())
        assert notifications == []

        async def fetch():
            return await api.alert_repo.search()

        assert event_loop.run_until_complete(fetch()) == []

        # With rules disabled, the same alert passes through.
        api.settings.rules_enabled = False
        api._detector_alert_q.append(DetectorAlert(
            alert_type="dns_high_entropy",
            title="High entropy from 10.0.0.5",
            src_ip="10.0.0.5",
            severity=3,
        ))
        notifications = event_loop.run_until_complete(api._drain_detector_alerts())
        assert len(notifications) == 1

        api.settings.rules_enabled = original
        api.rule_engine = None
        event_loop.run_until_complete(db.close())
        api.db = None
        api.alert_repo = None


@pytest.fixture
def temp_dir_rules():
    import shutil

    path = tempfile.mkdtemp()
    rule_yaml = """
rules:
  - id: suppress_dga_test
    name: "Suppress DGA alerts from test host"
    type: suppression
    alert_type: dns_high_entropy
    conditions:
      - field: src_ip
        operator: eq
        value: "10.0.0.5"
"""
    with open(os.path.join(path, "suppress.yaml"), "w") as f:
        f.write(rule_yaml)
    yield path
    shutil.rmtree(path, ignore_errors=True)
