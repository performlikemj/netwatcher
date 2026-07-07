"""Tests for AI report generation (reports.py + report API endpoints)."""

import asyncio
import os
import tempfile
import time

import pytest
from fastapi.testclient import TestClient

from netwatcher.reports import (
    ReportGenerator,
    ReportError,
    ReportUnavailable,
    _strip_code_fences,
)
from netwatcher.storage.database import Database
from netwatcher.storage.repositories import (
    Alert,
    AlertRepository,
    Connection,
    ConnectionRepository,
    Device,
    DeviceRepository,
    DNSQuery,
    DNSRepository,
    Report,
    ReportRepository,
    TrafficRepository,
    TrafficSummary,
)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
FAKE_HELPER = os.path.join(FIXTURES, "fake_helper.sh")
FAKE_HELPER_UNAVAILABLE = os.path.join(FIXTURES, "fake_helper_unavailable.sh")
FAKE_HELPER_ERROR = os.path.join(FIXTURES, "fake_helper_error.sh")


@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


@pytest.fixture
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


def _make_generator(db, helper_path=FAKE_HELPER):
    return ReportGenerator(
        alert_repo=AlertRepository(db),
        traffic_repo=TrafficRepository(db),
        dns_repo=DNSRepository(db),
        connection_repo=ConnectionRepository(db),
        device_repo=DeviceRepository(db),
        report_repo=ReportRepository(db),
        helper_path=helper_path,
        model_label="test-model",
        timeout_seconds=10,
    )


async def _seed(db):
    """Seed a spread of alerts, devices, connections, and DNS for a digest."""
    now = time.time()
    alert_repo = AlertRepository(db)
    device_repo = DeviceRepository(db)
    conn_repo = ConnectionRepository(db)
    dns_repo = DNSRepository(db)
    traffic_repo = TrafficRepository(db)

    await alert_repo.create(Alert(alert_type="port_scan", title="Scan", severity=4, src_ip="192.168.1.5", timestamp=now - 100))
    await alert_repo.create(Alert(alert_type="bytes_spike", title="Spike", severity=2, src_ip="192.168.1.6", timestamp=now - 200))
    await alert_repo.create(Alert(alert_type="dns_anomaly", title="DGA", severity=3, src_ip="192.168.1.7", timestamp=now - 300))

    device_id = await device_repo.upsert(Device(mac="AA:BB:CC:00:11:22", vendor="Apple", first_seen=now - 60, last_seen=now))
    await device_repo.add_ip(device_id, "192.168.1.5", now)

    await conn_repo.record(Connection(src_ip="192.168.1.5", dst_ip="8.8.8.8", dst_port=443, protocol="tcp", bytes_sent=5000, packet_count=20, start_time=now - 100))

    await dns_repo.record(DNSQuery(src_ip="192.168.1.7", query_name="xk3j2h.example.com", is_anomalous=True, anomaly_reason="high_entropy", timestamp=now - 300))

    await traffic_repo.record(TrafficSummary(src_ip="192.168.1.5", bytes_total=5000, packet_count=20, timestamp=now - 100))


class TestStripFences:
    def test_strips_markdown_fence(self):
        raw = "```markdown\n# Title\n\nbody\n```"
        assert _strip_code_fences(raw) == "# Title\n\nbody"

    def test_strips_plain_fence(self):
        raw = "```\nhello\n```"
        assert _strip_code_fences(raw) == "hello"

    def test_no_fence_untouched(self):
        assert _strip_code_fences("# Just markdown\n\ntext") == "# Just markdown\n\ntext"


class TestGatherDigest:
    def test_gather_digest(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            event_loop.run_until_complete(_seed(db))
            gen = _make_generator(db)
            digest = event_loop.run_until_complete(gen.gather_digest(hours=24))

            assert digest["total_alerts"] == 3
            assert digest["alerts_by_severity"]["critical"] == 1
            assert digest["alerts_by_severity"]["high"] == 1
            assert digest["alerts_by_severity"]["medium"] == 1
            # Highest severity alert should sort first, with a human label.
            assert digest["top_alerts"][0]["severity"] == 4
            assert digest["top_alerts"][0]["severity_label"] == "critical"
            assert digest["device_count"] == 1
            assert len(digest["new_devices"]) == 1
            assert len(digest["top_talkers"]) >= 1
            assert len(digest["anomalous_dns"]) == 1
            assert digest["period_end"] > digest["period_start"]
        finally:
            event_loop.run_until_complete(db.close())

    def test_render_prompt_grounding(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            event_loop.run_until_complete(_seed(db))
            gen = _make_generator(db)
            digest = event_loop.run_until_complete(gen.gather_digest(hours=24))
            prompt = gen.render_prompt(digest)
            assert "home network" in prompt.lower()
            assert "do not invent" in prompt.lower()
            # Severity legend must be present so the model labels correctly.
            assert "1=low, 2=medium, 3=high, 4=critical" in prompt
            assert "severity_label" in prompt
            assert len(prompt) <= 3000
        finally:
            event_loop.run_until_complete(db.close())

    def test_render_prompt_fits_budget_and_drops_uuids(self, temp_db, event_loop):
        """A digest with 500 alerts must render a compact, UUID-free prompt."""
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            now = time.time()
            alert_repo = AlertRepository(db)

            async def seed_many():
                for i in range(500):
                    await alert_repo.create(Alert(
                        alert_type="port_scan",
                        title=f"Scan {i} from host",
                        severity=(i % 4) + 1,
                        src_ip=f"192.168.1.{i % 254}",
                        timestamp=now - i,
                    ))

            event_loop.run_until_complete(seed_many())
            gen = _make_generator(db)
            digest = event_loop.run_until_complete(gen.gather_digest(hours=24))
            assert digest["total_alerts"] == 500

            prompt = gen.render_prompt(digest)
            assert len(prompt) < 3000
            # No UUIDs leak into the prompt (the full digest keeps them).
            assert "uuid" not in prompt.lower()
            for a in digest["top_alerts"]:
                assert a["uuid"] not in prompt
        finally:
            event_loop.run_until_complete(db.close())


class TestInvokeModel:
    def test_success_strips_fences(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            gen = _make_generator(db, FAKE_HELPER)
            out = event_loop.run_until_complete(gen.invoke_model("hi"))
            assert out.startswith("# Network Security Report")
            assert "```" not in out
        finally:
            event_loop.run_until_complete(db.close())

    def test_exit_2_unavailable(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            gen = _make_generator(db, FAKE_HELPER_UNAVAILABLE)
            with pytest.raises(ReportUnavailable) as exc:
                event_loop.run_until_complete(gen.invoke_model("hi"))
            assert "test" in str(exc.value)
        finally:
            event_loop.run_until_complete(db.close())

    def test_exit_3_error(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            gen = _make_generator(db, FAKE_HELPER_ERROR)
            with pytest.raises(ReportError):
                event_loop.run_until_complete(gen.invoke_model("hi"))
        finally:
            event_loop.run_until_complete(db.close())

    def test_missing_helper_unavailable(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            gen = _make_generator(db, "/nonexistent/path/to/nw-ai-report")
            with pytest.raises(ReportUnavailable) as exc:
                event_loop.run_until_complete(gen.invoke_model("hi"))
            assert "native/build.sh" in str(exc.value)
        finally:
            event_loop.run_until_complete(db.close())


class TestGenerate:
    def test_generate_persists_stripped(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            event_loop.run_until_complete(_seed(db))
            gen = _make_generator(db, FAKE_HELPER)
            report = event_loop.run_until_complete(gen.generate(hours=24))

            assert report.model == "test-model"
            assert "```" not in report.summary_markdown
            assert report.summary_markdown.startswith("# Network Security Report")

            # Persisted and retrievable.
            fetched = event_loop.run_until_complete(
                ReportRepository(db).get_by_uuid(report.report_uuid)
            )
            assert fetched is not None
            assert fetched.summary_markdown == report.summary_markdown
            assert fetched.digest_json is not None
        finally:
            event_loop.run_until_complete(db.close())


class TestMigrationV2:
    def test_reports_table_created(self, temp_db, event_loop):
        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        try:
            row = event_loop.run_until_complete(db.fetch_one(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='reports'"
            ))
            assert row is not None and row["name"] == "reports"

            version = event_loop.run_until_complete(db.fetch_one(
                "SELECT MAX(version) AS v FROM schema_version"
            ))
            # Migration v2 (reports) must have run; later migrations may bump higher.
            assert version["v"] >= 2
        finally:
            event_loop.run_until_complete(db.close())


class TestReportEndpoints:
    @pytest.fixture
    def client_with_db(self, temp_db, event_loop):
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.reports import ReportGenerator

        db = Database(temp_db)
        event_loop.run_until_complete(db.initialize())
        event_loop.run_until_complete(_seed(db))

        api_module.db = db
        api_module.alert_repo = AlertRepository(db)
        api_module.device_repo = DeviceRepository(db)
        api_module.traffic_repo = TrafficRepository(db)
        api_module.connection_repo = ConnectionRepository(db)
        api_module.dns_repo = DNSRepository(db)
        api_module.report_repo = ReportRepository(db)

        def build_generator(helper_path):
            return ReportGenerator(
                alert_repo=api_module.alert_repo,
                traffic_repo=api_module.traffic_repo,
                dns_repo=api_module.dns_repo,
                connection_repo=api_module.connection_repo,
                device_repo=api_module.device_repo,
                report_repo=api_module.report_repo,
                helper_path=helper_path,
                model_label="test-model",
                timeout_seconds=10,
            )

        api_module.report_generator = build_generator(FAKE_HELPER)

        client = TestClient(app)
        yield client, api_module, build_generator

        event_loop.run_until_complete(db.close())
        for attr in ("db", "alert_repo", "device_repo", "traffic_repo",
                     "connection_repo", "dns_repo", "report_repo", "report_generator"):
            setattr(api_module, attr, None)

    def test_generate_list_get(self, client_with_db):
        client, api_module, _ = client_with_db

        resp = client.post("/api/reports/generate", json={"hours": 24})
        assert resp.status_code == 200
        data = resp.json()
        assert data["model"] == "test-model"
        assert "```" not in data["summary_markdown"]
        report_uuid = data["report_uuid"]

        # List
        resp = client.get("/api/reports")
        assert resp.status_code == 200
        reports = resp.json()["reports"]
        assert len(reports) == 1
        assert reports[0]["report_uuid"] == report_uuid
        # first_line has no leading '#'
        assert reports[0]["first_line"] == "Network Security Report"

        # Get
        resp = client.get(f"/api/reports/{report_uuid}")
        assert resp.status_code == 200
        detail = resp.json()
        assert detail["report_uuid"] == report_uuid
        assert isinstance(detail["digest"], dict)
        assert detail["digest"]["total_alerts"] == 3

    def test_generate_default_hours_no_body(self, client_with_db):
        client, _, _ = client_with_db
        resp = client.post("/api/reports/generate")
        assert resp.status_code == 200

    def test_generate_unavailable_actionable_503(self, client_with_db):
        client, api_module, build_generator = client_with_db
        api_module.report_generator = build_generator(FAKE_HELPER_UNAVAILABLE)

        resp = client.post("/api/reports/generate", json={"hours": 24})
        assert resp.status_code == 503
        detail = resp.json()["detail"]
        assert "Apple Intelligence" in detail

    def test_generate_missing_helper_503(self, client_with_db):
        client, api_module, build_generator = client_with_db
        api_module.report_generator = build_generator("/no/such/helper")

        resp = client.post("/api/reports/generate", json={"hours": 24})
        assert resp.status_code == 503
        assert "native/build.sh" in resp.json()["detail"]

    def test_get_report_not_found(self, client_with_db):
        client, _, _ = client_with_db
        resp = client.get("/api/reports/does-not-exist")
        assert resp.status_code == 404
