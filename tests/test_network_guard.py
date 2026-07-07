"""Tests for the home-network guard: identity parsing, the hybrid guard
decision + debounce, SettingsRepository/migration v3, and the
/api/network/* endpoints."""

import asyncio
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

from netwatcher import network_identity


# ---------------------------------------------------------------------------
# network_identity parsing
# ---------------------------------------------------------------------------

ROUTE_OUTPUT = """\
   route to: default
destination: default
       mask: default
    gateway: 10.0.0.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""

ARP_OUTPUT = "? (10.0.0.1) at 0:1c:b3:aa:bb:cc on en0 ifscope [ethernet]\n"
ARP_NO_ENTRY = "10.0.0.1 (10.0.0.1) -- no entry\n"


class _FakeProc:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.returncode = returncode


class TestNetworkIdentity:
    def test_get_gateway_ip_parses_route(self, monkeypatch):
        monkeypatch.setattr(
            network_identity.subprocess, "run",
            lambda *a, **k: _FakeProc(ROUTE_OUTPUT),
        )
        assert network_identity.get_gateway_ip() == "10.0.0.1"

    def test_get_gateway_ip_none_when_no_default_route(self, monkeypatch):
        monkeypatch.setattr(
            network_identity.subprocess, "run",
            lambda *a, **k: _FakeProc("", returncode=1),
        )
        assert network_identity.get_gateway_ip() is None

    def test_get_gateway_ip_none_on_exception(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("no route binary")
        monkeypatch.setattr(network_identity.subprocess, "run", boom)
        assert network_identity.get_gateway_ip() is None

    def test_get_gateway_mac_normalizes_short_octets(self, monkeypatch):
        def fake_run(cmd, *a, **k):
            if cmd[0] == "route":
                return _FakeProc(ROUTE_OUTPUT)
            if cmd[0] == "arp":
                return _FakeProc(ARP_OUTPUT)
            return _FakeProc("", returncode=1)
        monkeypatch.setattr(network_identity.subprocess, "run", fake_run)
        assert network_identity.get_gateway_mac() == "00:1c:b3:aa:bb:cc"

    def test_get_gateway_mac_warms_with_udp_then_succeeds(self, monkeypatch):
        # First arp read misses; the UDP warm alone is enough for the retry to
        # succeed, so the ping warm is never reached.
        calls = {"arp": 0, "udp": 0, "ping": 0}

        def fake_run(cmd, *a, **k):
            if cmd[0] == "route":
                return _FakeProc(ROUTE_OUTPUT)
            if cmd[0] == "arp":
                calls["arp"] += 1
                return _FakeProc(ARP_NO_ENTRY, returncode=1) if calls["arp"] == 1 \
                    else _FakeProc(ARP_OUTPUT)
            return _FakeProc("", returncode=1)

        monkeypatch.setattr(network_identity.subprocess, "run", fake_run)
        monkeypatch.setattr(network_identity, "_warm_arp_cache_udp",
                            lambda ip: calls.__setitem__("udp", calls["udp"] + 1))
        monkeypatch.setattr(network_identity, "_warm_arp_cache_ping",
                            lambda ip: calls.__setitem__("ping", calls["ping"] + 1))

        assert network_identity.get_gateway_mac() == "00:1c:b3:aa:bb:cc"
        assert calls["udp"] == 1
        assert calls["ping"] == 0
        assert calls["arp"] == 2

    def test_get_gateway_mac_falls_back_to_ping(self, monkeypatch):
        # UDP warm doesn't help (arp still cold); ping warm then succeeds.
        calls = {"arp": 0, "udp": 0, "ping": 0}

        def fake_run(cmd, *a, **k):
            if cmd[0] == "route":
                return _FakeProc(ROUTE_OUTPUT)
            if cmd[0] == "arp":
                calls["arp"] += 1
                # arp #1 (initial) and #2 (after UDP) miss; #3 (after ping) hits.
                return _FakeProc(ARP_OUTPUT) if calls["arp"] >= 3 \
                    else _FakeProc(ARP_NO_ENTRY, returncode=1)
            return _FakeProc("", returncode=1)

        monkeypatch.setattr(network_identity.subprocess, "run", fake_run)
        monkeypatch.setattr(network_identity, "_warm_arp_cache_udp",
                            lambda ip: calls.__setitem__("udp", calls["udp"] + 1))
        monkeypatch.setattr(network_identity, "_warm_arp_cache_ping",
                            lambda ip: calls.__setitem__("ping", calls["ping"] + 1))

        assert network_identity.get_gateway_mac() == "00:1c:b3:aa:bb:cc"
        assert calls["udp"] == 1
        assert calls["ping"] == 1
        assert calls["arp"] == 3

    def test_get_gateway_mac_none_when_still_cold(self, monkeypatch):
        # Every arp read misses even after both warms -> None.
        monkeypatch.setattr(network_identity, "_warm_arp_cache_udp", lambda ip: None)
        monkeypatch.setattr(network_identity, "_warm_arp_cache_ping", lambda ip: None)

        def fake_run(cmd, *a, **k):
            if cmd[0] == "route":
                return _FakeProc(ROUTE_OUTPUT)
            return _FakeProc(ARP_NO_ENTRY, returncode=1)

        monkeypatch.setattr(network_identity.subprocess, "run", fake_run)
        assert network_identity.get_gateway_mac() is None

    def test_get_gateway_mac_none_when_offline(self, monkeypatch):
        monkeypatch.setattr(
            network_identity.subprocess, "run",
            lambda *a, **k: _FakeProc("", returncode=1),
        )
        assert network_identity.get_gateway_mac() is None

    def test_get_network_identity_ip_and_mac(self, monkeypatch):
        def fake_run(cmd, *a, **k):
            if cmd[0] == "route":
                return _FakeProc(ROUTE_OUTPUT)
            if cmd[0] == "arp":
                return _FakeProc(ARP_OUTPUT)
            return _FakeProc("", returncode=1)
        monkeypatch.setattr(network_identity.subprocess, "run", fake_run)
        ident = network_identity.get_network_identity()
        assert ident == {"gateway_ip": "10.0.0.1", "gateway_mac": "00:1c:b3:aa:bb:cc"}

    def test_get_network_identity_ip_only_when_mac_unreadable(self, monkeypatch):
        monkeypatch.setattr(network_identity, "_warm_arp_cache_udp", lambda ip: None)
        monkeypatch.setattr(network_identity, "_warm_arp_cache_ping", lambda ip: None)

        def fake_run(cmd, *a, **k):
            if cmd[0] == "route":
                return _FakeProc(ROUTE_OUTPUT)
            return _FakeProc(ARP_NO_ENTRY, returncode=1)  # arp always cold
        monkeypatch.setattr(network_identity.subprocess, "run", fake_run)
        ident = network_identity.get_network_identity()
        assert ident == {"gateway_ip": "10.0.0.1", "gateway_mac": None}

    def test_get_network_identity_offline(self, monkeypatch):
        monkeypatch.setattr(
            network_identity.subprocess, "run",
            lambda *a, **k: _FakeProc("", returncode=1),
        )
        assert network_identity.get_network_identity() == {
            "gateway_ip": None, "gateway_mac": None
        }

    def test_udp_warm_never_raises(self, monkeypatch):
        # Even if socket construction fails, the warmer swallows it.
        def boom(*a, **k):
            raise OSError("no socket")
        monkeypatch.setattr(network_identity.socket, "socket", boom)
        network_identity._warm_arp_cache_udp("10.0.0.1")  # no exception

    @pytest.mark.parametrize("raw,expected", [
        ("0:0:c:9f:fb:bc", "00:00:0c:9f:fb:bc"),
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("1:2:3:4:5:6", "01:02:03:04:05:06"),
    ])
    def test_normalize_mac_valid(self, raw, expected):
        assert network_identity._normalize_mac(raw) == expected

    @pytest.mark.parametrize("raw", [
        "incomplete", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "zz:bb:cc:dd:ee:ff",
    ])
    def test_normalize_mac_invalid(self, raw):
        assert network_identity._normalize_mac(raw) is None


# ---------------------------------------------------------------------------
# Hybrid guard decision (pure function)
# ---------------------------------------------------------------------------

class TestGuardDecision:
    HOME_IP = "10.0.0.1"
    HOME_MAC = "aa:bb:cc:dd:ee:ff"

    def test_unguarded_when_no_home(self):
        from netwatcher.api import _guard_decision
        assert _guard_decision(None, None, "10.0.0.1", "aa:bb:cc:dd:ee:ff") == ("unguarded", None)

    def test_offline_when_no_current_ip(self):
        from netwatcher.api import _guard_decision
        assert _guard_decision(self.HOME_IP, self.HOME_MAC, None, None) == ("offline", None)

    def test_mac_match_is_home(self):
        from netwatcher.api import _guard_decision
        assert _guard_decision(self.HOME_IP, self.HOME_MAC, self.HOME_IP, self.HOME_MAC) \
            == ("home", "mac")

    def test_mac_mismatch_is_away_even_if_ip_matches(self):
        from netwatcher.api import _guard_decision
        # MAC wins when both sides are available: same IP but different MAC -> away.
        assert _guard_decision(self.HOME_IP, self.HOME_MAC, self.HOME_IP, "99:99:99:99:99:99") \
            == ("away", "mac")

    def test_falls_back_to_ip_when_current_mac_unreadable(self):
        from netwatcher.api import _guard_decision
        # The key case: at home but MAC unreadable -> IP keeps us "home".
        assert _guard_decision(self.HOME_IP, self.HOME_MAC, self.HOME_IP, None) \
            == ("home", "ip")

    def test_ip_mismatch_is_away_when_mac_unreadable(self):
        from netwatcher.api import _guard_decision
        assert _guard_decision(self.HOME_IP, self.HOME_MAC, "10.0.0.9", None) \
            == ("away", "ip")

    def test_ip_only_home(self):
        from netwatcher.api import _guard_decision
        # Home saved with IP only (MAC was unreadable at set-home time).
        assert _guard_decision(self.HOME_IP, None, self.HOME_IP, "aa:bb:cc:dd:ee:ff") \
            == ("home", "ip")
        assert _guard_decision(self.HOME_IP, None, "10.0.0.9", None) == ("away", "ip")


# ---------------------------------------------------------------------------
# Debounce (pure function)
# ---------------------------------------------------------------------------

class TestDebounceState:
    def test_single_bad_reading_at_home_stays_home(self):
        from netwatcher.api import _debounce_state
        state, pending = _debounce_state("home", "offline", 0)
        assert state == "home"
        assert pending == 1

    def test_two_consecutive_bad_readings_pause(self):
        from netwatcher.api import _debounce_state
        state, pending = _debounce_state("home", "away", 0)
        assert state == "home" and pending == 1
        state, pending = _debounce_state(state, "away", pending)
        assert state == "away" and pending == 0

    def test_recovery_resets_pending(self):
        from netwatcher.api import _debounce_state
        state, pending = _debounce_state("home", "offline", 0)
        assert state == "home" and pending == 1
        state, pending = _debounce_state(state, "home", pending)
        assert state == "home" and pending == 0

    def test_resume_is_immediate(self):
        from netwatcher.api import _debounce_state
        state, pending = _debounce_state("away", "home", 0)
        assert state == "home" and pending == 0

    def test_pause_reading_while_paused_is_adopted(self):
        from netwatcher.api import _debounce_state
        state, pending = _debounce_state("offline", "away", 0)
        assert state == "away" and pending == 0

    def test_unguarded_is_immediate(self):
        from netwatcher.api import _debounce_state
        state, pending = _debounce_state("away", "unguarded", 1)
        assert state == "unguarded" and pending == 0


# ---------------------------------------------------------------------------
# SettingsRepository + migration v3
# ---------------------------------------------------------------------------

@pytest.fixture
def temp_db_path():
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


class TestSettingsRepository:
    def test_migration_v3_creates_app_settings(self, temp_db_path, event_loop):
        from netwatcher.storage.database import Database
        from netwatcher.storage.migrations import SCHEMA_VERSION

        assert SCHEMA_VERSION >= 3
        db = Database(temp_db_path)
        event_loop.run_until_complete(db.initialize())

        async def has_table():
            rows = await db.fetch_all(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='app_settings'"
            )
            return len(rows) == 1

        assert event_loop.run_until_complete(has_table())
        event_loop.run_until_complete(db.close())

    def test_crud(self, temp_db_path, event_loop):
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import SettingsRepository

        db = Database(temp_db_path)
        event_loop.run_until_complete(db.initialize())
        repo = SettingsRepository(db)

        async def scenario():
            assert await repo.get("home_gateway_mac") is None
            await repo.set("home_gateway_mac", "aa:bb:cc:dd:ee:ff")
            assert await repo.get("home_gateway_mac") == "aa:bb:cc:dd:ee:ff"
            await repo.set("home_gateway_mac", "11:22:33:44:55:66")  # upsert
            assert await repo.get("home_gateway_mac") == "11:22:33:44:55:66"
            await repo.delete("home_gateway_mac")
            assert await repo.get("home_gateway_mac") is None
            await repo.delete("home_gateway_mac")  # no-op on missing key

        event_loop.run_until_complete(scenario())
        event_loop.run_until_complete(db.close())


# ---------------------------------------------------------------------------
# /api/network/* endpoints
# ---------------------------------------------------------------------------

def _identity(ip, mac):
    return lambda: {"gateway_ip": ip, "gateway_mac": mac}


class TestNetworkEndpoints:
    @pytest.fixture
    def client_with_db(self, temp_db_path, event_loop):
        import netwatcher.api as api_module
        from netwatcher.api import app
        from netwatcher.storage.database import Database
        from netwatcher.storage.repositories import SettingsRepository

        db = Database(temp_db_path)
        event_loop.run_until_complete(db.initialize())

        # Snapshot guard globals so tests don't leak into one another.
        saved = (
            api_module.db, api_module.settings_repo, api_module.packet_source,
            api_module.monitoring_paused, api_module._capture_running,
            api_module._guard_pending_count,
            dict(api_module.network_status),
            api_module.settings.home_gateway_mac, api_module.settings.home_gateway_ip,
        )

        api_module.db = db
        api_module.settings_repo = SettingsRepository(db)
        api_module.packet_source = None
        api_module.monitoring_paused = False
        api_module._capture_running = False
        api_module._guard_pending_count = 0
        api_module.settings.home_gateway_mac = ""
        api_module.settings.home_gateway_ip = ""

        client = TestClient(app)
        yield client, api_module, event_loop

        (api_module.db, api_module.settings_repo, api_module.packet_source,
         api_module.monitoring_paused, api_module._capture_running,
         api_module._guard_pending_count, net, home_mac, home_ip) = saved
        api_module.network_status.clear()
        api_module.network_status.update(net)
        api_module.settings.home_gateway_mac = home_mac
        api_module.settings.home_gateway_ip = home_ip
        event_loop.run_until_complete(db.close())

    def test_status_default_unguarded(self, client_with_db):
        client, api_module, _ = client_with_db
        res = client.get("/api/network/status")
        assert res.status_code == 200
        data = res.json()
        assert set(data) >= {
            "state", "monitoring", "current_gateway_ip", "current_gateway_mac",
            "matched_by", "home_gateway_mac_set", "source",
        }

    def test_set_home_success_stores_both_and_matches_by_mac(self, client_with_db, monkeypatch):
        client, api_module, event_loop = client_with_db
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity("10.0.0.1", "aa:bb:cc:dd:ee:ff"),
        )
        res = client.post("/api/network/set-home")
        assert res.status_code == 200
        data = res.json()
        assert data["state"] == "home"
        assert data["monitoring"] is True
        assert data["matched_by"] == "mac"
        assert data["home_gateway_mac_set"] is True
        assert data["source"] == "db"

        async def stored():
            return (
                await api_module.settings_repo.get("home_gateway_ip"),
                await api_module.settings_repo.get("home_gateway_mac"),
            )
        assert event_loop.run_until_complete(stored()) == ("10.0.0.1", "aa:bb:cc:dd:ee:ff")

    def test_set_home_works_with_mac_none_matches_by_ip(self, client_with_db, monkeypatch):
        # The realistic runtime case: MAC unreadable, gateway IP available.
        client, api_module, event_loop = client_with_db
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity("10.0.0.1", None),
        )
        res = client.post("/api/network/set-home")
        assert res.status_code == 200
        data = res.json()
        assert data["state"] == "home"
        assert data["matched_by"] == "ip"
        assert data["monitoring"] is True

        async def stored():
            return (
                await api_module.settings_repo.get("home_gateway_ip"),
                await api_module.settings_repo.get("home_gateway_mac"),
            )
        # IP saved; no MAC row.
        assert event_loop.run_until_complete(stored()) == ("10.0.0.1", None)

    def test_set_home_409_when_offline(self, client_with_db, monkeypatch):
        client, api_module, _ = client_with_db
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity(None, None),
        )
        res = client.post("/api/network/set-home")
        assert res.status_code == 409
        assert "detail" in res.json()

    def test_set_home_409_when_env_pinned(self, client_with_db, monkeypatch):
        client, api_module, _ = client_with_db
        api_module.settings.home_gateway_ip = "10.0.0.1"
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity("10.0.0.1", "aa:bb:cc:dd:ee:ff"),
        )
        res = client.post("/api/network/set-home")
        assert res.status_code == 409

    def test_clear_home_returns_unguarded(self, client_with_db, monkeypatch):
        client, api_module, event_loop = client_with_db
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity("10.0.0.1", "aa:bb:cc:dd:ee:ff"),
        )
        client.post("/api/network/set-home")
        res = client.post("/api/network/clear-home")
        assert res.status_code == 200
        data = res.json()
        assert data["state"] == "unguarded"
        assert data["home_gateway_mac_set"] is False

        async def stored():
            return (
                await api_module.settings_repo.get("home_gateway_ip"),
                await api_module.settings_repo.get("home_gateway_mac"),
            )
        assert event_loop.run_until_complete(stored()) == (None, None)

    def test_mac_unreadable_at_home_stays_home_via_ip(self, client_with_db, monkeypatch):
        # Simulates this machine's reality: pin home with MAC available, then the
        # MAC becomes unreadable while still on the same network -> must stay home
        # (via IP), NOT flip to away/offline.
        client, api_module, event_loop = client_with_db
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity("10.0.0.1", "aa:bb:cc:dd:ee:ff"),
        )
        client.post("/api/network/set-home")
        assert api_module.network_status["state"] == "home"

        # MAC now unreadable, same gateway IP.
        monkeypatch.setattr(
            api_module.network_identity, "get_network_identity",
            _identity("10.0.0.1", None),
        )
        event_loop.run_until_complete(api_module._network_guard_check())
        assert api_module.network_status["state"] == "home"
        assert api_module.network_status["matched_by"] == "ip"
        assert api_module.monitoring_paused is False

    def test_away_pauses_after_debounce_then_home_resumes(self, client_with_db, monkeypatch):
        client, api_module, event_loop = client_with_db

        def at(ip, mac):
            monkeypatch.setattr(
                api_module.network_identity, "get_network_identity", _identity(ip, mac)
            )

        at("10.0.0.1", "aa:bb:cc:dd:ee:ff")
        client.post("/api/network/set-home")
        assert api_module.monitoring_paused is False

        # One transient away reading must NOT pause (debounce).
        at("192.168.1.1", "99:99:99:99:99:99")
        event_loop.run_until_complete(api_module._network_guard_check())
        assert api_module.network_status["state"] == "home"
        assert api_module.monitoring_paused is False

        # Recovery clears the pending counter...
        at("10.0.0.1", "aa:bb:cc:dd:ee:ff")
        event_loop.run_until_complete(api_module._network_guard_check())
        assert api_module.network_status["state"] == "home"

        # ...so two *consecutive* away readings are needed to pause.
        at("192.168.1.1", "99:99:99:99:99:99")
        event_loop.run_until_complete(api_module._network_guard_check())
        assert api_module.monitoring_paused is False  # first away: still home
        event_loop.run_until_complete(api_module._network_guard_check())
        assert api_module.network_status["state"] == "away"
        assert api_module.monitoring_paused is True

        # Back home -> resumes immediately.
        at("10.0.0.1", "aa:bb:cc:dd:ee:ff")
        event_loop.run_until_complete(api_module._network_guard_check())
        assert api_module.network_status["state"] == "home"
        assert api_module.monitoring_paused is False
