"""Pytest configuration and shared fixtures."""

import asyncio
import os
import sys
import tempfile

import pytest

# Ensure the source directory is in the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture(scope="session")
def event_loop_policy():
    """Use the default event loop policy."""
    return asyncio.DefaultEventLoopPolicy()


@pytest.fixture
def temp_db_path():
    """Create a temporary database file path."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


@pytest.fixture
def temp_dir():
    """Create a temporary directory."""
    import tempfile
    import shutil

    path = tempfile.mkdtemp()
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def sample_packet_event():
    """Create a sample packet event for testing."""
    import time
    from netwatcher.analytics import PacketEvent

    return PacketEvent(
        timestamp=time.time(),
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        src_port=54321,
        dst_port=443,
        protocol="TCP",
        length=1500,
        src_mac="AA:BB:CC:DD:EE:FF",
    )


@pytest.fixture
def sample_ids_alert():
    """Create a sample IDS alert for testing."""
    import time
    from netwatcher.ids.base import IDSAlert

    return IDSAlert(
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
    )


@pytest.fixture
def sample_rule_yaml():
    """Sample YAML rule content."""
    return """
rules:
  - id: iot_external
    name: "IoT device external connection"
    type: detection
    severity: high
    conditions:
      - field: src_mac_vendor
        operator: in
        value: ["Google", "Amazon", "Ring"]
      - field: dst_ip
        operator: not_in_network
        value: "192.168.0.0/16"
    actions: [notify, log]

  - id: suppress_scanner
    name: "Suppress known scanner"
    type: suppression
    conditions:
      - field: src_ip
        operator: eq
        value: "192.168.1.100"
"""


# Async test helpers
def async_test(coro):
    """Decorator for async test functions."""
    def wrapper(*args, **kwargs):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro(*args, **kwargs))
        finally:
            loop.close()
    return wrapper
