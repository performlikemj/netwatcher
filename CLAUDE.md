# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build and Run Commands

```bash
# Install in development mode
pip install -e .[dev]

# Run the application (requires sudo for packet capture on macOS)
sudo NETWATCH_IF=en0 uvicorn netwatcher.api:app --port 8080

# Run all tests
pytest tests/

# Run a single test file
pytest tests/test_analytics.py -v

# Run a specific test
pytest tests/test_analytics.py::test_port_scan_detects_many_ports -v
```

## Architecture Overview

Netwatcher is a network monitoring SOC hub with real-time packet analysis, anomaly detection, and IDS integration.

### Core Data Flow

```
PacketSource (scapy) → TrafficAnalyzer → Detectors → Alerts → Dashboard (WebSocket)
                     ↓                               ↓
                DeviceRegistry              SQLite (via repositories)
```

### Key Modules

**`api.py`** - FastAPI application, WebSocket streaming, REST endpoints. Entry point that wires together all components on startup.

**`analytics.py`** - `TrafficAnalyzer` maintains sliding-window metrics (bytes/host, ports touched) and basic anomaly detection (port scans, byte spikes). Uses `PacketEvent` dataclass.

**`packet_source.py`** - Abstractions for packet capture. `ScapyPacketSource` for live capture, `DummyPacketSource` for testing.

**`device_registry.py`** - Tracks IP→MAC mappings and vendor guesses from OUI prefixes.

### Storage Layer (`storage/`)

- `database.py` - Async SQLite wrapper using aiosqlite
- `migrations.py` - Schema definitions (alerts, devices, connections, dns_queries, traffic_summaries, rules)
- `repositories.py` - Data access objects: `AlertRepository`, `DeviceRepository`, `ConnectionRepository`, `DNSRepository`, `TrafficRepository`

### Detection Layer (`detectors/`)

- `dns_detector.py` - DGA detection, query floods, high-entropy domain analysis
- `connection_detector.py` - Beaconing/C2 patterns, lateral movement, new peer detection
- `baseline_detector.py` - Per-device behavioral baselines using EMA, detects volume/port/hour anomalies

### Rule Engine (`rules/`)

- `engine.py` - `RuleEngine` evaluates detection/whitelist/suppression rules against events
- `parser.py` - YAML rule file parsing
- `validator.py` - Rule syntax validation

Supports operators: EQ, NE, GT, LT, IN, NOT_IN, IN_NETWORK, NOT_IN_NETWORK, MATCHES, CONTAINS

### IDS Integration (`ids/`)

- `suricata.py` - `SuricataEveSource` tails eve.json for alerts
- `snort.py` - `SnortUnified2Source` and `SnortAlertFastSource` for Snort formats
- `correlator.py` - `AlertCorrelator` enriches IDS alerts with device/traffic context

### Configuration

Environment variables (see `config.py`):
- `NETWATCH_IF` - Network interface (default: en0)
- `NETWATCH_WINDOW_SECONDS` - Analysis window (default: 60)
- `NETWATCH_PORTSCAN_PORTS` - Port scan threshold (default: 20)
- `NETWATCH_BYTES_SIGMA` - Spike sensitivity (default: 3.0)
- `NETWATCH_DB_PATH` - SQLite database path
- `NETWATCH_NOTIFY_URLS` - Apprise notification URLs

### Dashboard

Single-page app in `dashboard/index.html` with Chart.js visualizations. Views: Overview, Alerts, Devices, Search. WebSocket at `/ws/stream` for real-time updates.
