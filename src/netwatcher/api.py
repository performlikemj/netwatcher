from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .analytics import TrafficAnalyzer
from .config import load_settings
from .detectors import (
    BaselineLearner,
    ConnectionPatternDetector,
    DetectorAlert,
    DNSAnomalyDetector,
)
from .flows import FlowAggregator
from .ids.correlator import AlertCorrelator, create_correlator_from_config
from .packet_source import BasePacketSource, ScapyPacketSource
from .device_registry import DeviceRegistry
from . import network_identity
from .notify import Notifier
from .rules.engine import RuleEngine
from .storage import (
    Database,
    Alert,
    AlertRepository,
    Connection,
    ConnectionRepository,
    Device,
    DeviceRepository,
    DNSQuery,
    DNSRepository,
    ReportRepository,
    SettingsRepository,
    TrafficRepository,
    TrafficSummary,
)
from .reports import ReportGenerator, ReportError, ReportUnavailable
from .models import (
    AckRequest,
    SuppressRequest,
    AlertResponse,
    AlertListResponse,
    DeviceUpdate,
    DeviceResponse,
    DeviceListResponse,
    HostProfileResponse,
    TrafficTrendResponse,
    ConnectionResponse,
    SearchResponse,
    SearchResult,
    StatsResponse,
    IPEnrichmentResponse,
    IPInvestigationResponse,
    TrafficFlowResponse,
    FlowNode,
    FlowEdge,
    ReportGenerateRequest,
)
from .enrichment import enrich_ip, enrichment_to_dict, is_private_ip

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

settings = load_settings()
analyzer = TrafficAnalyzer(
    window_seconds=settings.window_seconds,
    portscan_port_threshold=settings.portscan_port_threshold,
    bytes_spike_sigma=settings.bytes_spike_sigma,
    bytes_spike_min_samples=settings.bytes_spike_min_samples,
    bytes_spike_min_bytes=settings.bytes_spike_min_bytes,
)
registry = DeviceRegistry()
notifier = Notifier(settings.notify_urls, cooldown_seconds=settings.notify_cooldown)

# Detection stack
dns_detector = DNSAnomalyDetector()
connection_detector = ConnectionPatternDetector()
baseline_detector = BaselineLearner()

# Flow aggregation + bounded buffers feeding the persist/alert loops
flow_aggregator = FlowAggregator()
_dns_buffer: deque = deque(maxlen=10000)
_detector_alert_q: deque = deque(maxlen=10000)

# Analyzer alerts are recomputed from a 60s sliding window on every snapshot, so
# an ongoing condition (e.g. steady HTTPS traffic that looks like a port scan)
# reappears in each _alert_loop tick and would be re-persisted ~once per second.
# This gate persists at most one row per (type, src_ip[, port bucket]) per
# cooldown window. It is a SEPARATE gate from notify.Notifier's dedupe (which
# covers the notification path only) -- do not conflate the two.
_alert_persist_times: dict[str, float] = {}
_ALERT_PERSIST_KEYS_MAX = 10000  # prune when the key table grows past this

# Rule engine (initialized on startup)
rule_engine: RuleEngine | None = None

# IDS correlator (initialized on startup when enabled)
correlator: AlertCorrelator | None = None

# Storage components (initialized on startup)
db: Database | None = None
alert_repo: AlertRepository | None = None
device_repo: DeviceRepository | None = None
traffic_repo: TrafficRepository | None = None
connection_repo: ConnectionRepository | None = None
dns_repo: DNSRepository | None = None
report_repo: ReportRepository | None = None
settings_repo: SettingsRepository | None = None

# Home-network guard. The guard pauses capture when the laptop leaves the home
# network so foreign traffic never pollutes baselines/devices. Identity is a
# hybrid of the default gateway's IP (primary) and MAC (strengthens when
# readable) -- see network_identity and _guard_decision. See _network_guard_loop.
HOME_GATEWAY_MAC_KEY = "home_gateway_mac"
HOME_GATEWAY_IP_KEY = "home_gateway_ip"
# A single cold-cache / transient reading should not flap the guard. Require this
# many consecutive away/offline readings before pausing; resuming is immediate.
GUARD_DEBOUNCE_READINGS = 2
# States in which monitoring runs; the rest ("away", "offline") pause it.
_MONITOR_STATES = ("home", "unguarded")
_guard_pending_count: int = 0
guard_task: asyncio.Task | None = None
# Belt-and-suspenders kill switch checked at the top of _handle: even if the
# sniffer is somehow still delivering packets, nothing is processed while paused.
monitoring_paused: bool = False
# Whether the sniffer is currently capturing; the guard reconciles this against
# the desired state so stop()/start() only happen on real transitions.
_capture_running: bool = False
network_status: dict = {
    "state": "unguarded",   # unguarded | home | away | offline
    "monitoring": True,
    "current_gateway_ip": None,
    "current_gateway_mac": None,
    "matched_by": None,     # mac | ip | None
    "home_gateway_mac_set": False,  # True when any home network is configured
    "source": "none",       # env | db | none
}

# AI report generation (initialized on startup)
report_generator: ReportGenerator | None = None

packet_source: BasePacketSource | None = None
alert_task: asyncio.Task | None = None
persist_task: asyncio.Task | None = None
cleanup_task: asyncio.Task | None = None
report_task: asyncio.Task | None = None
app = FastAPI(title="Netwatcher SOC", version="0.1.0")

templates = Jinja2Templates(directory=str(Path(__file__).parent / "dashboard"))
app.mount(
    "/static",
    StaticFiles(directory=str(Path(__file__).parent / "dashboard")),
    name="static",
)


@app.on_event("startup")
async def startup_event():
    global packet_source, alert_task, persist_task, cleanup_task, report_task, rule_engine
    global db, alert_repo, device_repo, traffic_repo, connection_repo, dns_repo, report_repo
    global report_generator, correlator, settings_repo, guard_task
    global monitoring_paused, _capture_running

    # Initialize database
    db = Database(settings.db_path)
    await db.initialize()
    alert_repo = AlertRepository(db)
    device_repo = DeviceRepository(db)
    traffic_repo = TrafficRepository(db)
    connection_repo = ConnectionRepository(db)
    dns_repo = DNSRepository(db)
    report_repo = ReportRepository(db)
    settings_repo = SettingsRepository(db)
    logger.info("Storage initialized")

    # Initialize the AI report generator
    report_generator = ReportGenerator(
        alert_repo=alert_repo,
        traffic_repo=traffic_repo,
        dns_repo=dns_repo,
        connection_repo=connection_repo,
        device_repo=device_repo,
        report_repo=report_repo,
        helper_path=settings.ai_helper_path,
        model_label=settings.ai_model_label,
        timeout_seconds=settings.ai_timeout,
    )

    # Initialize rule engine (create rules dir, load rules, watch for changes)
    if settings.rules_enabled:
        try:
            Path(settings.rules_dir).mkdir(parents=True, exist_ok=True)
            rule_engine = RuleEngine(rules_path=settings.rules_dir)
            rule_engine.load_rules()
            rule_engine.start_hot_reload()
            logger.info("Rule engine initialized from %s", settings.rules_dir)
        except Exception:
            logger.exception("Failed to initialize rule engine")
            rule_engine = None

    # Start packet capture. If a home network is configured, begin paused so an
    # away-from-home boot never captures foreign traffic before the guard's
    # first check runs; the immediate _network_guard_check() below reconciles
    # this to the real state within one cycle.
    packet_source = ScapyPacketSource(iface=settings.iface, bpf_filter=settings.bpf_filter)
    home_ip, home_mac, _source = await _effective_home()
    guard_configured = bool(home_ip or home_mac)
    monitoring_paused = guard_configured
    if guard_configured:
        # Seed the effective state as paused so the debounce keeps an away-boot
        # paused (a pause reading while already paused is adopted immediately),
        # while the first "home" reading still resumes without delay.
        network_status["state"] = "offline"
        network_status["monitoring"] = False
    try:
        packet_source.start(_handle)
    except PermissionError as exc:  # pragma: no cover - depends on runtime perms
        logger.error("Permission denied starting sniffer on %s: %s", settings.iface, exc)
        raise
    except Exception:
        logger.exception("Failed to start packet source")
        raise
    _capture_running = True

    # Start IDS correlator (enriches Suricata/Snort alerts and persists them)
    if settings.ids_enabled:
        try:
            correlator = await create_correlator_from_config(
                _build_ids_config(),
                alert_repo=alert_repo,
                device_repo=device_repo,
                connection_repo=connection_repo,
            )
            await correlator.start(_ids_alert_callback)
            logger.info("IDS correlator started (source=%s)", settings.ids_source)
        except Exception:
            logger.exception("Failed to start IDS correlator")
            correlator = None

    # Home-network guard: run the first check immediately (so an away-boot is
    # paused right away), then poll on an interval.
    try:
        await _network_guard_check()
    except Exception:
        logger.exception("Initial network guard check failed")
    guard_task = asyncio.create_task(_network_guard_loop())

    # Start background tasks
    alert_task = asyncio.create_task(_alert_loop())
    persist_task = asyncio.create_task(_persist_loop())
    cleanup_task = asyncio.create_task(_cleanup_loop())
    if settings.report_schedule:
        report_task = asyncio.create_task(_report_loop())


@app.on_event("shutdown")
async def shutdown_event():
    if packet_source:
        packet_source.stop()
    if correlator:
        await correlator.stop()
    if rule_engine:
        rule_engine.stop_hot_reload()
    for task in [alert_task, persist_task, cleanup_task, report_task, guard_task]:
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    if db:
        await db.close()


def _build_ids_config() -> dict:
    """Assemble the nested config dict create_correlator_from_config expects."""
    return {
        "ids": {
            "enabled": settings.ids_enabled,
            "source": settings.ids_source,
            "suricata": {
                "eve_path": settings.ids_suricata_eve_path,
            },
            "snort": {
                "spool_dir": settings.ids_snort_spool_dir,
                "prefix": settings.ids_snort_prefix,
                "alert_file": settings.ids_snort_alert_file,
            },
            "correlation_window": settings.ids_correlation_window,
            "min_priority": settings.ids_min_priority,
        }
    }


async def _ids_alert_callback(alert) -> None:
    """Forward a correlated IDS alert to the notifier.

    Persistence is handled inside the correlator; here we only surface the
    alert through the same notification path as the analyzer/detector alerts.
    """
    try:
        devices = registry.snapshot().get("devices", {})
        await notifier.notify([{
            "type": f"ids_{alert.source}",
            "src_ip": alert.src_ip,
            "dst_ip": alert.dst_ip,
            "title": alert.signature_name,
            "description": f"IDS alert from {alert.source}: {alert.signature_name}",
        }], devices=devices)
    except Exception:  # pragma: no cover - defensive
        logger.exception("Failed to notify IDS alert")


def _handle(ev) -> None:
    """Process a captured packet event on the sniffer thread."""
    if monitoring_paused:
        # Away from the home network: drop everything so foreign traffic never
        # touches the analyzer, registry, detectors, or storage.
        return
    analyzer.observe(ev)
    registry.observe(ev)
    flow_aggregator.observe(ev)

    if ev.dns_query is not None:
        _dns_buffer.append(ev.dns_query)

    if settings.detectors_enabled:
        _run_detectors(ev)


def _run_detectors(ev) -> None:
    """Feed an event through each detector and queue resulting alerts."""
    try:
        _detector_alert_q.extend(connection_detector.observe(ev))
        _detector_alert_q.extend(baseline_detector.observe(ev))
        if ev.dns_query is not None:
            _detector_alert_q.extend(dns_detector.observe(ev))
    except Exception:  # pragma: no cover - defensive
        logger.exception("Detector processing failed")


# ============ Home-network guard ============

def _guard_decision(
    home_ip: str | None,
    home_mac: str | None,
    current_ip: str | None,
    current_mac: str | None,
) -> tuple[str, str | None]:
    """Pure mapping from the hybrid fingerprint to ``(state, matched_by)``.

    matched_by is "mac", "ip", or None (indicating which signal decided).

    - No home configured (neither IP nor MAC) -> "unguarded".
    - No current gateway IP (offline)         -> "offline".
    - MAC readable on both sides -> the MAC decides (home if equal, else away).
    - Otherwise the gateway IP decides (home if equal, else away).

    The MAC strengthens the verdict but never gates it: when it can't be read we
    fall back to the IP rather than pausing. See the module docstring in
    network_identity for the data-pollution-vs-false-pause trade-off.
    """
    if not home_ip and not home_mac:
        return "unguarded", None
    if current_ip is None:
        return "offline", None
    if current_mac and home_mac:
        return ("home" if current_mac == home_mac else "away", "mac")
    return ("home" if current_ip == home_ip else "away", "ip")


def _debounce_state(
    prev_effective: str,
    raw: str,
    pending_count: int,
    threshold: int = GUARD_DEBOUNCE_READINGS,
) -> tuple[str, int]:
    """Debounce raw guard readings into an effective state.

    Pure function of (previous effective state, this reading, consecutive-pause
    counter). Returns ``(effective_state, new_pending_count)``.

    - A monitoring reading ("home"/"unguarded") takes effect immediately and
      resets the counter (resuming is never delayed).
    - A pause reading ("away"/"offline") while already paused is adopted as-is.
    - A pause reading while monitoring only pauses after ``threshold``
      consecutive such readings, so a single cold-cache/transient miss (which
      surfaces as "offline") does not flap monitoring off.
    """
    if raw in _MONITOR_STATES:
        return raw, 0
    if prev_effective not in _MONITOR_STATES:
        # Already paused: adopt the (possibly changed) pause reading.
        return raw, 0
    pending_count += 1
    if pending_count >= threshold:
        return raw, 0
    return prev_effective, pending_count


async def _effective_home() -> tuple[str | None, str | None, str]:
    """Resolve the effective home fingerprint and its source.

    Returns ``(home_ip, home_mac, source)``. Env vars
    (NETWATCH_HOME_GATEWAY_IP / _MAC) win over the DB values. ``source`` is
    "env" when any env override is set, else "db" when any DB value is present,
    else "none".
    """
    env_ip = settings.home_gateway_ip or None
    env_mac = settings.home_gateway_mac or None
    if env_ip or env_mac:
        return env_ip, env_mac, "env"

    db_ip = db_mac = None
    if settings_repo is not None:
        try:
            db_ip = await settings_repo.get(HOME_GATEWAY_IP_KEY)
            db_mac = await settings_repo.get(HOME_GATEWAY_MAC_KEY)
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to read home gateway settings")
            db_ip = db_mac = None
    if db_ip or db_mac:
        return db_ip, db_mac, "db"
    return None, None, "none"


def _pause_capture() -> None:
    """Stop the sniffer (best effort)."""
    if packet_source is not None:
        try:
            packet_source.stop()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to stop packet source for guard pause")


def _resume_capture() -> None:
    """(Re)start the sniffer (best effort).

    ScapyPacketSource.start() builds a fresh AsyncSniffer each call, so a
    stop()/start() cycle is safe to repeat.
    """
    if packet_source is not None:
        try:
            packet_source.start(_handle)
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to restart packet source for guard resume")


async def _network_guard_check() -> None:
    """Evaluate the current network once and reconcile capture state.

    Updates ``network_status`` and ``monitoring_paused`` every call, and only
    stops/starts the sniffer on an actual transition.
    """
    global monitoring_paused, _capture_running, _guard_pending_count

    home_ip, home_mac, source = await _effective_home()
    identity = await asyncio.to_thread(network_identity.get_network_identity)
    current_ip = identity.get("gateway_ip")
    current_mac = identity.get("gateway_mac")
    raw, matched_by = _guard_decision(home_ip, home_mac, current_ip, current_mac)
    prev_state = network_status.get("state", "unguarded")
    state, _guard_pending_count = _debounce_state(prev_state, raw, _guard_pending_count)
    should_monitor = state in _MONITOR_STATES

    network_status.update({
        "state": state,
        "monitoring": should_monitor,
        "current_gateway_ip": current_ip,
        "current_gateway_mac": current_mac,
        "matched_by": matched_by,
        "home_gateway_mac_set": bool(home_ip or home_mac),
        "source": source,
    })

    monitoring_paused = not should_monitor

    if should_monitor and not _capture_running:
        _resume_capture()
        _capture_running = True
        logger.info("Network guard: state=%s -> monitoring resumed", state)
    elif not should_monitor and _capture_running:
        _pause_capture()
        _capture_running = False
        logger.info("Network guard: state=%s -> monitoring paused", state)
    elif prev_state != state:
        logger.info("Network guard: state=%s (monitoring=%s)", state, should_monitor)


async def _network_guard_loop():
    """Re-evaluate the network every 15s and pause/resume capture on change."""
    while True:
        try:
            await _network_guard_check()
        except Exception:
            logger.exception("Network guard loop failed")
        await asyncio.sleep(15)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "iface": settings.iface,
            "stream_interval": settings.stream_interval,
            "window_seconds": settings.window_seconds,
        },
    )


@app.get("/api/summary")
async def api_summary():
    data = analyzer.snapshot()
    data.update(registry.snapshot())
    return JSONResponse(data)


@app.websocket("/ws/stream")
async def ws_stream(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            snap = analyzer.snapshot()
            snap.update(registry.snapshot())
            await websocket.send_json(snap)
            await asyncio.sleep(settings.stream_interval)
    except WebSocketDisconnect:
        return
    except Exception:
        logger.exception("WebSocket stream failed")
        return


@app.get("/healthz")
async def health():
    return {"status": "ok"}


def _is_suppressed(alert_dict: dict) -> bool:
    """Return True if the rules gate should drop this alert.

    When rules are disabled or the engine is unavailable, nothing is suppressed.
    """
    if not settings.rules_enabled or rule_engine is None:
        return False
    try:
        return rule_engine.should_suppress(alert_dict)
    except Exception:  # pragma: no cover - defensive
        logger.exception("Rule suppression check failed")
        return False


def _detector_alert_to_alert(da: DetectorAlert) -> Alert:
    """Convert a DetectorAlert into a persistable Alert."""
    return Alert(
        alert_type=da.alert_type,
        title=da.title,
        timestamp=da.timestamp,
        severity=da.severity,
        src_ip=da.src_ip,
        dst_ip=da.dst_ip,
        src_port=da.src_port,
        dst_port=da.dst_port,
        protocol=da.protocol,
        description=da.description,
        raw_data=da.details,
    )


async def _drain_detector_alerts() -> list[dict]:
    """Drain queued detector alerts, gate, persist, and return notify dicts.

    Returns the alert dicts that survived the rules gate so the caller can
    forward them to the notifier.
    """
    notify_dicts: list[dict] = []
    while True:
        try:
            da = _detector_alert_q.popleft()
        except IndexError:
            break

        gate_dict = {
            "type": da.alert_type,
            "src_ip": da.src_ip,
            "dst_ip": da.dst_ip,
            "severity": da.severity,
        }
        if _is_suppressed(gate_dict):
            continue

        # Detectors emit per-event with NO internal cooldown: an ongoing
        # connection burst, beacon, or DNS flood re-fires on every matching
        # packet (verified in detectors/*.py). Apply the same persistence
        # cooldown as analyzer alerts so an ongoing condition yields ~1 row
        # per window instead of one per packet. The notify path below is left
        # ungated -- notify.Notifier applies its own separate cooldown.
        if alert_repo and _should_persist_alert(gate_dict):
            try:
                await alert_repo.create(_detector_alert_to_alert(da))
            except Exception:
                logger.exception("Failed to persist detector alert")

        notify_dicts.append({
            "type": da.alert_type,
            "src_ip": da.src_ip,
            "dst_ip": da.dst_ip,
            "severity": da.severity,
            "title": da.title,
            "description": da.description,
        })

    return notify_dicts


async def _alert_loop():
    """Check for alerts, persist them, and send notifications."""
    while True:
        try:
            snap = analyzer.snapshot()
            devices = registry.snapshot().get("devices", {})
            alerts = snap.get("alerts", [])

            # Gate analyzer alerts through the rules engine
            kept_alerts = [a for a in alerts if not _is_suppressed(a)]

            # Persist analyzer alerts to database, deduped by the persistence
            # cooldown so an ongoing condition is not re-persisted every tick.
            # (The notify path below still sees every kept alert; the notifier
            # applies its own separate cooldown.)
            if kept_alerts and alert_repo and not monitoring_paused:
                for alert_data in kept_alerts:
                    if not _should_persist_alert(alert_data):
                        continue
                    alert = Alert(
                        alert_type=alert_data.get("type", "unknown"),
                        title=_alert_title(alert_data),
                        src_ip=alert_data.get("src_ip"),
                        severity=_alert_severity(alert_data),
                        raw_data=alert_data,
                    )
                    try:
                        await alert_repo.create(alert)
                    except Exception:
                        logger.exception("Failed to persist alert")

            # Drain, gate, persist detector alerts
            detector_notifications = await _drain_detector_alerts()

            await notifier.notify(kept_alerts + detector_notifications, devices=devices)
        except Exception:
            logger.exception("Alert loop failed")
        await asyncio.sleep(settings.stream_interval)


async def _persist_loop():
    """Periodically persist traffic summaries and device info."""
    while True:
        try:
            await asyncio.sleep(60)  # Persist every minute

            if not traffic_repo or not device_repo:
                continue

            # Persist traffic summaries
            snap = analyzer.snapshot()
            now = time.time()
            summaries = []
            for src_ip, bytes_total in snap.get("bytes_per_host", {}).items():
                packets = snap.get("packets_per_host", {}).get(src_ip, 0)
                summaries.append(TrafficSummary(
                    timestamp=now,
                    bucket_seconds=settings.window_seconds,
                    src_ip=src_ip,
                    bytes_total=bytes_total,
                    packet_count=packets,
                ))
            if summaries:
                await traffic_repo.record_batch(summaries)

            # Persist device info
            devices = registry.snapshot().get("devices", {})
            for ip, info in devices.items():
                mac = info.get("mac")
                if not mac:
                    continue
                device = Device(
                    mac=mac,
                    vendor=info.get("vendor"),
                    last_seen=info.get("last_seen", now),
                )
                device_id = await device_repo.upsert(device)
                await device_repo.add_ip(device_id, ip, now)

            # Persist aggregated connection flows
            if connection_repo:
                for conn in flow_aggregator.drain():
                    try:
                        await connection_repo.record(conn)
                    except Exception:
                        logger.exception("Failed to persist connection flow")

            # Persist buffered DNS queries
            if dns_repo:
                while True:
                    try:
                        info = _dns_buffer.popleft()
                    except IndexError:
                        break
                    try:
                        await dns_repo.record(DNSQuery(
                            src_ip=info.src_ip,
                            query_name=info.query_name,
                            timestamp=info.timestamp,
                            query_type=info.query_type,
                            response_ip=info.response_ip,
                        ))
                    except Exception:
                        logger.exception("Failed to persist DNS query")

        except Exception:
            logger.exception("Persist loop failed")


async def _cleanup_loop():
    """Periodically clean up old data based on retention settings."""
    while True:
        try:
            await asyncio.sleep(3600)  # Run cleanup hourly

            if traffic_repo:
                deleted = await traffic_repo.cleanup_old(days=settings.retention_traffic_days)
                if deleted:
                    logger.info(f"Cleaned up {deleted} old traffic records")

            if alert_repo:
                deleted = await alert_repo.cleanup_old(days=settings.retention_alerts_days)
                if deleted:
                    logger.info(f"Cleaned up {deleted} old alert records")

            if dns_repo:
                deleted = await dns_repo.cleanup_old(days=settings.retention_traffic_days)
                if deleted:
                    logger.info(f"Cleaned up {deleted} old DNS records")

            if connection_repo:
                deleted = await connection_repo.cleanup_old(hours=settings.retention_traffic_days * 24)
                if deleted:
                    logger.info(f"Cleaned up {deleted} old connection records")

        except Exception:
            logger.exception("Cleanup loop failed")


def _seconds_until_daily(schedule: str, now: datetime | None = None) -> float:
    """Seconds from ``now`` until the next 'daily@HH:MM' local occurrence."""
    now = now or datetime.now()
    _, _, hhmm = schedule.partition("@")
    hour_s, _, minute_s = hhmm.partition(":")
    hour = int(hour_s)
    minute = int(minute_s) if minute_s else 0

    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target = target + timedelta(days=1)
    return (target - now).total_seconds()


async def _report_loop():
    """Generate a daily AI report on the configured 'daily@HH:MM' schedule."""
    while True:
        try:
            delay = _seconds_until_daily(settings.report_schedule)
        except Exception:
            logger.exception("Invalid report schedule %r; disabling", settings.report_schedule)
            return

        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            raise

        if not report_generator:
            continue

        try:
            report = await report_generator.generate(hours=24)
            await notifier.send_text(
                "Netwatcher daily report",
                _report_first_line(report.summary_markdown) or "Report generated",
            )
        except (ReportUnavailable, ReportError) as exc:
            logger.warning("Daily report generation skipped: %s", exc)
        except Exception:
            logger.exception("Daily report loop failed")


def _alert_title(alert_data: dict) -> str:
    """Generate alert title from alert data."""
    alert_type = alert_data.get("type", "unknown")
    src_ip = alert_data.get("src_ip", "unknown")

    if alert_type == "port_scan":
        ports = alert_data.get("unique_ports", 0)
        return f"Port scan detected from {src_ip} ({ports} ports)"
    elif alert_type == "bytes_spike":
        max_pkt = alert_data.get("max_packet", 0)
        return f"Traffic spike from {src_ip} ({max_pkt} bytes)"
    else:
        return f"{alert_type} alert from {src_ip}"


def _alert_persist_key(alert_data: dict) -> str:
    """Build the dedupe key for an analyzer alert's persistence cooldown.

    Mirrors notify.Notifier._alert_key. For port scans the port count fluctuates
    tick to tick, so it is bucketed coarsely (per 10) to keep an ongoing scan
    mapped to a single stable key instead of churning a new row each time.
    """
    parts = [str(alert_data.get("type", "")), str(alert_data.get("src_ip", ""))]
    if alert_data.get("type") == "port_scan":
        try:
            parts.append(str(int(alert_data.get("unique_ports", 0)) // 10))
        except (TypeError, ValueError):
            parts.append("0")
    return "|".join(parts)


def _should_persist_alert(alert_data: dict, now: float | None = None) -> bool:
    """Return True at most once per cooldown window for a given alert key.

    Prevents the analyzer's sliding-window alerts from being re-persisted on
    every stream tick. The cooldown defaults to the analysis window so an
    ongoing condition yields roughly one row per window instead of one per
    second. Stale keys are pruned occasionally to bound memory.
    """
    now = time.time() if now is None else now
    cooldown = settings.window_seconds
    key = _alert_persist_key(alert_data)

    last = _alert_persist_times.get(key)
    if last is not None and now - last < cooldown:
        return False

    _alert_persist_times[key] = now

    if len(_alert_persist_times) > _ALERT_PERSIST_KEYS_MAX:
        cutoff = now - cooldown
        stale = [k for k, ts in _alert_persist_times.items() if ts < cutoff]
        for k in stale:
            del _alert_persist_times[k]

    return True


def _alert_severity(alert_data: dict) -> int:
    """Determine alert severity (1=low, 2=medium, 3=high, 4=critical)."""
    alert_type = alert_data.get("type", "unknown")

    if alert_type == "port_scan":
        ports = alert_data.get("unique_ports", 0)
        if ports >= 100:
            return 4  # critical
        elif ports >= 50:
            return 3  # high
        return 2  # medium
    elif alert_type == "bytes_spike":
        return 2  # medium
    return 2  # default medium


# ============ Alert Endpoints ============

@app.get("/api/alerts", response_model=AlertListResponse)
async def get_alerts(
    start: float | None = None,
    end: float | None = None,
    alert_type: str | None = None,
    severity: int | None = None,
    src_ip: str | None = None,
    acknowledged: bool | None = None,
    limit: int = 100,
    offset: int = 0,
):
    """Query alerts with filters and pagination."""
    if not alert_repo:
        return AlertListResponse(alerts=[], total=0, limit=limit, offset=offset)

    alerts = await alert_repo.search(
        start=start,
        end=end,
        alert_type=alert_type,
        severity=severity,
        src_ip=src_ip,
        acknowledged=acknowledged,
        limit=limit,
        offset=offset,
    )

    # Get total count for pagination
    total = await alert_repo.get_count(start=start, severity_gte=severity)

    return AlertListResponse(
        alerts=[_alert_to_response(a) for a in alerts],
        total=total,
        limit=limit,
        offset=offset,
    )


@app.get("/api/alerts/{alert_uuid}", response_model=AlertResponse)
async def get_alert(alert_uuid: str):
    """Get full alert details."""
    if not alert_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    alert = await alert_repo.get_by_id(alert_uuid)
    if not alert:
        return JSONResponse({"error": "Alert not found"}, status_code=404)

    response = _alert_to_response(alert)

    # Add device info if available
    if alert.src_ip and device_repo:
        device = await device_repo.get_by_ip(alert.src_ip)
        if device:
            response.device_info = {
                "mac": device.mac,
                "vendor": device.vendor,
                "label": device.user_label,
                "is_known": device.is_known,
            }

    return response


@app.post("/api/alerts/{alert_uuid}/ack")
async def acknowledge_alert(alert_uuid: str, body: AckRequest):
    """Acknowledge an alert."""
    if not alert_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    success = await alert_repo.acknowledge(alert_uuid, by=body.by, notes=body.notes)
    if not success:
        return JSONResponse({"error": "Alert not found"}, status_code=404)

    return {"status": "acknowledged", "alert_uuid": alert_uuid}


@app.post("/api/alerts/{alert_uuid}/suppress")
async def suppress_alert(alert_uuid: str, body: SuppressRequest | None = None):
    """Suppress an alert.

    The optional request body may carry a suppression scope/duration; the
    dashboard also POSTs with no body, which simply marks this alert suppressed.
    """
    if not alert_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    success = await alert_repo.suppress(alert_uuid)
    if not success:
        return JSONResponse({"error": "Alert not found"}, status_code=404)

    result = {"status": "suppressed", "alert_uuid": alert_uuid}
    if body is not None:
        result["scope"] = body.scope
        result["duration_hours"] = body.duration_hours
    return result


def _device_context(device) -> dict:
    """Shape a Device for the alert-context payload."""
    return {
        "mac": device.mac,
        "vendor": device.vendor,
        "label": device.user_label,
        "is_known": device.is_known,
        "first_seen": device.first_seen,
        "last_seen": device.last_seen,
    }


@app.get("/api/alerts/{alert_uuid}/context")
async def get_alert_context(alert_uuid: str, window_minutes: int = 15):
    """Return an alert with the surrounding devices, connections, DNS, and alerts.

    Related connections/DNS/alerts are drawn from a +/- window_minutes span around
    the anchor alert's timestamp so the operator can see what else was happening.
    """
    if not alert_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    alert = await alert_repo.get_by_id(alert_uuid)
    if not alert:
        return JSONResponse({"error": "Alert not found"}, status_code=404)

    window_seconds = window_minutes * 60
    win_start = alert.timestamp - window_seconds
    win_end = alert.timestamp + window_seconds

    # Anchor alert response, with src device_info (matches GET /api/alerts/{uuid}).
    alert_resp = _alert_to_response(alert)
    src_device = None
    dst_device = None
    if device_repo:
        if alert.src_ip:
            src_device = await device_repo.get_by_ip(alert.src_ip)
            if src_device:
                alert_resp.device_info = {
                    "mac": src_device.mac,
                    "vendor": src_device.vendor,
                    "label": src_device.user_label,
                    "is_known": src_device.is_known,
                }
        if alert.dst_ip:
            dst_device = await device_repo.get_by_ip(alert.dst_ip)

    # Related connections/DNS: fetch a span covering the window, filter in Python.
    related_connections: list[dict] = []
    related_dns: list[dict] = []
    if alert.src_ip:
        # Cover from now back to the window start (alerts may be historical).
        span_hours = max(1, int((time.time() - win_start) / 3600) + 1)

        if connection_repo:
            conns = await connection_repo.get_for_host(alert.src_ip, hours=span_hours, limit=1000)
            for c in conns:
                if win_start <= c.start_time <= win_end:
                    related_connections.append({
                        "start_time": c.start_time,
                        "src_ip": c.src_ip,
                        "dst_ip": c.dst_ip,
                        "src_port": c.src_port,
                        "dst_port": c.dst_port,
                        "protocol": c.protocol,
                        "bytes_sent": c.bytes_sent,
                        "packet_count": c.packet_count,
                    })
                if len(related_connections) >= 50:
                    break

        if dns_repo:
            dns_rows = await dns_repo.get_for_host(alert.src_ip, hours=span_hours, limit=1000)
            for q in dns_rows:
                if win_start <= q.timestamp <= win_end:
                    related_dns.append({
                        "timestamp": q.timestamp,
                        "query_name": q.query_name,
                        "query_type": q.query_type,
                        "response_ip": q.response_ip,
                        "is_anomalous": q.is_anomalous,
                        "anomaly_reason": q.anomaly_reason,
                    })
                if len(related_dns) >= 50:
                    break

    # Related alerts in the window sharing the same source, excluding the anchor.
    related_alerts: list[dict] = []
    sibling_alerts = await alert_repo.search(
        start=win_start,
        end=win_end,
        src_ip=alert.src_ip,
        limit=100,
    )
    for a in sibling_alerts:
        if a.alert_uuid == alert_uuid:
            continue
        related_alerts.append({
            "alert_uuid": a.alert_uuid,
            "timestamp": a.timestamp,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "title": a.title,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "acknowledged": a.acknowledged,
            "suppressed": a.suppressed,
        })
        if len(related_alerts) >= 100:
            break

    # Traffic stats for the source IP over the window.
    traffic = None
    if connection_repo and alert.src_ip:
        span_hours = max(1, int((time.time() - win_start) / 3600) + 1)
        stats = await connection_repo.get_traffic_stats(alert.src_ip, hours=span_hours)
        traffic = {
            "bytes_in": stats["bytes_in"],
            "bytes_out": stats["bytes_out"],
            "packets": stats["packets"],
            "unique_peers": stats["unique_peers"],
        }

    return {
        "alert": alert_resp.model_dump(),
        "device": _device_context(src_device) if src_device else None,
        "dst_device": _device_context(dst_device) if dst_device else None,
        "window_minutes": window_minutes,
        "related_connections": related_connections,
        "related_dns": related_dns,
        "related_alerts": related_alerts,
        "traffic": traffic,
    }


# ============ Host/Device Endpoints ============

@app.get("/api/hosts/{ip}", response_model=HostProfileResponse)
async def get_host_profile(ip: str):
    """Get host profile with traffic history."""
    now = time.time()
    day_ago = now - 86400

    profile = HostProfileResponse(ip=ip)

    # Get device info
    if device_repo:
        device = await device_repo.get_by_ip(ip)
        if device:
            profile.mac = device.mac
            profile.vendor = device.vendor
            profile.label = device.user_label
            profile.first_seen = device.first_seen
            profile.last_seen = device.last_seen
            profile.is_known = device.is_known

    # Get 24h stats
    if traffic_repo:
        history = await traffic_repo.get_host_history(ip, hours=24)
        profile.bytes_24h = sum(h.get("bytes", 0) for h in history)
        profile.packets_24h = sum(h.get("packets", 0) for h in history)

    # Get alert count
    if alert_repo:
        alerts = await alert_repo.search(start=day_ago, src_ip=ip, limit=1000)
        profile.alert_count_24h = len(alerts)

    # Get connection count
    if connection_repo:
        connections = await connection_repo.get_for_host(ip, hours=24, limit=1000)
        profile.connections_24h = len(connections)

    return profile


@app.get("/api/hosts/{ip}/history")
async def get_host_history(ip: str, hours: int = 24, granularity: str = "hour"):
    """Get traffic history for a host."""
    if not traffic_repo:
        return TrafficTrendResponse(timestamps=[], bytes=[], packets=[])

    history = await traffic_repo.get_host_history(ip, hours=hours, granularity=granularity)

    return TrafficTrendResponse(
        timestamps=[h["bucket"] for h in history],
        bytes=[h.get("bytes", 0) for h in history],
        packets=[h.get("packets", 0) for h in history],
    )


@app.get("/api/hosts/{ip}/connections")
async def get_host_connections(ip: str, hours: int = 24, limit: int = 100):
    """Get recent connections for a host."""
    if not connection_repo:
        return {"connections": []}

    connections = await connection_repo.get_for_host(ip, hours=hours, limit=limit)
    return {
        "connections": [
            ConnectionResponse(
                id=c.id,
                start_time=c.start_time,
                end_time=c.end_time,
                src_ip=c.src_ip,
                dst_ip=c.dst_ip,
                src_port=c.src_port,
                dst_port=c.dst_port,
                protocol=c.protocol,
                bytes_sent=c.bytes_sent,
                bytes_recv=c.bytes_recv,
                packet_count=c.packet_count,
            ).model_dump()
            for c in connections
        ]
    }


@app.get("/api/hosts/{ip}/alerts")
async def get_host_alerts(ip: str, hours: int = 168, limit: int = 100):
    """Get alerts involving a host."""
    if not alert_repo:
        return {"alerts": []}

    start = time.time() - (hours * 3600)
    alerts = await alert_repo.search(start=start, src_ip=ip, limit=limit)

    return {"alerts": [_alert_to_response(a).model_dump() for a in alerts]}


@app.get("/api/ip/{ip}/enrich", response_model=IPEnrichmentResponse)
async def get_ip_enrichment(ip: str, skip_whois: bool = False):
    """
    Get enrichment data for an IP address.

    Includes:
    - Reverse DNS hostname
    - WHOIS/RDAP data (ASN, organization, country)
    - Known network identification (Google, AWS, Cloudflare, etc.)
    - Abuse contact information

    Args:
        ip: The IP address to look up
        skip_whois: Skip WHOIS lookup for faster response (default: False)
    """
    try:
        enrichment = await enrich_ip(ip, skip_whois=skip_whois)
        return IPEnrichmentResponse(**enrichment_to_dict(enrichment))
    except Exception as e:
        logger.exception(f"Failed to enrich IP {ip}")
        return JSONResponse(
            {"error": f"Enrichment failed: {str(e)}"},
            status_code=500
        )


@app.get("/api/ip/{ip}/investigate", response_model=IPInvestigationResponse)
async def investigate_ip(ip: str, hours: int = 24, include_flow: bool = True):
    """
    Comprehensive IP investigation combining enrichment, traffic, and alerts.

    Returns:
    - External enrichment (WHOIS, hostname, network info)
    - Device info (if internal/known)
    - Traffic statistics (bytes in/out, packets, unique peers)
    - Alert history
    - Connection patterns (top destinations, ports, protocols)
    - DNS activity (if internal)
    - Traffic flow graph (nodes and edges for visualization)
    """
    now = time.time()
    day_ago = now - 86400
    week_ago = now - (7 * 86400)

    response = IPInvestigationResponse(ip=ip)

    # Get enrichment
    try:
        enrichment = await enrich_ip(ip, skip_whois=False)
        response.enrichment = IPEnrichmentResponse(**enrichment_to_dict(enrichment))
    except Exception as e:
        logger.warning(f"Enrichment failed for {ip}: {e}")

    # Get device info if internal
    if device_repo and is_private_ip(ip):
        device = await device_repo.get_by_ip(ip)
        if device:
            response.device = {
                "mac": device.mac,
                "vendor": device.vendor,
                "label": device.user_label,
                "hostname": device.hostname,
                "first_seen": device.first_seen,
                "last_seen": device.last_seen,
                "is_known": device.is_known,
            }

    # Get traffic stats
    if connection_repo:
        stats = await connection_repo.get_traffic_stats(ip, hours=hours)
        response.bytes_in_24h = stats["bytes_in"]
        response.bytes_out_24h = stats["bytes_out"]
        response.packets_24h = stats["packets"]
        response.unique_peers_24h = stats["unique_peers"]

        # Get flow summary for patterns
        flow_data = await connection_repo.get_flow_summary(ip, hours=hours)
        response.top_destinations = [
            {"ip": d["dst_ip"], "bytes": d["bytes_total"], "connections": d["conn_count"]}
            for d in flow_data["top_destinations"]
        ]
        response.top_ports = [
            {"port": p["dst_port"], "protocol": p["protocol"], "bytes": p["bytes_total"], "connections": p["conn_count"]}
            for p in flow_data["top_ports"]
        ]
        response.protocols_used = flow_data["protocols"]

        # Build flow graph if requested
        if include_flow:
            response.flow = _build_flow_graph(ip, flow_data, stats)

    # Get alert counts and recent alerts
    if alert_repo:
        alerts_24h = await alert_repo.search(start=day_ago, src_ip=ip, limit=100)
        alerts_7d = await alert_repo.search(start=week_ago, src_ip=ip, limit=100)
        response.alert_count_24h = len(alerts_24h)
        response.alert_count_7d = len(alerts_7d)
        response.recent_alerts = [
            {
                "timestamp": a.timestamp,
                "type": a.alert_type,
                "severity": a.severity,
                "title": a.title,
            }
            for a in alerts_24h[:10]
        ]

    # Get DNS activity if internal
    if dns_repo and is_private_ip(ip):
        dns_queries = await dns_repo.get_for_host(ip, hours=hours, limit=100)
        response.dns_queries_24h = len(dns_queries)

        # Aggregate top domains
        domain_counts: dict = {}
        for q in dns_queries:
            domain = q.query_name
            if domain not in domain_counts:
                domain_counts[domain] = 0
            domain_counts[domain] += 1
        response.top_domains = [
            {"domain": d, "count": c}
            for d, c in sorted(domain_counts.items(), key=lambda x: -x[1])[:10]
        ]

    return response


@app.get("/api/ip/{ip}/flow", response_model=TrafficFlowResponse)
async def get_ip_flow(ip: str, hours: int = 24):
    """
    Get traffic flow graph for visualization.

    Returns nodes (IPs) and edges (connections) suitable for
    rendering a network graph showing traffic routes.
    """
    if not connection_repo:
        return TrafficFlowResponse(center_ip=ip)

    stats = await connection_repo.get_traffic_stats(ip, hours=hours)
    flow_data = await connection_repo.get_flow_summary(ip, hours=hours)

    return _build_flow_graph(ip, flow_data, stats)


def _build_flow_graph(ip: str, flow_data: dict, stats: dict) -> TrafficFlowResponse:
    """Build a traffic flow graph from connection data."""
    nodes: dict[str, FlowNode] = {}
    edges: list[FlowEdge] = []

    # Center node
    nodes[ip] = FlowNode(
        ip=ip,
        is_internal=is_private_ip(ip),
        bytes_in=stats["bytes_in"],
        bytes_out=stats["bytes_out"],
        connection_count=stats["unique_peers"],
    )

    # Process outbound connections (this IP as source)
    for conn in flow_data["outbound"]:
        dst_ip = conn["dst_ip"]
        if dst_ip not in nodes:
            nodes[dst_ip] = FlowNode(
                ip=dst_ip,
                is_internal=is_private_ip(dst_ip),
                bytes_in=0,
                bytes_out=0,
                connection_count=0,
            )
        nodes[dst_ip].bytes_in += conn["bytes_total"]
        nodes[dst_ip].connection_count += conn["conn_count"]

        edges.append(FlowEdge(
            src_ip=ip,
            dst_ip=dst_ip,
            dst_port=conn["dst_port"],
            protocol=conn["protocol"],
            bytes_total=conn["bytes_total"],
            packet_count=conn["packets"],
            connection_count=conn["conn_count"],
            first_seen=conn["first_seen"],
            last_seen=conn["last_seen"],
        ))

    # Process inbound connections (this IP as destination)
    for conn in flow_data["inbound"]:
        src_ip = conn["src_ip"]
        if src_ip not in nodes:
            nodes[src_ip] = FlowNode(
                ip=src_ip,
                is_internal=is_private_ip(src_ip),
                bytes_in=0,
                bytes_out=0,
                connection_count=0,
            )
        nodes[src_ip].bytes_out += conn["bytes_total"]
        nodes[src_ip].connection_count += conn["conn_count"]

        edges.append(FlowEdge(
            src_ip=src_ip,
            dst_ip=ip,
            dst_port=conn["dst_port"],
            protocol=conn["protocol"],
            bytes_total=conn["bytes_total"],
            packet_count=conn["packets"],
            connection_count=conn["conn_count"],
            first_seen=conn["first_seen"],
            last_seen=conn["last_seen"],
        ))

    return TrafficFlowResponse(
        center_ip=ip,
        nodes=list(nodes.values()),
        edges=edges,
        total_bytes_in=stats["bytes_in"],
        total_bytes_out=stats["bytes_out"],
        unique_peers=stats["unique_peers"],
    )


@app.get("/api/devices", response_model=DeviceListResponse)
async def get_devices(
    is_known: bool | None = None,
    search: str | None = None,
    limit: int = 100,
):
    """Get all known devices."""
    if not device_repo:
        return DeviceListResponse(devices=[], total=0)

    devices = await device_repo.get_all(is_known=is_known, search=search, limit=limit)

    # Enrich with stats
    now = time.time()
    day_ago = now - 86400
    device_responses = []

    for device in devices:
        resp = DeviceResponse(
            id=device.id,
            mac=device.mac,
            first_seen=device.first_seen,
            last_seen=device.last_seen,
            vendor=device.vendor,
            hostname=device.hostname,
            user_label=device.user_label,
            is_known=device.is_known,
            notes=device.notes,
            ips=device.ips,
        )

        # Get alert count for this device's IPs
        if alert_repo and device.ips:
            for ip_info in device.ips:
                ip = ip_info.get("ip")
                if ip:
                    alerts = await alert_repo.search(start=day_ago, src_ip=ip, limit=100)
                    resp.alert_count_24h += len(alerts)

        device_responses.append(resp)

    return DeviceListResponse(devices=device_responses, total=len(device_responses))


@app.get("/api/devices/{mac}", response_model=DeviceResponse)
async def get_device(mac: str):
    """Get device by MAC address."""
    if not device_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    device = await device_repo.get_by_mac(mac)
    if not device:
        return JSONResponse({"error": "Device not found"}, status_code=404)

    return DeviceResponse(
        id=device.id,
        mac=device.mac,
        first_seen=device.first_seen,
        last_seen=device.last_seen,
        vendor=device.vendor,
        hostname=device.hostname,
        user_label=device.user_label,
        is_known=device.is_known,
        notes=device.notes,
        ips=device.ips,
    )


@app.patch("/api/devices/{mac}")
async def update_device(mac: str, body: DeviceUpdate):
    """Update device label or known status."""
    if not device_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    if body.label is not None:
        await device_repo.update_label(mac, body.label)

    if body.is_known is not None:
        await device_repo.set_known(mac, body.is_known)

    return {"status": "updated", "mac": mac}


# ============ Search Endpoint ============

@app.get("/api/search", response_model=SearchResponse)
async def search(q: str, type: str = "all", limit: int = 50, offset: int = 0, unique_ips: bool = False):
    """Universal search with query syntax and pagination.

    Query syntax:
        ip:192.168.1.1 - Search by IP
        src_ip:192.168.* - Search source IP with wildcard
        port:443 - Search by port
        type:port_scan - Search by alert type
        severity:3 - Search by severity (>=)
        mac:aa:bb:cc - Search by MAC

    Pagination:
        limit: Max results per page (default 50)
        offset: Skip first N results (default 0)
        unique_ips: When true, deduplicate by src_ip showing only one alert per IP
    """
    results = []

    # Parse query
    filters = _parse_search_query(q)

    alert_total = 0

    # Search alerts
    if type in ("all", "alerts") and alert_repo:
        src_ip_filter = filters.get("ip") or filters.get("src_ip")
        type_filter = filters.get("type")
        severity_filter = filters.get("severity")

        # Get actual total count for pagination
        alert_total = await alert_repo.get_count(
            src_ip=src_ip_filter,
            alert_type=type_filter,
            severity_gte=severity_filter,
        )

        # Fetch results for current page
        alerts = await alert_repo.search(
            src_ip=src_ip_filter,
            alert_type=type_filter,
            severity=severity_filter,
            limit=limit,
            offset=offset,
        )

        # Deduplicate by IP if requested (note: total will be approximate)
        if unique_ips:
            seen_ips = set()
            for alert in alerts:
                if alert.src_ip and alert.src_ip not in seen_ips:
                    seen_ips.add(alert.src_ip)
                    results.append(SearchResult(
                        type="alert",
                        data=_alert_to_response(alert).model_dump(),
                        score=1.0,
                    ))
        else:
            for alert in alerts:
                results.append(SearchResult(
                    type="alert",
                    data=_alert_to_response(alert).model_dump(),
                    score=1.0,
                ))

    # Search devices
    if type in ("all", "devices") and device_repo:
        mac_search = filters.get("mac")
        ip_search = filters.get("ip") or filters.get("src_ip")

        if mac_search:
            device = await device_repo.get_by_mac(mac_search)
            if device:
                results.append(SearchResult(
                    type="device",
                    data={
                        "mac": device.mac,
                        "vendor": device.vendor,
                        "label": device.user_label,
                        "is_known": device.is_known,
                    },
                    score=1.0,
                ))
        elif ip_search:
            device = await device_repo.get_by_ip(ip_search.replace("*", ""))
            if device:
                results.append(SearchResult(
                    type="device",
                    data={
                        "mac": device.mac,
                        "vendor": device.vendor,
                        "label": device.user_label,
                        "is_known": device.is_known,
                    },
                    score=1.0,
                ))

    # For alerts, use actual DB count; for mixed results, use fetched count
    total = alert_total if type == "alerts" else max(alert_total, len(results))

    return SearchResponse(
        query=q,
        results=results,
        total=total,
        limit=limit,
        offset=offset,
        has_more=offset + len(results) < total,
    )


# ============ Trends/Stats Endpoints ============

@app.get("/api/trends/{metric}")
async def get_trends(metric: str, hours: int = 24, granularity: str = "hour"):
    """Get time-series data for charting."""
    if metric == "traffic" and traffic_repo:
        data = await traffic_repo.get_trends(hours=hours, granularity=granularity)
        return TrafficTrendResponse(
            timestamps=[d["bucket"] for d in data],
            bytes=[d.get("bytes", 0) for d in data],
            packets=[d.get("packets", 0) for d in data],
            unique_hosts=[d.get("unique_hosts", 0) for d in data],
        )

    elif metric == "alerts" and alert_repo:
        start = time.time() - (hours * 3600)
        end = time.time()
        bucket_seconds = {"minute": 60, "hour": 3600, "day": 86400}.get(granularity, 3600)
        timeline = await alert_repo.get_timeline(start, end, bucket_seconds)
        return timeline

    elif metric == "top_talkers" and traffic_repo:
        return await traffic_repo.get_top_talkers(hours=hours, limit=10)

    return {"error": f"Unknown metric: {metric}"}


@app.get("/api/stats/summary", response_model=StatsResponse)
async def get_stats_summary():
    """Get dashboard summary statistics."""
    now = time.time()
    day_ago = now - 86400
    hour_ago = now - 3600

    stats = StatsResponse()

    if alert_repo:
        stats.total_alerts_24h = await alert_repo.get_count(start=day_ago)
        stats.critical_alerts_24h = await alert_repo.get_count(start=day_ago, severity_gte=4)
        stats.high_alerts_24h = await alert_repo.get_count(start=day_ago, severity_gte=3)

    if device_repo:
        devices = await device_repo.get_all(limit=1000)
        stats.total_devices = len(devices)
        stats.active_devices_1h = sum(1 for d in devices if d.last_seen >= hour_ago)

    if traffic_repo:
        top_talkers = await traffic_repo.get_top_talkers(hours=24, limit=1)
        if top_talkers:
            stats.top_talker = top_talkers[0].get("src_ip")
            stats.top_talker_bytes = top_talkers[0].get("bytes", 0)

        trends = await traffic_repo.get_trends(hours=24, granularity="day")
        if trends:
            stats.bytes_24h = sum(t.get("bytes", 0) for t in trends)
            stats.packets_24h = sum(t.get("packets", 0) for t in trends)

    return stats


# ============ Report Endpoints ============

def _report_first_line(summary_markdown: str | None) -> str:
    """First non-empty line of a report, stripped of leading markdown heading."""
    if not summary_markdown:
        return ""
    for line in summary_markdown.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped.lstrip("#").strip()
    return ""


@app.post("/api/reports/generate")
async def generate_report(body: ReportGenerateRequest | None = None):
    """Generate an on-device AI security report over the past N hours."""
    if not report_generator:
        return JSONResponse(
            {"detail": "Report generator not initialized"}, status_code=503
        )

    hours = body.hours if body is not None else 24
    try:
        report = await report_generator.generate(hours)
    except ReportUnavailable as exc:
        return JSONResponse({"detail": str(exc)}, status_code=503)
    except ReportError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=503)

    return {
        "report_uuid": report.report_uuid,
        "period_start": report.period_start,
        "period_end": report.period_end,
        "generated_at": report.generated_at,
        "model": report.model,
        "summary_markdown": report.summary_markdown,
    }


@app.get("/api/reports")
async def list_reports(limit: int = 20):
    """List recent reports with a one-line preview."""
    if not report_repo:
        return {"reports": []}

    reports = await report_repo.list_recent(limit=limit)
    return {
        "reports": [
            {
                "report_uuid": r.report_uuid,
                "period_start": r.period_start,
                "period_end": r.period_end,
                "generated_at": r.generated_at,
                "model": r.model,
                "first_line": _report_first_line(r.summary_markdown),
            }
            for r in reports
        ]
    }


@app.get("/api/reports/{report_uuid}")
async def get_report(report_uuid: str):
    """Get a full report with its parsed digest."""
    if not report_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    report = await report_repo.get_by_uuid(report_uuid)
    if not report:
        return JSONResponse({"error": "Report not found"}, status_code=404)

    digest = None
    if report.digest_json:
        try:
            digest = json.loads(report.digest_json)
        except (ValueError, TypeError):
            digest = None

    return {
        "report_uuid": report.report_uuid,
        "period_start": report.period_start,
        "period_end": report.period_end,
        "generated_at": report.generated_at,
        "model": report.model,
        "summary_markdown": report.summary_markdown,
        "digest": digest,
    }


# ============ Network guard endpoints ============

@app.get("/api/network/status")
async def get_network_status():
    """Return the current home-network guard state."""
    return dict(network_status)


def _env_home_pinned() -> bool:
    """True when the home network is pinned by an environment variable."""
    return bool(settings.home_gateway_ip or settings.home_gateway_mac)


_ENV_PINNED_DETAIL = (
    "Home network is set by the NETWATCH_HOME_GATEWAY_IP / "
    "NETWATCH_HOME_GATEWAY_MAC environment variable and can't be changed here."
)


@app.post("/api/network/set-home")
async def set_home_network():
    """Pin the current network as home so the guard resumes here.

    Reads the current gateway IP (and MAC when available) and stores both. The
    gateway IP is the primary fingerprint; the MAC is stored only when readable.
    Returns 409 only when the gateway IP can't be determined (offline), or when
    the home network is pinned by an environment variable.
    """
    if _env_home_pinned():
        return JSONResponse({"detail": _ENV_PINNED_DETAIL}, status_code=409)
    if settings_repo is None:
        return JSONResponse({"detail": "Storage not initialized"}, status_code=503)

    identity = await asyncio.to_thread(network_identity.get_network_identity)
    gw_ip = identity.get("gateway_ip")
    gw_mac = identity.get("gateway_mac")
    if gw_ip is None:
        return JSONResponse(
            {"detail": "Couldn't determine the current network's gateway. "
                       "Connect to your home network and try again."},
            status_code=409,
        )

    await settings_repo.set(HOME_GATEWAY_IP_KEY, gw_ip)
    if gw_mac is not None:
        await settings_repo.set(HOME_GATEWAY_MAC_KEY, gw_mac)
    else:
        # No MAC readable now: drop any stale MAC so a leftover value from a
        # previous home network can't force a false "away" via the MAC branch.
        await settings_repo.delete(HOME_GATEWAY_MAC_KEY)

    await _network_guard_check()
    return dict(network_status)


@app.post("/api/network/clear-home")
async def clear_home_network():
    """Forget the saved home network; the guard returns to 'unguarded'."""
    if _env_home_pinned():
        return JSONResponse({"detail": _ENV_PINNED_DETAIL}, status_code=409)
    if settings_repo is None:
        return JSONResponse({"detail": "Storage not initialized"}, status_code=503)

    await settings_repo.delete(HOME_GATEWAY_IP_KEY)
    await settings_repo.delete(HOME_GATEWAY_MAC_KEY)
    await _network_guard_check()
    return dict(network_status)


# ============ Helper Functions ============

def _alert_to_response(alert: Alert) -> AlertResponse:
    """Convert Alert model to API response."""
    return AlertResponse(
        id=alert.id,
        alert_uuid=alert.alert_uuid,
        timestamp=alert.timestamp,
        alert_type=alert.alert_type,
        rule_id=alert.rule_id,
        severity=alert.severity,
        src_ip=alert.src_ip,
        dst_ip=alert.dst_ip,
        src_port=alert.src_port,
        dst_port=alert.dst_port,
        protocol=alert.protocol,
        src_mac=alert.src_mac,
        title=alert.title,
        description=alert.description,
        raw_data=alert.raw_data,
        acknowledged=alert.acknowledged,
        acknowledged_at=alert.acknowledged_at,
        acknowledged_by=alert.acknowledged_by,
        suppressed=alert.suppressed,
        notes=alert.notes,
    )


def _parse_search_query(query: str) -> dict:
    """Parse search query string into filters.

    Supports: field:value pairs and free text.
    """
    filters = {}
    parts = query.split()

    for part in parts:
        if ":" in part:
            key, value = part.split(":", 1)
            key = key.lower()
            if key == "severity":
                try:
                    filters[key] = int(value)
                except ValueError:
                    pass
            else:
                filters[key] = value
        else:
            # Free text - search in multiple fields
            filters["text"] = part

    return filters
