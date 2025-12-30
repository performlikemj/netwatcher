from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .analytics import TrafficAnalyzer
from .config import load_settings
from .packet_source import BasePacketSource, ScapyPacketSource
from .device_registry import DeviceRegistry
from .notify import Notifier
from .storage import (
    Database,
    Alert,
    AlertRepository,
    Connection,
    ConnectionRepository,
    Device,
    DeviceRepository,
    DNSRepository,
    TrafficRepository,
    TrafficSummary,
)
from .models import (
    AckRequest,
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

# Storage components (initialized on startup)
db: Database | None = None
alert_repo: AlertRepository | None = None
device_repo: DeviceRepository | None = None
traffic_repo: TrafficRepository | None = None
connection_repo: ConnectionRepository | None = None
dns_repo: DNSRepository | None = None

packet_source: BasePacketSource | None = None
alert_task: asyncio.Task | None = None
persist_task: asyncio.Task | None = None
cleanup_task: asyncio.Task | None = None
app = FastAPI(title="Netwatcher SOC", version="0.1.0")

templates = Jinja2Templates(directory=str(Path(__file__).parent / "dashboard"))
app.mount(
    "/static",
    StaticFiles(directory=str(Path(__file__).parent / "dashboard")),
    name="static",
)


@app.on_event("startup")
async def startup_event():
    global packet_source, alert_task, persist_task, cleanup_task
    global db, alert_repo, device_repo, traffic_repo, connection_repo, dns_repo

    # Initialize database
    db = Database(settings.db_path)
    await db.initialize()
    alert_repo = AlertRepository(db)
    device_repo = DeviceRepository(db)
    traffic_repo = TrafficRepository(db)
    connection_repo = ConnectionRepository(db)
    dns_repo = DNSRepository(db)
    logger.info("Storage initialized")

    # Start packet capture
    packet_source = ScapyPacketSource(iface=settings.iface, bpf_filter=settings.bpf_filter)
    try:
        def _handle(ev):
            analyzer.observe(ev)
            registry.observe(ev)

        packet_source.start(_handle)
    except PermissionError as exc:  # pragma: no cover - depends on runtime perms
        logger.error("Permission denied starting sniffer on %s: %s", settings.iface, exc)
        raise
    except Exception:
        logger.exception("Failed to start packet source")
        raise

    # Start background tasks
    alert_task = asyncio.create_task(_alert_loop())
    persist_task = asyncio.create_task(_persist_loop())
    cleanup_task = asyncio.create_task(_cleanup_loop())


@app.on_event("shutdown")
async def shutdown_event():
    if packet_source:
        packet_source.stop()
    for task in [alert_task, persist_task, cleanup_task]:
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    if db:
        await db.close()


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


async def _alert_loop():
    """Check for alerts, persist them, and send notifications."""
    while True:
        try:
            snap = analyzer.snapshot()
            devices = registry.snapshot().get("devices", {})
            alerts = snap.get("alerts", [])

            # Persist alerts to database
            if alerts and alert_repo:
                for alert_data in alerts:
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

            await notifier.notify(alerts, devices=devices)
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

        except Exception:
            logger.exception("Cleanup loop failed")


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
async def suppress_alert(alert_uuid: str):
    """Suppress an alert."""
    if not alert_repo:
        return JSONResponse({"error": "Storage not initialized"}, status_code=503)

    success = await alert_repo.suppress(alert_uuid)
    if not success:
        return JSONResponse({"error": "Alert not found"}, status_code=404)

    return {"status": "suppressed", "alert_uuid": alert_uuid}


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
