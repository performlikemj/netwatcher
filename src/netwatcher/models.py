"""Pydantic models for API requests and responses."""

from __future__ import annotations

from pydantic import BaseModel, Field
from typing import Any


# ============ Alert Models ============

class AlertFilters(BaseModel):
    """Query parameters for alert search."""
    start: float | None = None
    end: float | None = None
    alert_type: str | None = None
    severity: int | None = Field(None, ge=1, le=4)
    src_ip: str | None = None
    acknowledged: bool | None = None
    limit: int = Field(100, ge=1, le=1000)
    offset: int = Field(0, ge=0)


class AckRequest(BaseModel):
    """Request to acknowledge an alert."""
    notes: str | None = None
    by: str | None = None


class SuppressRequest(BaseModel):
    """Request to suppress similar alerts."""
    duration_hours: int = Field(24, ge=1, le=720)
    scope: str = Field("same_type", pattern="^(same_type|same_source|same_flow)$")


class AlertResponse(BaseModel):
    """Alert data in API responses."""
    id: int | None = None
    alert_uuid: str
    timestamp: float
    alert_type: str
    rule_id: str | None = None
    severity: int
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    src_mac: str | None = None
    title: str
    description: str | None = None
    raw_data: dict | None = None
    acknowledged: bool = False
    acknowledged_at: float | None = None
    acknowledged_by: str | None = None
    suppressed: bool = False
    notes: str | None = None
    device_info: dict | None = None


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""
    alerts: list[AlertResponse]
    total: int
    limit: int
    offset: int


# ============ Device Models ============

class DeviceUpdate(BaseModel):
    """Request to update device info."""
    label: str | None = None
    is_known: bool | None = None
    notes: str | None = None


class DeviceResponse(BaseModel):
    """Device data in API responses."""
    id: int | None = None
    mac: str
    first_seen: float
    last_seen: float
    vendor: str | None = None
    hostname: str | None = None
    user_label: str | None = None
    is_known: bool = False
    notes: str | None = None
    ips: list[dict] = []
    alert_count_24h: int = 0
    bytes_24h: int = 0


class DeviceListResponse(BaseModel):
    """List of devices."""
    devices: list[DeviceResponse]
    total: int


# ============ Host/Traffic Models ============

class HostProfileResponse(BaseModel):
    """Host profile with traffic history."""
    ip: str
    mac: str | None = None
    vendor: str | None = None
    label: str | None = None
    first_seen: float | None = None
    last_seen: float | None = None
    is_known: bool = False
    baseline: dict | None = None
    alert_count_24h: int = 0
    bytes_24h: int = 0
    packets_24h: int = 0
    connections_24h: int = 0


class TrafficTrendResponse(BaseModel):
    """Traffic trend data for charts."""
    timestamps: list[float]
    bytes: list[int]
    packets: list[int]
    unique_hosts: list[int] = []


class ConnectionResponse(BaseModel):
    """Connection/flow data."""
    id: int | None = None
    start_time: float
    end_time: float | None = None
    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str
    bytes_sent: int = 0
    bytes_recv: int = 0
    packet_count: int = 0


# ============ Search Models ============

class SearchRequest(BaseModel):
    """Universal search request."""
    query: str
    type: str = Field("all", pattern="^(all|alerts|connections|dns|devices)$")
    limit: int = Field(100, ge=1, le=1000)


class SearchResult(BaseModel):
    """Search result item."""
    type: str  # alert, connection, dns, device
    data: dict
    score: float = 1.0


class SearchResponse(BaseModel):
    """Search results with pagination."""
    query: str
    results: list[SearchResult]
    total: int
    limit: int = 50
    offset: int = 0
    has_more: bool = False


# ============ Rule Models ============

class RuleCondition(BaseModel):
    """Single rule condition."""
    field: str
    operator: str
    value: Any


class RuleCreate(BaseModel):
    """Request to create a rule."""
    name: str
    description: str | None = None
    rule_type: str = Field(..., pattern="^(detection|whitelist|suppression)$")
    severity: int = Field(2, ge=1, le=4)
    enabled: bool = True
    conditions: list[RuleCondition]
    actions: list[str] = ["log"]


class RuleUpdate(BaseModel):
    """Request to update a rule."""
    name: str | None = None
    description: str | None = None
    severity: int | None = Field(None, ge=1, le=4)
    enabled: bool | None = None
    conditions: list[RuleCondition] | None = None
    actions: list[str] | None = None


class RuleResponse(BaseModel):
    """Rule data in API responses."""
    id: int | None = None
    rule_uuid: str
    name: str
    description: str | None = None
    rule_type: str
    severity: int
    enabled: bool
    conditions: list[dict]
    actions: list[str]
    created_at: float
    updated_at: float


# ============ Stats Models ============

class StatsResponse(BaseModel):
    """Dashboard summary statistics."""
    total_alerts_24h: int = 0
    critical_alerts_24h: int = 0
    high_alerts_24h: int = 0
    total_devices: int = 0
    active_devices_1h: int = 0
    bytes_24h: int = 0
    packets_24h: int = 0
    top_talker: str | None = None
    top_talker_bytes: int = 0


# ============ Report Models ============

class ReportGenerateRequest(BaseModel):
    """Request to generate an AI security report."""
    hours: int = Field(24, ge=1, le=168)


# ============ IP Enrichment Models ============

class IPEnrichmentResponse(BaseModel):
    """IP enrichment/lookup data."""
    ip: str
    is_private: bool = False
    is_multicast: bool = False
    is_loopback: bool = False
    hostname: str | None = None
    asn: str | None = None
    asn_org: str | None = None
    asn_country: str | None = None
    abuse_contact: str | None = None
    network: str | None = None
    network_name: str | None = None
    tags: list[str] = []
    notes: str | None = None


# ============ IP Investigation Models ============

class FlowNode(BaseModel):
    """A node in the traffic flow graph."""
    ip: str
    is_internal: bool = False
    label: str | None = None  # hostname, vendor, or enriched name
    bytes_in: int = 0
    bytes_out: int = 0
    connection_count: int = 0


class FlowEdge(BaseModel):
    """An edge (connection) between two nodes."""
    src_ip: str
    dst_ip: str
    dst_port: int | None = None
    protocol: str
    bytes_total: int = 0
    packet_count: int = 0
    connection_count: int = 1
    first_seen: float | None = None
    last_seen: float | None = None


class TrafficFlowResponse(BaseModel):
    """Traffic flow graph for visualization."""
    center_ip: str
    nodes: list[FlowNode] = []
    edges: list[FlowEdge] = []
    total_bytes_in: int = 0
    total_bytes_out: int = 0
    unique_peers: int = 0


class IPInvestigationResponse(BaseModel):
    """Comprehensive IP investigation data."""
    ip: str

    # Enrichment
    enrichment: IPEnrichmentResponse | None = None

    # Device info (if internal/known)
    device: dict | None = None

    # Traffic summary
    bytes_in_24h: int = 0
    bytes_out_24h: int = 0
    packets_24h: int = 0
    unique_peers_24h: int = 0

    # Alerts
    alert_count_24h: int = 0
    alert_count_7d: int = 0
    recent_alerts: list[dict] = []

    # Connection patterns
    top_destinations: list[dict] = []
    top_ports: list[dict] = []
    protocols_used: list[str] = []

    # DNS activity (if internal)
    dns_queries_24h: int = 0
    top_domains: list[dict] = []

    # Traffic flow (for visualization)
    flow: TrafficFlowResponse | None = None
