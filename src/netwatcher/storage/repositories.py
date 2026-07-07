"""Data access repositories for netwatcher storage."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .database import Database


@dataclass
class Alert:
    """Alert data model."""
    alert_type: str
    title: str
    timestamp: float = field(default_factory=time.time)
    alert_uuid: str = field(default_factory=lambda: str(uuid.uuid4()))
    rule_id: str | None = None
    severity: int = 2  # 1=low, 2=medium, 3=high, 4=critical
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    src_mac: str | None = None
    description: str | None = None
    raw_data: dict | None = None
    acknowledged: bool = False
    acknowledged_at: float | None = None
    acknowledged_by: str | None = None
    suppressed: bool = False
    notes: str | None = None
    id: int | None = None


@dataclass
class Device:
    """Device data model."""
    mac: str
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    vendor: str | None = None
    hostname: str | None = None
    user_label: str | None = None
    is_known: bool = False
    notes: str | None = None
    id: int | None = None
    ips: list[dict] = field(default_factory=list)


@dataclass
class TrafficSummary:
    """Traffic summary data model."""
    src_ip: str
    bytes_total: int
    packet_count: int
    timestamp: float = field(default_factory=time.time)
    bucket_seconds: int = 60
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    id: int | None = None


@dataclass
class Connection:
    """Connection/flow data model."""
    src_ip: str
    dst_ip: str
    protocol: str
    start_time: float = field(default_factory=time.time)
    end_time: float | None = None
    src_port: int | None = None
    dst_port: int | None = None
    bytes_sent: int = 0
    bytes_recv: int = 0
    packet_count: int = 0
    id: int | None = None


@dataclass
class DNSQuery:
    """DNS query data model."""
    src_ip: str
    query_name: str
    timestamp: float = field(default_factory=time.time)
    query_type: str | None = None
    response_ip: str | None = None
    is_anomalous: bool = False
    anomaly_reason: str | None = None
    id: int | None = None


@dataclass
class Report:
    """AI-generated security report."""
    summary_markdown: str
    report_uuid: str = field(default_factory=lambda: str(uuid.uuid4()))
    period_start: float | None = None
    period_end: float | None = None
    generated_at: float = field(default_factory=time.time)
    model: str | None = None
    digest_json: str | None = None
    id: int | None = None


class AlertRepository:
    """Repository for alert CRUD operations."""

    def __init__(self, db: Database):
        self.db = db

    async def create(self, alert: Alert) -> str:
        """Create alert and return its UUID."""
        data = {
            "alert_uuid": alert.alert_uuid,
            "timestamp": alert.timestamp,
            "alert_type": alert.alert_type,
            "rule_id": alert.rule_id,
            "severity": alert.severity,
            "src_ip": alert.src_ip,
            "dst_ip": alert.dst_ip,
            "src_port": alert.src_port,
            "dst_port": alert.dst_port,
            "protocol": alert.protocol,
            "src_mac": alert.src_mac,
            "title": alert.title,
            "description": alert.description,
            "raw_data": json.dumps(alert.raw_data) if alert.raw_data else None,
            "acknowledged": 1 if alert.acknowledged else 0,
            "suppressed": 1 if alert.suppressed else 0,
        }
        await self.db.insert("alerts", data)
        return alert.alert_uuid

    async def get_by_id(self, alert_uuid: str) -> Alert | None:
        """Get alert by UUID."""
        row = await self.db.fetch_one(
            "SELECT * FROM alerts WHERE alert_uuid = ?",
            (alert_uuid,)
        )
        if not row:
            return None
        return self._row_to_alert(row)

    async def search(
        self,
        start: float | None = None,
        end: float | None = None,
        alert_type: str | None = None,
        severity: int | None = None,
        src_ip: str | None = None,
        acknowledged: bool | None = None,
        limit: int = 100,
        offset: int = 0
    ) -> list[Alert]:
        """Search alerts with filters."""
        conditions = []
        params = []

        if start is not None:
            conditions.append("timestamp >= ?")
            params.append(start)
        if end is not None:
            conditions.append("timestamp <= ?")
            params.append(end)
        if alert_type is not None:
            conditions.append("alert_type = ?")
            params.append(alert_type)
        if severity is not None:
            conditions.append("severity >= ?")
            params.append(severity)
        if src_ip is not None:
            if "*" in src_ip:
                conditions.append("src_ip LIKE ?")
                params.append(src_ip.replace("*", "%"))
            else:
                conditions.append("src_ip = ?")
                params.append(src_ip)
        if acknowledged is not None:
            conditions.append("acknowledged = ?")
            params.append(1 if acknowledged else 0)

        where_clause = " AND ".join(conditions) if conditions else "1=1"
        query = f"""
            SELECT * FROM alerts
            WHERE {where_clause}
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])

        rows = await self.db.fetch_all(query, tuple(params))
        return [self._row_to_alert(row) for row in rows]

    async def acknowledge(
        self,
        alert_uuid: str,
        by: str | None = None,
        notes: str | None = None
    ) -> bool:
        """Acknowledge an alert."""
        data = {
            "acknowledged": 1,
            "acknowledged_at": time.time(),
            "acknowledged_by": by,
        }
        if notes:
            data["notes"] = notes
        affected = await self.db.update("alerts", data, "alert_uuid = ?", (alert_uuid,))
        return affected > 0

    async def suppress(self, alert_uuid: str) -> bool:
        """Mark alert as suppressed."""
        affected = await self.db.update(
            "alerts",
            {"suppressed": 1},
            "alert_uuid = ?",
            (alert_uuid,)
        )
        return affected > 0

    async def get_timeline(
        self,
        start: float,
        end: float,
        granularity_seconds: int = 3600
    ) -> list[dict]:
        """Get alert counts by time bucket for charting."""
        query = """
            SELECT
                CAST((timestamp / ?) AS INTEGER) * ? AS bucket,
                alert_type,
                severity,
                COUNT(*) as count
            FROM alerts
            WHERE timestamp >= ? AND timestamp <= ?
            GROUP BY bucket, alert_type, severity
            ORDER BY bucket
        """
        rows = await self.db.fetch_all(
            query,
            (granularity_seconds, granularity_seconds, start, end)
        )
        return rows

    async def get_count(
        self,
        start: float | None = None,
        severity_gte: int | None = None,
        src_ip: str | None = None,
        alert_type: str | None = None,
    ) -> int:
        """Get alert count with optional filters."""
        conditions = []
        params = []
        if start:
            conditions.append("timestamp >= ?")
            params.append(start)
        if severity_gte:
            conditions.append("severity >= ?")
            params.append(severity_gte)
        if src_ip is not None:
            if "*" in src_ip:
                conditions.append("src_ip LIKE ?")
                params.append(src_ip.replace("*", "%"))
            else:
                conditions.append("src_ip = ?")
                params.append(src_ip)
        if alert_type is not None:
            conditions.append("alert_type = ?")
            params.append(alert_type)

        where_clause = " AND ".join(conditions) if conditions else "1=1"
        row = await self.db.fetch_one(
            f"SELECT COUNT(*) as cnt FROM alerts WHERE {where_clause}",
            tuple(params)
        )
        return row["cnt"] if row else 0

    async def cleanup_old(self, days: int = 90) -> int:
        """Delete alerts older than specified days."""
        cutoff = time.time() - (days * 86400)
        cursor = await self.db.execute(
            "DELETE FROM alerts WHERE timestamp < ?",
            (cutoff,)
        )
        await self.db.commit()
        return cursor.rowcount

    def _row_to_alert(self, row: dict) -> Alert:
        """Convert database row to Alert object."""
        return Alert(
            id=row["id"],
            alert_uuid=row["alert_uuid"],
            timestamp=row["timestamp"],
            alert_type=row["alert_type"],
            rule_id=row.get("rule_id"),
            severity=row["severity"],
            src_ip=row.get("src_ip"),
            dst_ip=row.get("dst_ip"),
            src_port=row.get("src_port"),
            dst_port=row.get("dst_port"),
            protocol=row.get("protocol"),
            src_mac=row.get("src_mac"),
            title=row["title"],
            description=row.get("description"),
            raw_data=json.loads(row["raw_data"]) if row.get("raw_data") else None,
            acknowledged=bool(row.get("acknowledged")),
            acknowledged_at=row.get("acknowledged_at"),
            acknowledged_by=row.get("acknowledged_by"),
            suppressed=bool(row.get("suppressed")),
            notes=row.get("notes"),
        )


class DeviceRepository:
    """Repository for device CRUD operations."""

    def __init__(self, db: Database):
        self.db = db

    async def upsert(self, device: Device) -> int:
        """Insert or update device, return device ID."""
        existing = await self.db.fetch_one(
            "SELECT id FROM devices WHERE mac = ?",
            (device.mac,)
        )

        if existing:
            await self.db.update(
                "devices",
                {
                    "last_seen": device.last_seen,
                    "vendor": device.vendor,
                    "hostname": device.hostname,
                },
                "id = ?",
                (existing["id"],)
            )
            return existing["id"]
        else:
            return await self.db.insert("devices", {
                "mac": device.mac,
                "first_seen": device.first_seen,
                "last_seen": device.last_seen,
                "vendor": device.vendor,
                "hostname": device.hostname,
                "user_label": device.user_label,
                "is_known": 1 if device.is_known else 0,
            })

    async def add_ip(self, device_id: int, ip: str, timestamp: float) -> None:
        """Add or update IP for device."""
        existing = await self.db.fetch_one(
            "SELECT id FROM device_ips WHERE device_id = ? AND ip = ?",
            (device_id, ip)
        )
        if existing:
            await self.db.update(
                "device_ips",
                {"last_seen": timestamp},
                "id = ?",
                (existing["id"],)
            )
        else:
            await self.db.insert("device_ips", {
                "device_id": device_id,
                "ip": ip,
                "first_seen": timestamp,
                "last_seen": timestamp,
            })

    async def get_by_mac(self, mac: str) -> Device | None:
        """Get device by MAC address with IP history."""
        row = await self.db.fetch_one(
            "SELECT * FROM devices WHERE mac = ?",
            (mac,)
        )
        if not row:
            return None

        device = self._row_to_device(row)
        ips = await self.db.fetch_all(
            "SELECT ip, first_seen, last_seen FROM device_ips WHERE device_id = ?",
            (device.id,)
        )
        device.ips = ips
        return device

    async def get_by_ip(self, ip: str) -> Device | None:
        """Get device by current IP address."""
        row = await self.db.fetch_one("""
            SELECT d.* FROM devices d
            JOIN device_ips di ON d.id = di.device_id
            WHERE di.ip = ?
            ORDER BY di.last_seen DESC
            LIMIT 1
        """, (ip,))
        if not row:
            return None
        return self._row_to_device(row)

    async def get_all(
        self,
        is_known: bool | None = None,
        search: str | None = None,
        limit: int = 100
    ) -> list[Device]:
        """Get all devices with optional filters."""
        conditions = []
        params = []

        if is_known is not None:
            conditions.append("is_known = ?")
            params.append(1 if is_known else 0)
        if search:
            conditions.append("(mac LIKE ? OR vendor LIKE ? OR user_label LIKE ?)")
            search_pattern = f"%{search}%"
            params.extend([search_pattern, search_pattern, search_pattern])

        where_clause = " AND ".join(conditions) if conditions else "1=1"
        query = f"""
            SELECT * FROM devices
            WHERE {where_clause}
            ORDER BY last_seen DESC
            LIMIT ?
        """
        params.append(limit)

        rows = await self.db.fetch_all(query, tuple(params))
        devices = []
        for row in rows:
            device = self._row_to_device(row)
            # Load IPs for each device
            ips = await self.db.fetch_all(
                "SELECT ip, first_seen, last_seen FROM device_ips WHERE device_id = ? ORDER BY last_seen DESC",
                (device.id,)
            )
            device.ips = ips
            devices.append(device)
        return devices

    async def update_label(self, mac: str, label: str) -> bool:
        """Update device user label."""
        affected = await self.db.update(
            "devices",
            {"user_label": label},
            "mac = ?",
            (mac,)
        )
        return affected > 0

    async def set_known(self, mac: str, is_known: bool) -> bool:
        """Mark device as known/unknown."""
        affected = await self.db.update(
            "devices",
            {"is_known": 1 if is_known else 0},
            "mac = ?",
            (mac,)
        )
        return affected > 0

    def _row_to_device(self, row: dict) -> Device:
        """Convert database row to Device object."""
        return Device(
            id=row["id"],
            mac=row["mac"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            vendor=row.get("vendor"),
            hostname=row.get("hostname"),
            user_label=row.get("user_label"),
            is_known=bool(row.get("is_known")),
            notes=row.get("notes"),
        )


class TrafficRepository:
    """Repository for traffic summary operations."""

    def __init__(self, db: Database):
        self.db = db

    async def record(self, summary: TrafficSummary) -> int:
        """Record traffic summary."""
        return await self.db.insert("traffic_summaries", {
            "timestamp": summary.timestamp,
            "bucket_seconds": summary.bucket_seconds,
            "src_ip": summary.src_ip,
            "dst_ip": summary.dst_ip,
            "dst_port": summary.dst_port,
            "protocol": summary.protocol,
            "bytes_total": summary.bytes_total,
            "packet_count": summary.packet_count,
        })

    async def record_batch(self, summaries: list[TrafficSummary]) -> None:
        """Record multiple traffic summaries efficiently."""
        if not summaries:
            return
        params_list = [
            (
                s.timestamp, s.bucket_seconds, s.src_ip, s.dst_ip,
                s.dst_port, s.protocol, s.bytes_total, s.packet_count
            )
            for s in summaries
        ]
        await self.db.executemany("""
            INSERT INTO traffic_summaries
            (timestamp, bucket_seconds, src_ip, dst_ip, dst_port, protocol, bytes_total, packet_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, params_list)
        await self.db.commit()

    async def get_host_history(
        self,
        ip: str,
        hours: int = 24,
        granularity: str = "hour"
    ) -> list[dict]:
        """Get traffic history for a host (both as source and destination)."""
        bucket_seconds = {"minute": 60, "hour": 3600, "day": 86400}.get(granularity, 3600)
        start_time = time.time() - (hours * 3600)

        query = """
            SELECT
                CAST((timestamp / ?) AS INTEGER) * ? AS bucket,
                SUM(bytes_total) as bytes,
                SUM(packet_count) as packets
            FROM traffic_summaries
            WHERE (src_ip = ? OR dst_ip = ?) AND timestamp >= ?
            GROUP BY bucket
            ORDER BY bucket
        """
        return await self.db.fetch_all(
            query,
            (bucket_seconds, bucket_seconds, ip, ip, start_time)
        )

    async def get_trends(
        self,
        hours: int = 24,
        granularity: str = "hour"
    ) -> list[dict]:
        """Get overall traffic trends."""
        bucket_seconds = {"minute": 60, "hour": 3600, "day": 86400}.get(granularity, 3600)
        start_time = time.time() - (hours * 3600)

        query = """
            SELECT
                CAST((timestamp / ?) AS INTEGER) * ? AS bucket,
                SUM(bytes_total) as bytes,
                SUM(packet_count) as packets,
                COUNT(DISTINCT src_ip) as unique_hosts
            FROM traffic_summaries
            WHERE timestamp >= ?
            GROUP BY bucket
            ORDER BY bucket
        """
        return await self.db.fetch_all(
            query,
            (bucket_seconds, bucket_seconds, start_time)
        )

    async def get_top_talkers(self, hours: int = 24, limit: int = 10) -> list[dict]:
        """Get top hosts by traffic volume."""
        start_time = time.time() - (hours * 3600)
        query = """
            SELECT
                src_ip,
                SUM(bytes_total) as bytes,
                SUM(packet_count) as packets
            FROM traffic_summaries
            WHERE timestamp >= ?
            GROUP BY src_ip
            ORDER BY bytes DESC
            LIMIT ?
        """
        return await self.db.fetch_all(query, (start_time, limit))

    async def cleanup_old(self, days: int = 7) -> int:
        """Delete traffic summaries older than specified days."""
        cutoff = time.time() - (days * 86400)
        cursor = await self.db.execute(
            "DELETE FROM traffic_summaries WHERE timestamp < ?",
            (cutoff,)
        )
        await self.db.commit()
        return cursor.rowcount


class ConnectionRepository:
    """Repository for connection/flow records."""

    def __init__(self, db: Database):
        self.db = db

    async def record(self, conn: Connection) -> int:
        """Record a connection."""
        return await self.db.insert("connections", {
            "start_time": conn.start_time,
            "end_time": conn.end_time,
            "src_ip": conn.src_ip,
            "dst_ip": conn.dst_ip,
            "src_port": conn.src_port,
            "dst_port": conn.dst_port,
            "protocol": conn.protocol,
            "bytes_sent": conn.bytes_sent,
            "bytes_recv": conn.bytes_recv,
            "packet_count": conn.packet_count,
        })

    async def get_for_host(
        self,
        ip: str,
        hours: int = 24,
        limit: int = 100
    ) -> list[Connection]:
        """Get recent connections for a host."""
        start_time = time.time() - (hours * 3600)
        rows = await self.db.fetch_all("""
            SELECT * FROM connections
            WHERE (src_ip = ? OR dst_ip = ?) AND start_time >= ?
            ORDER BY start_time DESC
            LIMIT ?
        """, (ip, ip, start_time, limit))
        return [self._row_to_connection(row) for row in rows]

    async def cleanup_old(self, hours: int = 24) -> int:
        """Delete connections older than specified hours."""
        cutoff = time.time() - (hours * 3600)
        cursor = await self.db.execute(
            "DELETE FROM connections WHERE start_time < ?",
            (cutoff,)
        )
        await self.db.commit()
        return cursor.rowcount

    async def get_flow_summary(
        self,
        ip: str,
        hours: int = 24
    ) -> dict:
        """Get aggregated flow data for an IP (for graph visualization)."""
        start_time = time.time() - (hours * 3600)

        # Get all connections as source
        outbound = await self.db.fetch_all("""
            SELECT
                dst_ip,
                dst_port,
                protocol,
                SUM(bytes_sent) as bytes_total,
                SUM(packet_count) as packets,
                COUNT(*) as conn_count,
                MIN(start_time) as first_seen,
                MAX(start_time) as last_seen
            FROM connections
            WHERE src_ip = ? AND start_time >= ?
            GROUP BY dst_ip, dst_port, protocol
            ORDER BY bytes_total DESC
        """, (ip, start_time))

        # Get all connections as destination
        inbound = await self.db.fetch_all("""
            SELECT
                src_ip,
                dst_port,
                protocol,
                SUM(bytes_sent) as bytes_total,
                SUM(packet_count) as packets,
                COUNT(*) as conn_count,
                MIN(start_time) as first_seen,
                MAX(start_time) as last_seen
            FROM connections
            WHERE dst_ip = ? AND start_time >= ?
            GROUP BY src_ip, dst_port, protocol
            ORDER BY bytes_total DESC
        """, (ip, start_time))

        # Get top destinations
        top_dests = await self.db.fetch_all("""
            SELECT
                dst_ip,
                SUM(bytes_sent) as bytes_total,
                COUNT(*) as conn_count
            FROM connections
            WHERE src_ip = ? AND start_time >= ?
            GROUP BY dst_ip
            ORDER BY bytes_total DESC
            LIMIT 10
        """, (ip, start_time))

        # Get top ports
        top_ports = await self.db.fetch_all("""
            SELECT
                dst_port,
                protocol,
                SUM(bytes_sent) as bytes_total,
                COUNT(*) as conn_count
            FROM connections
            WHERE (src_ip = ? OR dst_ip = ?) AND start_time >= ? AND dst_port IS NOT NULL
            GROUP BY dst_port, protocol
            ORDER BY conn_count DESC
            LIMIT 10
        """, (ip, ip, start_time))

        # Get protocols used
        protocols = await self.db.fetch_all("""
            SELECT DISTINCT protocol
            FROM connections
            WHERE (src_ip = ? OR dst_ip = ?) AND start_time >= ?
        """, (ip, ip, start_time))

        return {
            "outbound": outbound,
            "inbound": inbound,
            "top_destinations": top_dests,
            "top_ports": top_ports,
            "protocols": [p["protocol"] for p in protocols],
        }

    async def get_traffic_stats(self, ip: str, hours: int = 24) -> dict:
        """Get traffic statistics for an IP."""
        start_time = time.time() - (hours * 3600)

        row = await self.db.fetch_one("""
            SELECT
                SUM(CASE WHEN src_ip = ? THEN bytes_sent ELSE 0 END) as bytes_out,
                SUM(CASE WHEN dst_ip = ? THEN bytes_sent ELSE 0 END) as bytes_in,
                SUM(packet_count) as packets,
                COUNT(DISTINCT CASE WHEN src_ip = ? THEN dst_ip ELSE src_ip END) as unique_peers
            FROM connections
            WHERE (src_ip = ? OR dst_ip = ?) AND start_time >= ?
        """, (ip, ip, ip, ip, ip, start_time))

        return {
            "bytes_out": row["bytes_out"] or 0 if row else 0,
            "bytes_in": row["bytes_in"] or 0 if row else 0,
            "packets": row["packets"] or 0 if row else 0,
            "unique_peers": row["unique_peers"] or 0 if row else 0,
        }

    def _row_to_connection(self, row: dict) -> Connection:
        """Convert database row to Connection object."""
        return Connection(
            id=row["id"],
            start_time=row["start_time"],
            end_time=row.get("end_time"),
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=row.get("src_port"),
            dst_port=row.get("dst_port"),
            protocol=row["protocol"],
            bytes_sent=row.get("bytes_sent", 0),
            bytes_recv=row.get("bytes_recv", 0),
            packet_count=row.get("packet_count", 0),
        )


class DNSRepository:
    """Repository for DNS query records."""

    def __init__(self, db: Database):
        self.db = db

    async def record(self, query: DNSQuery) -> int:
        """Record a DNS query."""
        return await self.db.insert("dns_queries", {
            "timestamp": query.timestamp,
            "src_ip": query.src_ip,
            "query_name": query.query_name,
            "query_type": query.query_type,
            "response_ip": query.response_ip,
            "is_anomalous": 1 if query.is_anomalous else 0,
            "anomaly_reason": query.anomaly_reason,
        })

    async def get_for_host(
        self,
        ip: str,
        hours: int = 24,
        limit: int = 100
    ) -> list[DNSQuery]:
        """Get recent DNS queries for a host."""
        start_time = time.time() - (hours * 3600)
        rows = await self.db.fetch_all("""
            SELECT * FROM dns_queries
            WHERE src_ip = ? AND timestamp >= ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (ip, start_time, limit))
        return [self._row_to_dns_query(row) for row in rows]

    async def get_anomalous(
        self,
        hours: int = 24,
        limit: int = 100
    ) -> list[DNSQuery]:
        """Get recent anomalous DNS queries."""
        start_time = time.time() - (hours * 3600)
        rows = await self.db.fetch_all("""
            SELECT * FROM dns_queries
            WHERE is_anomalous = 1 AND timestamp >= ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (start_time, limit))
        return [self._row_to_dns_query(row) for row in rows]

    async def cleanup_old(self, days: int = 7) -> int:
        """Delete DNS queries older than specified days."""
        cutoff = time.time() - (days * 86400)
        cursor = await self.db.execute(
            "DELETE FROM dns_queries WHERE timestamp < ?",
            (cutoff,)
        )
        await self.db.commit()
        return cursor.rowcount

    def _row_to_dns_query(self, row: dict) -> DNSQuery:
        """Convert database row to DNSQuery object."""
        return DNSQuery(
            id=row["id"],
            timestamp=row["timestamp"],
            src_ip=row["src_ip"],
            query_name=row["query_name"],
            query_type=row.get("query_type"),
            response_ip=row.get("response_ip"),
            is_anomalous=bool(row.get("is_anomalous")),
            anomaly_reason=row.get("anomaly_reason"),
        )


class ReportRepository:
    """Repository for AI-generated report records."""

    def __init__(self, db: Database):
        self.db = db

    async def create(self, report: Report) -> str:
        """Persist a report and return its UUID."""
        await self.db.insert("reports", {
            "report_uuid": report.report_uuid,
            "period_start": report.period_start,
            "period_end": report.period_end,
            "generated_at": report.generated_at,
            "model": report.model,
            "summary_markdown": report.summary_markdown,
            "digest_json": report.digest_json,
        })
        return report.report_uuid

    async def get_by_uuid(self, report_uuid: str) -> Report | None:
        """Get a report by UUID."""
        row = await self.db.fetch_one(
            "SELECT * FROM reports WHERE report_uuid = ?",
            (report_uuid,)
        )
        if not row:
            return None
        return self._row_to_report(row)

    async def list_recent(self, limit: int = 20) -> list[Report]:
        """List recent reports, newest first."""
        rows = await self.db.fetch_all(
            "SELECT * FROM reports ORDER BY generated_at DESC LIMIT ?",
            (limit,)
        )
        return [self._row_to_report(row) for row in rows]

    def _row_to_report(self, row: dict) -> Report:
        """Convert database row to Report object."""
        return Report(
            id=row["id"],
            report_uuid=row["report_uuid"],
            period_start=row.get("period_start"),
            period_end=row.get("period_end"),
            generated_at=row.get("generated_at"),
            model=row.get("model"),
            summary_markdown=row.get("summary_markdown"),
            digest_json=row.get("digest_json"),
        )


class SettingsRepository:
    """Key/value store for small pieces of persisted runtime state.

    Backed by the ``app_settings`` table. Used, for example, to remember the
    home-network gateway MAC so the away-from-home guard survives restarts.
    """

    def __init__(self, db: Database):
        self.db = db

    async def get(self, key: str) -> str | None:
        """Return the stored value for a key, or None if unset."""
        row = await self.db.fetch_one(
            "SELECT value FROM app_settings WHERE key = ?", (key,)
        )
        return row["value"] if row else None

    async def set(self, key: str, value: str) -> None:
        """Insert or replace the value for a key."""
        await self.db.execute(
            "INSERT INTO app_settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        await self.db.commit()

    async def delete(self, key: str) -> None:
        """Remove a key if present (no-op when absent)."""
        await self.db.execute("DELETE FROM app_settings WHERE key = ?", (key,))
        await self.db.commit()
