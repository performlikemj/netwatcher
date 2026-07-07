"""AI-generated network-security report generation.

Gathers a digest of recent activity from the storage repositories, renders a
compact prompt, and invokes the on-device Apple Foundation Models helper
(``native/bin/nw-ai-report``) to produce a GitHub-flavored Markdown summary.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time

from .storage import (
    AlertRepository,
    ConnectionRepository,
    DeviceRepository,
    DNSRepository,
    Report,
    ReportRepository,
    TrafficRepository,
)

logger = logging.getLogger(__name__)

# Severity code -> human label, matching the rest of the codebase.
_SEVERITY_LABELS = {1: "low", 2: "medium", 3: "high", 4: "critical"}

# The Apple Foundation on-device model has a HARD 4096-token context that must
# cover the helper's session instructions (~120 tokens, set in
# native/nw-ai-report.swift), this prompt, AND response headroom. Dense JSON with
# UUIDs/epoch timestamps tokenizes at ~1.5-2 chars/token, so a char budget well
# under the raw limit is required. At 3000 chars the prompt is ~1500-1800 tokens,
# leaving ample room for the reply. DO NOT raise this without re-checking the
# 4096-token ceiling -- overflow makes the helper exit 3 (MODEL_ERROR).
_PROMPT_CHAR_BUDGET = 3000


class ReportUnavailable(Exception):
    """The report could not be generated because the model/helper is unavailable.

    Callers should surface this to the user as an actionable 503 (e.g. build the
    helper, or enable Apple Intelligence).
    """


class ReportError(Exception):
    """The report generation failed unexpectedly (timeout, crash, empty output)."""


class ReportGenerator:
    """Builds security-report digests and drives the on-device model helper."""

    def __init__(
        self,
        alert_repo: AlertRepository,
        traffic_repo: TrafficRepository,
        dns_repo: DNSRepository,
        connection_repo: ConnectionRepository,
        device_repo: DeviceRepository,
        report_repo: ReportRepository,
        helper_path: str,
        model_label: str,
        timeout_seconds: int = 120,
    ):
        self.alert_repo = alert_repo
        self.traffic_repo = traffic_repo
        self.dns_repo = dns_repo
        self.connection_repo = connection_repo
        self.device_repo = device_repo
        self.report_repo = report_repo
        self.helper_path = helper_path
        self.model_label = model_label
        self.timeout_seconds = timeout_seconds

    async def gather_digest(self, hours: int) -> dict:
        """Collect a structured summary of activity over the past ``hours``."""
        now = time.time()
        start = now - (hours * 3600)

        # Alert totals and per-severity breakdown.
        total_alerts = await self.alert_repo.get_count(start=start)
        by_severity: dict[str, int] = {}
        for code, label in _SEVERITY_LABELS.items():
            # get_count uses severity_gte, so subtract the next tier to isolate one.
            at_least = await self.alert_repo.get_count(start=start, severity_gte=code)
            above = await self.alert_repo.get_count(start=start, severity_gte=code + 1)
            by_severity[label] = at_least - above

        # Top alerts: severity first, then recency.
        recent_alerts = await self.alert_repo.search(start=start, limit=500)
        recent_alerts.sort(key=lambda a: (a.severity, a.timestamp), reverse=True)
        top_alerts = [
            {
                "uuid": a.alert_uuid,
                "type": a.alert_type,
                "title": a.title,
                "severity": a.severity,
                "severity_label": _SEVERITY_LABELS.get(a.severity, "unknown"),
                "src_ip": a.src_ip,
                "timestamp": a.timestamp,
            }
            for a in recent_alerts[:15]
        ]

        # Devices: total count and those first seen inside the window.
        all_devices = await self.device_repo.get_all(limit=1000)
        device_count = len(all_devices)
        new_devices = [
            {
                "mac": d.mac,
                "vendor": d.vendor,
                "label": d.user_label,
                "first_seen": d.first_seen,
            }
            for d in all_devices
            if d.first_seen is not None and d.first_seen >= start
        ]

        # Top talkers by traffic volume.
        top_talkers = await self.traffic_repo.get_top_talkers(hours=hours, limit=10)

        # Anomalous DNS activity.
        anomalous_dns_rows = await self.dns_repo.get_anomalous(hours=hours, limit=25)
        anomalous_dns = [
            {
                "query_name": q.query_name,
                "src_ip": q.src_ip,
                "reason": q.anomaly_reason,
                "timestamp": q.timestamp,
            }
            for q in anomalous_dns_rows
        ]

        return {
            "period_start": start,
            "period_end": now,
            "hours": hours,
            "total_alerts": total_alerts,
            "alerts_by_severity": by_severity,
            "top_alerts": top_alerts,
            "device_count": device_count,
            "new_devices": new_devices,
            "top_talkers": top_talkers,
            "anomalous_dns": anomalous_dns,
        }

    def render_prompt(self, digest: dict) -> str:
        """Render a compact instruction + JSON-data prompt for the model.

        The stored digest (see ``gather_digest``) keeps full fidelity for
        storage/dashboard use. Here we strip token-expensive noise -- UUIDs,
        epoch timestamps, raw byte counts -- so the prompt fits the on-device
        model's 4096-token context (see ``_PROMPT_CHAR_BUDGET``).
        """
        hours = digest.get("hours", 24)

        def _truncate(items: list, n: int) -> list:
            return items[:n]

        # Drop UUIDs and coarsen timestamps; the model never needs either and
        # they are the single biggest source of wasted tokens.
        top_alerts = [
            {
                "type": a.get("type"),
                "title": a.get("title"),
                "severity": a.get("severity"),
                "severity_label": a.get("severity_label"),
                "src_ip": a.get("src_ip"),
                "time": _short_time(a.get("timestamp")),
            }
            for a in _truncate(digest.get("top_alerts", []), 10)
        ]

        # Humanize byte counts so long integers don't blow the token budget.
        top_talkers = [
            {
                "src_ip": t.get("src_ip"),
                "bytes": _humanize_bytes(t.get("bytes", 0)),
            }
            for t in _truncate(digest.get("top_talkers", []), 10)
        ]

        anomalous_dns = [
            {
                "query_name": q.get("query_name"),
                "src_ip": q.get("src_ip"),
                "reason": q.get("reason"),
                "time": _short_time(q.get("timestamp")),
            }
            for q in _truncate(digest.get("anomalous_dns", []), 15)
        ]

        new_devices = [
            {
                "mac": d.get("mac"),
                "vendor": d.get("vendor"),
                "label": d.get("label"),
                "first_seen": _short_time(d.get("first_seen")),
            }
            for d in _truncate(digest.get("new_devices", []), 10)
        ]

        data = {
            "period_hours": hours,
            "total_alerts": digest.get("total_alerts", 0),
            "alerts_by_severity": digest.get("alerts_by_severity", {}),
            "top_alerts": top_alerts,
            "device_count": digest.get("device_count", 0),
            "new_devices": new_devices,
            "top_talkers": top_talkers,
            "anomalous_dns": anomalous_dns,
        }

        instructions = (
            f"You are a security assistant for a HOME network. Below is JSON "
            f"summarizing the last {hours} hours of monitoring data. Write a concise "
            "GitHub-flavored Markdown report that summarizes the security posture, "
            "explicitly calls out anything that needs the owner's review (unfamiliar "
            "devices, high/critical alerts, suspicious DNS or talkers), and reassures "
            "when things look normal. Be factual and grounded ONLY in the data given "
            "-- do not invent devices, IPs, or events not present below. The severity "
            "scale is 1=low, 2=medium, 3=high, 4=critical; use each alert's "
            "severity_label and never re-rank it. Prefer short sections with headings "
            "and bullet points.\n\n"
        )

        prompt = instructions + "```json\n" + json.dumps(data, default=str) + "\n```\n"

        if len(prompt) > _PROMPT_CHAR_BUDGET:
            # Progressively trim the largest lists until we fit the budget.
            for key in ("anomalous_dns", "top_talkers", "top_alerts", "new_devices"):
                while len(prompt) > _PROMPT_CHAR_BUDGET and data[key]:
                    data[key] = data[key][:-1]
                    prompt = instructions + "```json\n" + json.dumps(data, default=str) + "\n```\n"
                if len(prompt) <= _PROMPT_CHAR_BUDGET:
                    break

        return prompt

    async def invoke_model(self, prompt: str) -> str:
        """Run the helper binary and return cleaned Markdown output.

        Raises ReportUnavailable when the helper is missing or the model is
        unavailable (exit 2); ReportError on timeout, crash, or empty output.
        """
        if not os.path.exists(self.helper_path):
            raise ReportUnavailable("AI helper not built — run native/build.sh")

        try:
            proc = await asyncio.create_subprocess_exec(
                self.helper_path,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            raise ReportError(f"Failed to launch AI helper: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(prompt.encode()),
                timeout=self.timeout_seconds,
            )
        except asyncio.TimeoutError:
            proc.kill()
            try:
                await proc.communicate()
            except Exception:  # pragma: no cover - defensive cleanup
                pass
            raise ReportError(
                f"AI helper timed out after {self.timeout_seconds}s"
            )

        stderr_text = stderr.decode(errors="replace").strip()

        if proc.returncode == 2:
            raise ReportUnavailable(
                f"Apple on-device model unavailable: {stderr_text}. "
                "Ensure Apple Intelligence is enabled (macOS 26+)."
            )
        if proc.returncode != 0:
            raise ReportError(
                f"AI helper failed (exit {proc.returncode}): {stderr_text}"
            )

        text = _strip_code_fences(stdout.decode(errors="replace"))
        if not text:
            raise ReportError("AI helper produced empty output")
        return text

    async def generate(self, hours: int) -> Report:
        """Gather, render, invoke, and persist a report; return the Report."""
        digest = await self.gather_digest(hours)
        prompt = self.render_prompt(digest)
        summary = await self.invoke_model(prompt)

        report = Report(
            summary_markdown=summary,
            period_start=digest["period_start"],
            period_end=digest["period_end"],
            generated_at=time.time(),
            model=self.model_label,
            digest_json=json.dumps(digest, default=str),
        )
        await self.report_repo.create(report)
        return report


def _short_time(ts) -> str | None:
    """Render an epoch timestamp as a compact local 'MM-DD HH:MM' string.

    Coarse on purpose: the model only needs rough ordering, and dropping the
    seconds/year saves tokens versus a full ISO timestamp or raw float.
    """
    if ts is None:
        return None
    try:
        return time.strftime("%m-%d %H:%M", time.localtime(float(ts)))
    except (TypeError, ValueError, OSError):
        return None


def _humanize_bytes(n) -> str:
    """Render a byte count compactly (e.g. '1.2 MB') to save prompt tokens."""
    try:
        value = float(n)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _strip_code_fences(text: str) -> str:
    """Strip a leading ```markdown / ``` fence and trailing ``` from model output."""
    text = text.strip()
    if not text:
        return text

    lines = text.split("\n")
    if lines and lines[0].strip().startswith("```"):
        lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines)

    return text.strip()
