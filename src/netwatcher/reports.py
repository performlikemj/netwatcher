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

# Keep the rendered prompt comfortably within the on-device model's context.
_PROMPT_CHAR_BUDGET = 6000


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
        """Render a compact instruction + JSON-data prompt for the model."""
        hours = digest.get("hours", 24)

        def _truncate(items: list, n: int) -> list:
            return items[:n]

        data = {
            "period_hours": hours,
            "total_alerts": digest.get("total_alerts", 0),
            "alerts_by_severity": digest.get("alerts_by_severity", {}),
            "top_alerts": _truncate(digest.get("top_alerts", []), 15),
            "device_count": digest.get("device_count", 0),
            "new_devices": _truncate(digest.get("new_devices", []), 10),
            "top_talkers": _truncate(digest.get("top_talkers", []), 10),
            "anomalous_dns": _truncate(digest.get("anomalous_dns", []), 15),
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
