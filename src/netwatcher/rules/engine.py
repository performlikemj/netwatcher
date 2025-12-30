"""Rule evaluation engine for custom detection and suppression."""

from __future__ import annotations

import ipaddress
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from threading import RLock
from typing import Any, Callable

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileModifiedEvent

logger = logging.getLogger(__name__)


class Operator(Enum):
    """Supported comparison operators."""
    EQ = "eq"
    NE = "ne"
    GT = "gt"
    LT = "lt"
    GTE = "gte"
    LTE = "lte"
    IN = "in"
    NOT_IN = "not_in"
    IN_NETWORK = "in_network"
    NOT_IN_NETWORK = "not_in_network"
    BETWEEN = "between"
    NOT_BETWEEN = "not_between"
    MATCHES = "matches"  # regex
    CONTAINS = "contains"
    STARTS_WITH = "starts_with"
    ENDS_WITH = "ends_with"


@dataclass
class Condition:
    """Single rule condition."""
    field: str
    operator: Operator
    value: Any

    def __post_init__(self):
        if isinstance(self.operator, str):
            self.operator = Operator(self.operator)


@dataclass
class Rule:
    """Detection or suppression rule."""
    rule_id: str
    name: str
    rule_type: str  # detection, whitelist, suppression
    conditions: list[Condition]
    severity: int = 2
    enabled: bool = True
    description: str | None = None
    actions: list[str] = field(default_factory=lambda: ["log"])
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    # For suppression rules
    alert_type: str | None = None
    duration_hours: int = 24


@dataclass
class RuleMatch:
    """Result of rule evaluation."""
    rule: Rule
    matched: bool
    field_values: dict = field(default_factory=dict)


class RuleFileHandler(FileSystemEventHandler):
    """Watchdog handler for rule file changes."""

    def __init__(self, callback: Callable[[], None]):
        self.callback = callback

    def on_modified(self, event):
        if isinstance(event, FileModifiedEvent) and event.src_path.endswith(('.yaml', '.yml')):
            logger.info(f"Rule file changed: {event.src_path}")
            self.callback()


class RuleEngine:
    """Evaluates custom rules against network events.

    Supports:
    - Detection rules: Generate alerts when conditions match
    - Whitelist rules: Skip detection for matching events
    - Suppression rules: Suppress specific alert types
    """

    # Valid fields that can be used in rule conditions
    VALID_FIELDS = {
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "src_mac", "dst_mac", "src_mac_vendor", "dst_mac_vendor",
        "bytes", "packet_count", "length",
        "hour_of_day", "day_of_week",
        "alert_type", "severity",
    }

    def __init__(self, rules_path: str | Path | None = None):
        """Initialize rule engine.

        Args:
            rules_path: Path to rules directory. If None, no file-based rules.
        """
        self.rules_path = Path(rules_path).expanduser() if rules_path else None
        self.detection_rules: list[Rule] = []
        self.whitelist_rules: list[Rule] = []
        self.suppression_rules: list[Rule] = []
        self.lists: dict[str, list[str]] = {}
        self._lock = RLock()
        self._observer: Observer | None = None
        self._stats = {
            "rules_loaded": 0,
            "events_evaluated": 0,
            "detection_matches": 0,
            "whitelist_matches": 0,
            "suppression_matches": 0,
        }

    def load_rules(self) -> None:
        """Load all rules from the rules directory."""
        if not self.rules_path:
            return

        if not self.rules_path.exists():
            logger.info(f"Rules directory does not exist: {self.rules_path}")
            return

        from .parser import RuleParser
        parser = RuleParser()

        with self._lock:
            self.detection_rules = []
            self.whitelist_rules = []
            self.suppression_rules = []
            self.lists = {}

            for yaml_file in self.rules_path.glob("*.yaml"):
                try:
                    rules, lists = parser.parse_file(yaml_file)
                    self._add_rules(rules)
                    self.lists.update(lists)
                except Exception as e:
                    logger.error(f"Failed to load rules from {yaml_file}: {e}")

            for yml_file in self.rules_path.glob("*.yml"):
                try:
                    rules, lists = parser.parse_file(yml_file)
                    self._add_rules(rules)
                    self.lists.update(lists)
                except Exception as e:
                    logger.error(f"Failed to load rules from {yml_file}: {e}")

            self._stats["rules_loaded"] = (
                len(self.detection_rules) +
                len(self.whitelist_rules) +
                len(self.suppression_rules)
            )

        logger.info(
            f"Loaded {len(self.detection_rules)} detection, "
            f"{len(self.whitelist_rules)} whitelist, "
            f"{len(self.suppression_rules)} suppression rules"
        )

    def _add_rules(self, rules: list[Rule]) -> None:
        """Add rules to appropriate lists."""
        for rule in rules:
            if rule.rule_type == "detection":
                self.detection_rules.append(rule)
            elif rule.rule_type == "whitelist":
                self.whitelist_rules.append(rule)
            elif rule.rule_type == "suppression":
                self.suppression_rules.append(rule)

    def add_rule(self, rule: Rule) -> None:
        """Add a single rule dynamically."""
        with self._lock:
            self._add_rules([rule])
            self._stats["rules_loaded"] += 1

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a rule by ID."""
        with self._lock:
            for rule_list in [self.detection_rules, self.whitelist_rules, self.suppression_rules]:
                for i, rule in enumerate(rule_list):
                    if rule.rule_id == rule_id:
                        rule_list.pop(i)
                        self._stats["rules_loaded"] -= 1
                        return True
        return False

    def evaluate_event(self, event: Any) -> list[dict]:
        """Evaluate detection rules against a network event.

        Args:
            event: Network event (PacketEvent or similar)

        Returns:
            List of alert dicts for matching detection rules
        """
        with self._lock:
            self._stats["events_evaluated"] += 1

            # Extract event fields
            fields = self._extract_fields(event)

            # Check whitelist first - if any match, skip detection
            for rule in self.whitelist_rules:
                if rule.enabled and self._matches(rule, fields):
                    self._stats["whitelist_matches"] += 1
                    return []

            # Check detection rules
            alerts = []
            for rule in self.detection_rules:
                if rule.enabled and self._matches(rule, fields):
                    self._stats["detection_matches"] += 1
                    alerts.append(self._create_alert(rule, fields))

            return alerts

    def should_suppress(self, alert: dict) -> bool:
        """Check if an alert should be suppressed.

        Args:
            alert: Alert dict with type, src_ip, etc.

        Returns:
            True if alert matches a suppression rule
        """
        with self._lock:
            fields = {
                "alert_type": alert.get("type") or alert.get("alert_type"),
                "src_ip": alert.get("src_ip"),
                "dst_ip": alert.get("dst_ip"),
                "severity": alert.get("severity", 2),
            }

            for rule in self.suppression_rules:
                if not rule.enabled:
                    continue

                # Check alert type match if specified
                if rule.alert_type and fields.get("alert_type") != rule.alert_type:
                    continue

                if self._matches(rule, fields):
                    self._stats["suppression_matches"] += 1
                    return True

        return False

    def _extract_fields(self, event: Any) -> dict:
        """Extract fields from event for rule evaluation."""
        fields = {}

        # Standard packet fields
        for attr in ["src_ip", "dst_ip", "src_port", "dst_port", "protocol",
                     "src_mac", "dst_mac", "length", "bytes"]:
            if hasattr(event, attr):
                fields[attr] = getattr(event, attr)

        # Computed fields
        now = time.localtime()
        fields["hour_of_day"] = now.tm_hour
        fields["day_of_week"] = now.tm_wday

        # Vendor lookup (if available)
        if hasattr(event, "src_mac_vendor"):
            fields["src_mac_vendor"] = event.src_mac_vendor
        if hasattr(event, "dst_mac_vendor"):
            fields["dst_mac_vendor"] = event.dst_mac_vendor

        return fields

    def _matches(self, rule: Rule, fields: dict) -> bool:
        """Check if all rule conditions match the fields."""
        return all(
            self._evaluate_condition(cond, fields)
            for cond in rule.conditions
        )

    def _evaluate_condition(self, cond: Condition, fields: dict) -> bool:
        """Evaluate a single condition against field values."""
        field_value = fields.get(cond.field)
        target = self._resolve_value(cond.value)

        if field_value is None:
            return False

        op = cond.operator

        if op == Operator.EQ:
            return field_value == target
        elif op == Operator.NE:
            return field_value != target
        elif op == Operator.GT:
            return field_value > target
        elif op == Operator.LT:
            return field_value < target
        elif op == Operator.GTE:
            return field_value >= target
        elif op == Operator.LTE:
            return field_value <= target
        elif op == Operator.IN:
            return field_value in target
        elif op == Operator.NOT_IN:
            return field_value not in target
        elif op == Operator.IN_NETWORK:
            return self._ip_in_networks(field_value, target)
        elif op == Operator.NOT_IN_NETWORK:
            return not self._ip_in_networks(field_value, target)
        elif op == Operator.BETWEEN:
            return target[0] <= field_value <= target[1]
        elif op == Operator.NOT_BETWEEN:
            return not (target[0] <= field_value <= target[1])
        elif op == Operator.MATCHES:
            return bool(re.match(target, str(field_value)))
        elif op == Operator.CONTAINS:
            return target in str(field_value)
        elif op == Operator.STARTS_WITH:
            return str(field_value).startswith(target)
        elif op == Operator.ENDS_WITH:
            return str(field_value).endswith(target)

        return False

    def _resolve_value(self, value: Any) -> Any:
        """Resolve value, handling list references."""
        if isinstance(value, str) and value.startswith("@list:"):
            list_name = value[6:]
            return self.lists.get(list_name, [])
        return value

    def _ip_in_networks(self, ip: str, networks: list[str]) -> bool:
        """Check if IP is in any of the specified networks."""
        try:
            addr = ipaddress.ip_address(ip)
            for net_str in networks:
                try:
                    network = ipaddress.ip_network(net_str, strict=False)
                    if addr in network:
                        return True
                except ValueError:
                    continue
        except ValueError:
            pass
        return False

    def _create_alert(self, rule: Rule, fields: dict) -> dict:
        """Create alert dict from matching rule."""
        return {
            "type": f"custom_{rule.rule_id}",
            "rule_id": rule.rule_id,
            "rule_name": rule.name,
            "severity": rule.severity,
            "src_ip": fields.get("src_ip"),
            "dst_ip": fields.get("dst_ip"),
            "src_port": fields.get("src_port"),
            "dst_port": fields.get("dst_port"),
            "description": rule.description,
            "actions": rule.actions,
        }

    def start_hot_reload(self) -> None:
        """Start watching rules directory for changes."""
        if not self.rules_path or self._observer:
            return

        if not self.rules_path.exists():
            self.rules_path.mkdir(parents=True, exist_ok=True)

        self._observer = Observer()
        handler = RuleFileHandler(self.load_rules)
        self._observer.schedule(handler, str(self.rules_path), recursive=False)
        self._observer.start()
        logger.info(f"Started hot-reload watcher for {self.rules_path}")

    def stop_hot_reload(self) -> None:
        """Stop the file watcher."""
        if self._observer:
            self._observer.stop()
            self._observer.join()
            self._observer = None
            logger.info("Stopped hot-reload watcher")

    def get_all_rules(self) -> list[Rule]:
        """Get all loaded rules."""
        with self._lock:
            return (
                list(self.detection_rules) +
                list(self.whitelist_rules) +
                list(self.suppression_rules)
            )

    def snapshot(self) -> dict:
        """Return current engine state."""
        with self._lock:
            return {
                "detection_rules": len(self.detection_rules),
                "whitelist_rules": len(self.whitelist_rules),
                "suppression_rules": len(self.suppression_rules),
                "lists": len(self.lists),
                "hot_reload_active": self._observer is not None,
                "stats": dict(self._stats),
            }
