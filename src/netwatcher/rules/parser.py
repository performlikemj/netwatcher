"""YAML rule file parser."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from .engine import Rule, Condition, Operator

logger = logging.getLogger(__name__)


class RuleParser:
    """Parses YAML rule files into Rule objects.

    Expected YAML format:
    ```yaml
    rules:
      - id: rule_001
        name: "IoT external connection"
        type: detection
        severity: high
        conditions:
          - field: src_mac_vendor
            operator: in
            value: ["Google", "Amazon"]
          - field: dst_ip
            operator: not_in_network
            value: ["192.168.0.0/16"]
        actions: [notify, log]

    lists:
      allowed_ips:
        - "8.8.8.8"
        - "1.1.1.1"
    ```
    """

    SEVERITY_MAP = {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
        1: 1,
        2: 2,
        3: 3,
        4: 4,
    }

    def parse_file(self, path: Path) -> tuple[list[Rule], dict[str, list]]:
        """Parse a YAML rule file.

        Args:
            path: Path to YAML file

        Returns:
            Tuple of (rules list, lists dict)
        """
        with open(path) as f:
            data = yaml.safe_load(f)

        if not data:
            return [], {}

        rules = []
        for rule_def in data.get("rules", []):
            try:
                rule = self._parse_rule(rule_def)
                rules.append(rule)
            except Exception as e:
                logger.error(f"Failed to parse rule in {path}: {e}")

        lists = data.get("lists", {})

        return rules, lists

    def parse_string(self, content: str) -> tuple[list[Rule], dict[str, list]]:
        """Parse YAML content from string.

        Args:
            content: YAML string

        Returns:
            Tuple of (rules list, lists dict)
        """
        data = yaml.safe_load(content)

        if not data:
            return [], {}

        rules = []
        for rule_def in data.get("rules", []):
            try:
                rule = self._parse_rule(rule_def)
                rules.append(rule)
            except Exception as e:
                logger.error(f"Failed to parse rule: {e}")

        lists = data.get("lists", {})

        return rules, lists

    def _parse_rule(self, rule_def: dict) -> Rule:
        """Parse a single rule definition."""
        rule_id = rule_def.get("id") or rule_def.get("rule_id")
        if not rule_id:
            raise ValueError("Rule must have an 'id' field")

        name = rule_def.get("name", rule_id)
        rule_type = rule_def.get("type", "detection")

        if rule_type not in ("detection", "whitelist", "suppression"):
            raise ValueError(f"Invalid rule type: {rule_type}")

        # Parse conditions
        conditions = []
        for cond_def in rule_def.get("conditions", []):
            cond = self._parse_condition(cond_def)
            conditions.append(cond)

        # Parse severity
        severity_raw = rule_def.get("severity", "medium")
        severity = self.SEVERITY_MAP.get(severity_raw, 2)

        # Parse actions
        actions = rule_def.get("actions", ["log"])
        if isinstance(actions, str):
            actions = [actions]

        return Rule(
            rule_id=str(rule_id),
            name=name,
            rule_type=rule_type,
            conditions=conditions,
            severity=severity,
            enabled=rule_def.get("enabled", True),
            description=rule_def.get("description"),
            actions=actions,
            alert_type=rule_def.get("alert_type"),
            duration_hours=rule_def.get("duration_hours", 24),
        )

    def _parse_condition(self, cond_def: dict) -> Condition:
        """Parse a single condition."""
        field = cond_def.get("field")
        if not field:
            raise ValueError("Condition must have a 'field'")

        operator_str = cond_def.get("operator", "eq")
        try:
            operator = Operator(operator_str)
        except ValueError:
            raise ValueError(f"Invalid operator: {operator_str}")

        value = cond_def.get("value")

        return Condition(
            field=field,
            operator=operator,
            value=value,
        )


def rule_to_dict(rule: Rule) -> dict:
    """Convert a Rule to a dictionary for serialization."""
    return {
        "id": rule.rule_id,
        "name": rule.name,
        "type": rule.rule_type,
        "description": rule.description,
        "severity": rule.severity,
        "enabled": rule.enabled,
        "conditions": [
            {
                "field": c.field,
                "operator": c.operator.value,
                "value": c.value,
            }
            for c in rule.conditions
        ],
        "actions": rule.actions,
        "alert_type": rule.alert_type,
        "duration_hours": rule.duration_hours,
    }


def dict_to_rule(data: dict) -> Rule:
    """Convert a dictionary to a Rule."""
    parser = RuleParser()
    return parser._parse_rule(data)
