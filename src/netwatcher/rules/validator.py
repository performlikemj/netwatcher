"""Rule validation for syntax and semantic correctness."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .engine import Rule, Condition, Operator, RuleEngine


@dataclass
class ValidationError:
    """Validation error with context."""
    field: str
    message: str
    severity: str = "error"  # error, warning


class RuleValidator:
    """Validates rules for correctness before loading.

    Checks:
    - Required fields present
    - Valid field names
    - Valid operators for field types
    - Valid IP networks
    - Valid regex patterns
    - Logical consistency
    """

    # Field type mapping for operator validation
    FIELD_TYPES = {
        "src_ip": "ip",
        "dst_ip": "ip",
        "src_port": "int",
        "dst_port": "int",
        "protocol": "string",
        "src_mac": "mac",
        "dst_mac": "mac",
        "src_mac_vendor": "string",
        "dst_mac_vendor": "string",
        "bytes": "int",
        "packet_count": "int",
        "length": "int",
        "hour_of_day": "int",
        "day_of_week": "int",
        "alert_type": "string",
        "severity": "int",
    }

    # Operators valid for each type
    TYPE_OPERATORS = {
        "ip": {
            Operator.EQ, Operator.NE, Operator.IN, Operator.NOT_IN,
            Operator.IN_NETWORK, Operator.NOT_IN_NETWORK,
            Operator.MATCHES, Operator.STARTS_WITH,
        },
        "int": {
            Operator.EQ, Operator.NE, Operator.GT, Operator.LT,
            Operator.GTE, Operator.LTE, Operator.IN, Operator.NOT_IN,
            Operator.BETWEEN, Operator.NOT_BETWEEN,
        },
        "string": {
            Operator.EQ, Operator.NE, Operator.IN, Operator.NOT_IN,
            Operator.MATCHES, Operator.CONTAINS,
            Operator.STARTS_WITH, Operator.ENDS_WITH,
        },
        "mac": {
            Operator.EQ, Operator.NE, Operator.IN, Operator.NOT_IN,
            Operator.MATCHES, Operator.STARTS_WITH,
        },
    }

    def validate(self, rule: Rule) -> list[ValidationError]:
        """Validate a rule and return any errors.

        Args:
            rule: Rule to validate

        Returns:
            List of validation errors (empty if valid)
        """
        errors = []

        # Check required fields
        if not rule.rule_id:
            errors.append(ValidationError("rule_id", "Rule ID is required"))

        if not rule.name:
            errors.append(ValidationError("name", "Rule name is required"))

        if rule.rule_type not in ("detection", "whitelist", "suppression"):
            errors.append(ValidationError(
                "rule_type",
                f"Invalid rule type: {rule.rule_type}"
            ))

        if not rule.conditions:
            errors.append(ValidationError(
                "conditions",
                "Rule must have at least one condition",
                severity="warning"
            ))

        # Validate each condition
        for i, cond in enumerate(rule.conditions):
            cond_errors = self._validate_condition(cond, i)
            errors.extend(cond_errors)

        # Validate severity
        if rule.severity not in (1, 2, 3, 4):
            errors.append(ValidationError(
                "severity",
                f"Severity must be 1-4, got: {rule.severity}"
            ))

        # Validate actions
        valid_actions = {"log", "notify", "block", "tag"}
        for action in rule.actions:
            if action not in valid_actions:
                errors.append(ValidationError(
                    "actions",
                    f"Unknown action: {action}",
                    severity="warning"
                ))

        return errors

    def _validate_condition(
        self,
        cond: Condition,
        index: int
    ) -> list[ValidationError]:
        """Validate a single condition."""
        errors = []
        prefix = f"conditions[{index}]"

        # Check field is known
        if cond.field not in RuleEngine.VALID_FIELDS:
            errors.append(ValidationError(
                f"{prefix}.field",
                f"Unknown field: {cond.field}"
            ))
            return errors  # Can't validate further without valid field

        # Check operator is valid for field type
        field_type = self.FIELD_TYPES.get(cond.field, "string")
        valid_ops = self.TYPE_OPERATORS.get(field_type, set())

        if cond.operator not in valid_ops:
            errors.append(ValidationError(
                f"{prefix}.operator",
                f"Operator '{cond.operator.value}' not valid for {field_type} field"
            ))

        # Validate value based on operator
        value_errors = self._validate_value(cond, prefix)
        errors.extend(value_errors)

        return errors

    def _validate_value(
        self,
        cond: Condition,
        prefix: str
    ) -> list[ValidationError]:
        """Validate condition value."""
        errors = []
        value = cond.value

        # List reference is always valid (resolved at runtime)
        if isinstance(value, str) and value.startswith("@list:"):
            return errors

        # Validate based on operator
        if cond.operator in (Operator.IN, Operator.NOT_IN):
            if not isinstance(value, list):
                errors.append(ValidationError(
                    f"{prefix}.value",
                    f"IN/NOT_IN operator requires a list value"
                ))

        elif cond.operator in (Operator.IN_NETWORK, Operator.NOT_IN_NETWORK):
            if not isinstance(value, list):
                value = [value]
            for net in value:
                try:
                    ipaddress.ip_network(net, strict=False)
                except ValueError as e:
                    errors.append(ValidationError(
                        f"{prefix}.value",
                        f"Invalid network: {net} - {e}"
                    ))

        elif cond.operator in (Operator.BETWEEN, Operator.NOT_BETWEEN):
            if not isinstance(value, list) or len(value) != 2:
                errors.append(ValidationError(
                    f"{prefix}.value",
                    "BETWEEN operator requires [min, max] list"
                ))

        elif cond.operator == Operator.MATCHES:
            try:
                re.compile(value)
            except re.error as e:
                errors.append(ValidationError(
                    f"{prefix}.value",
                    f"Invalid regex: {e}"
                ))

        return errors

    def validate_yaml(self, content: str) -> list[ValidationError]:
        """Validate YAML rule content.

        Args:
            content: YAML string

        Returns:
            List of validation errors
        """
        from .parser import RuleParser

        errors = []
        parser = RuleParser()

        try:
            rules, lists = parser.parse_string(content)
        except Exception as e:
            errors.append(ValidationError("yaml", f"YAML parse error: {e}"))
            return errors

        for i, rule in enumerate(rules):
            rule_errors = self.validate(rule)
            for err in rule_errors:
                err.field = f"rules[{i}].{err.field}"
            errors.extend(rule_errors)

        return errors
