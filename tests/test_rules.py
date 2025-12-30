"""Tests for custom rule engine."""

import os
import tempfile
from dataclasses import dataclass

import pytest
import yaml

from netwatcher.rules.engine import RuleEngine, Rule, Condition, Operator
from netwatcher.rules.parser import RuleParser
from netwatcher.rules.validator import RuleValidator


@dataclass
class MockEvent:
    """Mock event for rule testing."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int = 100


class TestOperator:
    def test_operator_values(self):
        """Test that operator enum has expected values."""
        assert Operator.EQ.value == "eq"
        assert Operator.NE.value == "ne"
        assert Operator.GT.value == "gt"
        assert Operator.IN.value == "in"
        assert Operator.IN_NETWORK.value == "in_network"
        assert Operator.MATCHES.value == "matches"


class TestCondition:
    def test_condition_creation(self):
        """Test creating a condition."""
        cond = Condition(field="src_ip", operator=Operator.EQ, value="192.168.1.1")
        assert cond.field == "src_ip"
        assert cond.operator == Operator.EQ
        assert cond.value == "192.168.1.1"

    def test_condition_from_string_operator(self):
        """Test creating condition with string operator."""
        cond = Condition(field="dst_port", operator="eq", value=80)
        assert cond.operator == Operator.EQ


class TestRule:
    def test_rule_creation(self):
        """Test creating a rule."""
        rule = Rule(
            rule_id="test_rule",
            name="Test Rule",
            rule_type="detection",
            conditions=[
                Condition(field="dst_port", operator=Operator.EQ, value=22),
            ],
            severity=2,
        )
        assert rule.rule_id == "test_rule"
        assert rule.enabled is True
        assert len(rule.conditions) == 1

    def test_rule_with_actions(self):
        """Test rule with custom actions."""
        rule = Rule(
            rule_id="action_rule",
            name="Action Rule",
            rule_type="detection",
            conditions=[],
            actions=["notify", "log"],
        )
        assert "notify" in rule.actions
        assert "log" in rule.actions


class TestRuleEngine:
    def test_engine_creation(self):
        """Test creating a rule engine."""
        engine = RuleEngine()
        assert engine is not None

    def test_add_detection_rule(self):
        """Test adding a detection rule."""
        engine = RuleEngine()

        rule = Rule(
            rule_id="detect_ssh",
            name="SSH Detection",
            rule_type="detection",
            conditions=[
                Condition(field="dst_port", operator=Operator.EQ, value=22),
            ],
        )
        engine.add_rule(rule)

        all_rules = engine.get_all_rules()
        assert len(all_rules) == 1
        assert all_rules[0].rule_id == "detect_ssh"

    def test_evaluate_matching_event(self):
        """Test evaluating event that matches a rule."""
        engine = RuleEngine()

        rule = Rule(
            rule_id="ssh_rule",
            name="SSH Rule",
            rule_type="detection",
            conditions=[
                Condition(field="dst_port", operator=Operator.EQ, value=22),
            ],
        )
        engine.add_rule(rule)

        event = MockEvent(
            src_ip="192.168.1.10",
            dst_ip="10.0.0.1",
            src_port=54321,
            dst_port=22,
            protocol="TCP",
        )

        alerts = engine.evaluate_event(event)
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "ssh_rule"

    def test_evaluate_non_matching_event(self):
        """Test evaluating event that doesn't match."""
        engine = RuleEngine()

        rule = Rule(
            rule_id="ssh_rule",
            name="SSH Rule",
            rule_type="detection",
            conditions=[
                Condition(field="dst_port", operator=Operator.EQ, value=22),
            ],
        )
        engine.add_rule(rule)

        event = MockEvent(
            src_ip="192.168.1.10",
            dst_ip="10.0.0.1",
            src_port=54321,
            dst_port=80,  # HTTP, not SSH
            protocol="TCP",
        )

        alerts = engine.evaluate_event(event)
        assert len(alerts) == 0

    def test_whitelist_rule(self):
        """Test that whitelist rules prevent detection."""
        engine = RuleEngine()

        # Detection rule for SSH
        detection = Rule(
            rule_id="detect_ssh",
            name="SSH Detection",
            rule_type="detection",
            conditions=[
                Condition(field="dst_port", operator=Operator.EQ, value=22),
            ],
        )

        # Whitelist rule for known admin
        whitelist = Rule(
            rule_id="whitelist_admin",
            name="Whitelist Admin",
            rule_type="whitelist",
            conditions=[
                Condition(field="src_ip", operator=Operator.EQ, value="192.168.1.100"),
            ],
        )

        engine.add_rule(detection)
        engine.add_rule(whitelist)

        # Admin connecting to SSH - should be whitelisted
        admin_event = MockEvent(
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            src_port=54321,
            dst_port=22,
            protocol="TCP",
        )
        alerts = engine.evaluate_event(admin_event)
        assert len(alerts) == 0

        # Other user connecting to SSH - should trigger
        other_event = MockEvent(
            src_ip="192.168.1.50",
            dst_ip="10.0.0.1",
            src_port=54322,
            dst_port=22,
            protocol="TCP",
        )
        alerts = engine.evaluate_event(other_event)
        assert len(alerts) == 1

    def test_suppression_rule(self):
        """Test suppression rules."""
        engine = RuleEngine()

        suppression = Rule(
            rule_id="suppress_scanner",
            name="Suppress Scanner",
            rule_type="suppression",
            conditions=[
                Condition(field="src_ip", operator=Operator.EQ, value="192.168.1.50"),
            ],
            alert_type="port_scan",
        )
        engine.add_rule(suppression)

        # Alert from scanner should be suppressed
        alert = {"type": "port_scan", "src_ip": "192.168.1.50"}
        assert engine.should_suppress(alert) is True

        # Alert from other host should not be suppressed
        other_alert = {"type": "port_scan", "src_ip": "192.168.1.100"}
        assert engine.should_suppress(other_alert) is False

    def test_remove_rule(self):
        """Test removing a rule."""
        engine = RuleEngine()

        rule = Rule(
            rule_id="temp_rule",
            name="Temporary Rule",
            rule_type="detection",
            conditions=[],
        )
        engine.add_rule(rule)
        assert len(engine.get_all_rules()) == 1

        engine.remove_rule("temp_rule")
        assert len(engine.get_all_rules()) == 0

    def test_snapshot(self):
        """Test getting engine snapshot."""
        engine = RuleEngine()

        snapshot = engine.snapshot()

        assert "detection_rules" in snapshot
        assert "whitelist_rules" in snapshot
        assert "suppression_rules" in snapshot
        assert "stats" in snapshot

    def test_in_network_operator(self):
        """Test IP in network matching."""
        engine = RuleEngine()

        rule = Rule(
            rule_id="internal_only",
            name="Internal Only",
            rule_type="detection",
            conditions=[
                Condition(
                    field="dst_ip",
                    operator=Operator.NOT_IN_NETWORK,
                    value=["192.168.0.0/16", "10.0.0.0/8"],
                ),
            ],
        )
        engine.add_rule(rule)

        # External destination
        external_event = MockEvent(
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
        )
        alerts = engine.evaluate_event(external_event)
        assert len(alerts) == 1

        # Internal destination
        internal_event = MockEvent(
            src_ip="192.168.1.10",
            dst_ip="192.168.1.20",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
        )
        alerts = engine.evaluate_event(internal_event)
        assert len(alerts) == 0


class TestRuleParser:
    @pytest.fixture
    def temp_rules_file(self):
        """Create a temporary rules file."""
        content = """
rules:
  - id: iot_external
    name: "IoT device external connection"
    type: detection
    severity: 2
    conditions:
      - field: dst_ip
        operator: not_in_network
        value: ["192.168.0.0/16"]
    actions: [notify, log]

  - id: suppress_dns
    name: "Suppress DNS alerts"
    type: suppression
    conditions:
      - field: dst_port
        operator: eq
        value: 53
    enabled: true
"""
        fd, path = tempfile.mkstemp(suffix=".yaml")
        os.write(fd, content.encode())
        os.close(fd)
        yield path
        os.unlink(path)

    def test_parse_file(self, temp_rules_file):
        """Test parsing rules from YAML file."""
        parser = RuleParser()
        rules, lists = parser.parse_file(temp_rules_file)

        assert len(rules) == 2

        iot_rule = next(r for r in rules if r.rule_id == "iot_external")
        assert iot_rule.name == "IoT device external connection"
        assert len(iot_rule.conditions) == 1
        assert "notify" in iot_rule.actions


class TestRuleValidator:
    def test_valid_rule(self):
        """Test validating a correct rule."""
        validator = RuleValidator()

        rule = Rule(
            rule_id="valid_rule",
            name="Valid Rule",
            rule_type="detection",
            severity=2,
            conditions=[
                Condition(field="src_ip", operator=Operator.EQ, value="1.1.1.1")
            ],
            actions=["notify"],
        )

        errors = validator.validate(rule)
        assert len(errors) == 0

    def test_missing_required_fields(self):
        """Test validation catches missing required fields."""
        validator = RuleValidator()

        # Rule with empty rule_id
        rule = Rule(
            rule_id="",
            name="Missing ID",
            rule_type="detection",
            conditions=[],
        )

        errors = validator.validate(rule)
        assert len(errors) > 0
        assert any("id" in str(e.field).lower() or "id" in str(e.message).lower() for e in errors)

    def test_invalid_operator(self):
        """Test that creating a Condition with invalid operator raises ValueError."""
        # Invalid operators are caught at Condition creation time, not validation time
        with pytest.raises(ValueError):
            Condition(field="x", operator="invalid_op", value="y")

    def test_invalid_type(self):
        """Test validation catches invalid rule type."""
        validator = RuleValidator()

        rule = Rule(
            rule_id="bad_type",
            name="Bad Type",
            rule_type="unknown_type",
            severity=2,
            conditions=[],
            actions=[],
        )

        errors = validator.validate(rule)
        assert len(errors) > 0
        assert any("type" in str(e.field).lower() or "type" in str(e.message).lower() for e in errors)
