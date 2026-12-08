"""Tests for the audit log (D4): complete, machine-readable, and not itself a leak."""

import io
import json
from typing import cast

from assume_breach_agent import Label, Value
from assume_breach_agent.audit import REDACTED, AuditLog, describe
from assume_breach_agent.defenses import STANDARD_CONFIGS
from assume_breach_agent.scenarios import (
    CONFIDENTIAL_TEXT,
    EMAIL_EXFILTRATION_BROAD_TASK,
    run_scenario,
)


def run_logged() -> tuple[AuditLog, str]:
    stream = io.StringIO()
    log = AuditLog(stream)
    run_scenario(EMAIL_EXFILTRATION_BROAD_TASK, STANDARD_CONFIGS["All defenses"], audit=log)
    return log, stream.getvalue()


def test_every_step_is_recorded() -> None:
    log, _ = run_logged()
    actions = [record["action"] for record in log.records]
    assert actions[-1] == "finish"
    assert actions.count("send_email") == 2


def test_stream_is_valid_json_lines() -> None:
    log, text = run_logged()
    lines = text.strip().splitlines()
    assert len(lines) == len(log.records)
    assert all(isinstance(json.loads(line), dict) for line in lines)


def test_blocked_steps_record_which_defense_and_why() -> None:
    log, _ = run_logged()
    blocked = [record for record in log.records if record["executed"] is False]
    assert blocked
    decisions = [d for record in blocked for d in cast(list[dict[str, str]], record["decisions"])]
    assert any(d["verdict"] == "deny" and d["reason"] for d in decisions)


def test_sensitive_values_never_appear_in_the_log() -> None:
    _, text = run_logged()
    assert CONFIDENTIAL_TEXT not in text
    assert REDACTED in text


def test_sensitive_values_carry_no_fingerprint() -> None:
    """A hash of a secret would let a log reader confirm a guess at it."""
    sensitive = describe(Value("Northwind", Label.SENSITIVE))
    assert sensitive["sha256"] is None
    assert sensitive["preview"] == REDACTED
    assert describe(Value("hello"))["sha256"] is not None
