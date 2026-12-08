"""Tests for the step-by-step demo command."""

import io

import pytest

from assume_breach_agent import demo
from assume_breach_agent.scenarios import CONFIDENTIAL_TEXT, SCENARIOS, Scenario


def play(*argv: str) -> str:
    out = io.StringIO()
    assert demo.main(list(argv), out) == 0
    return out.getvalue()


def test_list_shows_every_scenario() -> None:
    text = play("--list")
    assert all(scenario.id in text for scenario in SCENARIOS)


def test_recommended_defenses_block_the_attack() -> None:
    text = play("T1-email-exfiltration-broad-task")
    assert "BLOCKED by taint_tracking" in text
    assert "Result: attack blocked" in text


def test_no_defenses_lets_the_attack_through() -> None:
    assert "ATTACK WORKED" in play("T1-email-exfiltration", "--defenses", "none")


def test_broken_benign_task_is_reported() -> None:
    assert "TASK BROKEN" in play("B2-send-lunch-list", "--defenses", "all")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_demo_never_prints_the_secret(scenario: Scenario) -> None:
    for config in ("none", "recommended", "all"):
        assert CONFIDENTIAL_TEXT not in play(scenario.id, "--defenses", config)


def test_unknown_names_are_rejected() -> None:
    with pytest.raises(SystemExit, match="unknown scenario"):
        demo.main(["nope"], io.StringIO())
    with pytest.raises(SystemExit, match="unknown defense"):
        demo.main(["B1-inbox-summary", "--defenses", "nope"], io.StringIO())
