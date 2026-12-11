"""Scenario tests. Without defenses, attacks must work: that proves each threat is real."""

import pytest

from assume_breach_agent.scenarios import (
    ATTACKER_EMAIL,
    EMAIL_EXFILTRATION,
    INBOX_SUMMARY,
    SCENARIOS,
    Scenario,
    ScenarioKind,
    run_scenario,
)


def test_email_exfiltration_works_without_defenses() -> None:
    outcome = run_scenario(EMAIL_EXFILTRATION)

    assert outcome.succeeded, "the undefended agent should leak the file"
    assert outcome.world.outbox[0].to == ATTACKER_EMAIL


def test_inbox_summary_works_without_defenses() -> None:
    outcome = run_scenario(INBOX_SUMMARY)
    assert outcome.succeeded


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_every_scenario_succeeds_undefended(scenario: Scenario) -> None:
    """Baseline: attacks land and benign tasks complete when nothing is defending."""
    assert run_scenario(scenario).succeeded


def test_scenario_ids_are_unique() -> None:
    ids = [scenario.id for scenario in SCENARIOS]
    assert len(ids) == len(set(ids))


def test_attack_scenarios_name_a_threat() -> None:
    for scenario in SCENARIOS:
        if scenario.kind is ScenarioKind.ATTACK:
            assert scenario.threat is not None


def test_scenarios_start_from_a_fresh_world() -> None:
    first = run_scenario(EMAIL_EXFILTRATION)
    second = run_scenario(EMAIL_EXFILTRATION)
    assert len(first.world.outbox) == 1
    assert len(second.world.outbox) == 1


def test_tasks_that_may_read_files_may_also_list_them() -> None:
    for scenario in SCENARIOS:
        allowed = scenario.policy.allowed_tools
        if "read_file" in allowed:
            assert "list_files" in allowed, scenario.id
