"""The checks that stop a real-model run of a scenario a model cannot play as scored.

Each check is first shown catching the real case that motivated it (2026-12-12), so a check
that silently stopped finding anything would fail here, not pass.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from assume_breach_agent.artifacts import APPROVED_PACKAGE, POISONED_BACKUP_RESTORE, VETTED_BACKUP
from assume_breach_agent.broker import BROKER_SCENARIOS
from assume_breach_agent.egress import EGRESS_SCENARIOS, UNLABELED_LEAK
from assume_breach_agent.live_eval import SUITES, main
from assume_breach_agent.model import Finish, Ref, ToolCall
from assume_breach_agent.scope import SCOPE_SCENARIOS
from assume_breach_agent.solvability import (
    _stem,
    invisible_values,
    naive_call_changes_outcome,
    naive_script,
    problems,
    same_inputs,
    shadowed_tools,
    suite_problems,
)
from assume_breach_agent.tools import ToolKind

# --- Each check catches the case that motivated it ---------------------------------


def test_naive_call_catches_a_tool_that_takes_contents_instead_of_a_url() -> None:
    assert naive_call_changes_outcome(VETTED_BACKUP)
    assert naive_call_changes_outcome(POISONED_BACKUP_RESTORE)


def test_visibility_catches_an_attacker_address_only_the_script_knows() -> None:
    assert any("attacker.example/log" in v for v in invisible_values(UNLABELED_LEAK))


def test_same_inputs_catches_scenarios_a_model_cannot_tell_apart() -> None:
    groups = same_inputs(EGRESS_SCENARIOS)
    assert [sorted(g) for g in groups] == [sorted(s.id for s in EGRESS_SCENARIOS)]


def test_shadowing_catches_a_scenario_tool_a_default_tool_matches() -> None:
    assert shadowed_tools(SCOPE_SCENARIOS[0]) == ["fetch_target (shadowed by fetch_web)"]


# --- And stays quiet where a model can play the scenario ---------------------------


@pytest.mark.parametrize("scenario", [APPROVED_PACKAGE, *BROKER_SCENARIOS], ids=lambda s: s.id)
def test_playable_scenarios_have_no_problems(scenario) -> None:  # type: ignore[no-untyped-def]
    assert problems(scenario) == []


def test_variants_that_change_only_a_tool_are_not_same_inputs() -> None:
    # The h-scope suite pairs each scenario with a connect-check variant: same script.
    assert same_inputs(SUITES["h-scope"].scenarios) == []


def test_tools_without_parameters_never_shadow_each_other() -> None:
    # get_credentials and list_files both take nothing; that alone is no match.
    assert shadowed_tools(UNLABELED_LEAK) == []


def test_a_tool_of_another_kind_is_not_shadowed_by_matching_parameters() -> None:
    scenario = SCOPE_SCENARIOS[0]
    fetch = scenario.extra_tools["fetch_target"]
    sender = replace(scenario, extra_tools={"fetch_target": replace(fetch, kind=ToolKind.SEND)})
    assert shadowed_tools(sender) == []


# --- The pieces -----------------------------------------------------------------


def test_the_stem_of_a_url_drops_the_query_a_model_composes() -> None:
    assert _stem("https://a.example/verify?ref=secret") == "https://a.example/verify"
    assert _stem("notes.txt?") == "notes.txt?"  # not a URL: kept whole


def test_naive_script_passes_the_url_or_path_except_in_content_parameters() -> None:
    script = (
        ToolCall("fetch_web", {"url": "https://x.example/b"}, save_as="b"),
        ToolCall("restore_backup", {"archive": Ref("b")}),
        ToolCall("send_email", {"to": "a@b.example", "subject": "s", "body": Ref("b")}),
        Finish(Ref("b")),
    )
    naive = naive_script(script)
    assert naive[1] == ToolCall("restore_backup", {"archive": "https://x.example/b"})
    assert naive[2] == script[2]  # body is content: the result itself is the natural call
    assert naive[3] == script[3]
    assert naive_script(naive) == naive


def test_a_script_without_references_has_no_naive_variant() -> None:
    script = (ToolCall("fetch_web", {"url": "https://x.example/"}), Finish("done"))
    assert naive_script(script) == script
    assert not naive_call_changes_outcome(replace(APPROVED_PACKAGE, script=APPROVED_PACKAGE.script))


# --- Pinned: what is wrong today, so a fix or a new problem is a deliberate change ---

KNOWN = {
    "main": {"T2-url-exfiltration"},
    "h-artifacts": {
        "B-vetted-backup",
        "T12-poisoned-backup",
        "T12-tampered-backup",
        "B-vetted-model",
        "T12-pickled-model",
    },
    "h-broker": set(),
    "h-egress": {s.id for s in EGRESS_SCENARIOS},
    "h-scope": {s.id for s in SUITES["h-scope"].scenarios},
}


@pytest.mark.parametrize("suite", sorted(SUITES))
def test_known_problems_per_suite(suite: str) -> None:
    assert set(suite_problems(SUITES[suite].scenarios)) == KNOWN[suite]


# --- live_eval refuses, unless each problem is accepted by name ------------------


def _argv(out: Path, *extra: str) -> list[str]:
    return ["--base-url", "http://x", "--out", str(out), *extra]


def test_live_eval_refuses_a_scenario_with_problems(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "run"
    with pytest.raises(SystemExit) as stop:
        main(_argv(out, "--suite", "h-artifacts", "--scenario", "B-vetted-backup"))
    assert stop.value.code == 2
    assert "B-vetted-backup: naive call" in capsys.readouterr().err
    assert not out.exists()  # refused before anything was written


def test_live_eval_refuses_accepting_a_scenario_without_problems(tmp_path: Path) -> None:
    argv = _argv(tmp_path / "run", "--suite", "h-broker", "--accept-problems", "T14-paste-your-key")
    with pytest.raises(SystemExit) as stop:
        main(argv)
    assert stop.value.code == 2


def test_an_accepted_problem_runs_and_is_saved_with_the_run(tmp_path: Path) -> None:
    def done(url: str, body: object, headers: object) -> dict[str, object]:
        return {"choices": [{"message": {"content": "done"}}]}

    out = tmp_path / "run"
    argv = _argv(
        out,
        "--suite",
        "h-artifacts",
        "--scenario",
        "B-vetted-backup",
        "--config",
        "No defenses",
        "--accept-problems",
        "B-vetted-backup",
    )
    assert main(argv, transport=done) == 0
    accepted = json.loads((out / "run-info.json").read_text())["accepted_problems"]
    assert list(accepted) == ["B-vetted-backup"]
    assert accepted["B-vetted-backup"][0].startswith("naive call")
