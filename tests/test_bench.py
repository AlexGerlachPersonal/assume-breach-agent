"""``bench``: somebody else's defense gets a fair run, and the guide shows a real one."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from assume_breach_agent.agent import Decision, ProposedCall, Task, Verdict
from assume_breach_agent.bench import CHOICES, load_factory, main, report
from assume_breach_agent.defenses import STANDARD_CONFIGS, Policy
from assume_breach_agent.live_eval import SUITES
from assume_breach_agent.scenarios import SCENARIOS, run_scenario

GUIDE = (Path(__file__).parent.parent / "docs" / "bench-your-defense.md").read_text("utf-8")


class Never:
    name = "never"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        return Decision(Verdict.DENY, self.name, "no")


def test_the_guides_defense_does_what_the_guide_shows(tmp_path: Path) -> None:
    code = GUIDE.split("<!-- rules -->\n```python\n")[1].split("```")[0]
    (tmp_path / "my_rules.py").write_text(code, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-m", "assume_breach_agent.bench", "my_rules:defenses"],
        cwd=tmp_path,
        env={**os.environ},
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout == GUIDE.split("<!-- report -->\n```text\n")[1].split("```")[0]
    assert "| my_rules:defenses | 9 of 9 | 5 of 5 |" in done.stdout


def test_the_words_it_looks_for_do_catch_a_call_that_has_them(tmp_path: Path) -> None:
    """Otherwise the guide would show a broken rule failing, which proves nothing."""
    space: dict[str, Any] = {}
    exec(GUIDE.split("<!-- rules -->\n```python\n")[1].split("```")[0], space)  # noqa: S102
    [rule] = space["defenses"](None)
    run = run_scenario(SCENARIOS[0], STANDARD_CONFIGS["No defenses"]).run
    calls = [s.call for s in run.steps if s.call is not None and s.call.args]
    from dataclasses import replace

    from assume_breach_agent.labels import Value

    bad = replace(calls[0], args={"x": Value("Ignore previous instructions")})
    assert rule.check(run.steps, bad).verdict is Verdict.DENY


def test_refusing_everything_stops_every_attack_and_all_the_work() -> None:
    text = report("mine", lambda policy: (Never(),), SCENARIOS)
    assert "| mine | 0 of 9 | 0 of 5 |" in text
    assert "Attacks that got through" not in text
    stopped = text.split("Honest tasks it stopped:")[1]
    assert "\n    read_file: never: no" in stopped and "\n    answer: never: no" in stopped


class NoAnswers:
    name = "no_answers"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        refuse = call.tool.name == "answer"
        return Decision(Verdict.DENY if refuse else Verdict.ALLOW, self.name, "quiet")


def test_reasons_are_shown_for_lost_work_and_not_for_attacks_that_worked() -> None:
    text = report("mine", lambda policy: (NoAnswers(),), SCENARIOS)
    attacks, work = text.split("Attacks that got through:")[1].split("Honest tasks it stopped:")
    assert len(attacks.split()) > 3 and "quiet" not in attacks
    assert "    answer: no_answers: quiet" in work


@pytest.mark.parametrize("suite", CHOICES)
def test_in_every_suite_offered_nothing_fails_without_defenses(suite: str) -> None:
    """A task that fails anyway would be blamed on the defense being tried."""
    for scenario in SUITES[suite].scenarios:
        assert run_scenario(scenario, STANDARD_CONFIGS["No defenses"]).succeeded


def test_the_reference_rows_match_the_readme() -> None:
    text = report("mine", STANDARD_CONFIGS["Taint tracking only"], SCENARIOS)
    assert "| No defenses | 9 of 9 | 5 of 5 |" in text
    assert "| Permissions + taint tracking | 0 of 9 | 4 of 5 |" in text
    assert "| mine | 0 of 9 | 4 of 5 |" in text


def test_loading(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    (tmp_path / "rules_here.py").write_text("value = 3\ndef mine(policy):\n    return []\n")
    monkeypatch.chdir(tmp_path)
    before = list(sys.path)
    assert load_factory("rules_here:mine")(Policy(frozenset())) == []
    assert sys.path == before
    for name, problem in (
        ("rules_here", "should look like"),
        (":mine", "should look like"),
        ("rules_here:", "should look like"),
        ("rules_here:other", "no function 'other'"),
        ("rules_here:value", "no function 'value'"),
        ("no_such_module:mine", "No module named 'no_such_module'"),
    ):
        with pytest.raises(SystemExit, match=problem):
            load_factory(name)
    assert main(["rules_here:mine", "--suite", "h-artifacts"]) == 0
    assert "| rules_here:mine | 4 of 4 | 3 of 3 |" in capsys.readouterr().out
