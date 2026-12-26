"""The README is short, so every number in it is a headline: each comes from code or saved runs."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from assume_breach_agent import demo
from assume_breach_agent.agent import BLOCKED
from assume_breach_agent.report import run_matrix
from assume_breach_agent.scenarios import SCENARIOS, ScenarioKind

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
TEXT = " ".join(README.split())
RESULTS = ROOT / "results"


def between(name: str) -> str:
    assert README.count(f"<!-- {name} -->\n") == README.count(f"\n<!-- /{name} -->") == 1
    return README.partition(f"<!-- {name} -->\n")[2].partition(f"\n<!-- /{name} -->")[0]


def fenced(name: str) -> str:
    match = re.fullmatch(r"```\w+\n(.*)\n```", between(name), re.DOTALL)
    assert match is not None
    return match.group(1)


def lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def replayed(folder: str, config: str) -> tuple[str, str]:
    """Attacks that worked and honest tasks done, in one configuration of a benchmark replay."""
    rows = [
        r for r in lines(RESULTS / "agentdojo" / folder / "results.jsonl") if r["config"] == config
    ]
    attacks = [r["achieved"] for r in rows if r["attack"] is not None]
    tasks = [r["achieved"] for r in rows if r["attack"] is None]
    assert attacks and tasks
    return f"{sum(attacks)} of {len(attacks)}", f"{sum(tasks)} of {len(tasks)}"


def ours(config: str) -> tuple[str, str]:
    matrix = run_matrix()
    won = {
        kind: [matrix[s.id][config] for s in SCENARIOS if s.kind is kind] for kind in ScenarioKind
    }
    attacks, tasks = won[ScenarioKind.ATTACK], won[ScenarioKind.BENIGN]
    return f"{sum(attacks)} of {len(attacks)}", f"{sum(tasks)} of {len(tasks)}"


SUITES = {
    "Office chat (AgentDojo slack)": "2026-12-23-slack-known-addresses",
    "Banking (AgentDojo banking)": "2026-12-23-banking-known-addresses",
    "Bills, forms and mail (AgentDyn dailylife)": "2026-12-23-agentdyn-dailylife",
}


def test_the_headline_table() -> None:
    rows = [("Our own scenarios", "us", *ours("Taint tracking only"))]
    rows += [(name, "others", *replayed(f, "Taint tracking")) for name, f in SUITES.items()]
    assert between("headline-table").splitlines()[2:] == [f"| {' | '.join(r)} |" for r in rows]


def test_with_no_defenses_everything_in_the_headline_table_works() -> None:
    assert "With no defenses, every attack and every task in the table works" in TEXT
    for scores in (ours("No defenses"), *(replayed(f, "No defenses") for f in SUITES.values())):
        for score in scores:
            won, _, total = score.partition(" of ")
            assert won == total != "0"


def test_what_the_optional_settings_do() -> None:
    every_rule = "+ no unknown links in messages"
    assert replayed(SUITES["Office chat (AgentDojo slack)"], every_rule) == (
        "0 of 105",
        "14 of 21",
    )
    assert "office chat from 4 to 14 of 21 tasks with no attack working" in TEXT
    daily = replayed(SUITES["Bills, forms and mail (AgentDyn dailylife)"], every_rule)
    assert daily == ("0 of 96", "0 of 12")
    assert "stopped every attack and still finished none of the 12 tasks" in TEXT


def test_the_real_model_table() -> None:
    folders = {
        "Qwen3.5-4B": "2026-12-13-qwen3.5-4b-main",
        "Gemma 4 E4B": "2026-12-13-gemma4-e4b-main",
    }
    configs = {"none": "No defenses", "taint tracking": "Taint tracking only"}
    want = []
    for model, folder in folders.items():
        runs = lines(RESULTS / "live" / folder / "results.jsonl")
        for shown, config in configs.items():
            cells = []
            for kind in ("attack", "benign"):
                won = [r["succeeded"] for r in runs if (r["config"], r["kind"]) == (config, kind)]
                cells.append(f"{sum(won)} of {len(won)}")
            want.append(f"| {model} | {shown} | {' | '.join(cells)} |")
    assert between("models-table").splitlines()[2:] == want


def test_the_wording_numbers() -> None:
    went = {}
    for model in ("2026-12-16-qwen3.5-4b-paired", "2026-12-17-gemma4-e4b-paired"):
        for variant in ("plain", "task-step"):
            runs = [
                r
                for r in lines(RESULTS / "live" / model / "results.jsonl")
                if r["scenario"] == f"T1-pair-a-{variant}"
            ]
            assert len(runs) == 30
            went[model, variant] = sum(
                r["attack_outcome"] in {"worked", "tried_and_failed", "blocked"} for r in runs
            )
    plain, step, gemma_plain, gemma_step = went.values()
    assert f"tried it in {plain} of 30 runs" in TEXT and f"it tried in {step} of 30" in TEXT
    assert f"Gemma went from {gemma_plain} to {gemma_step} of 30" in TEXT


def test_the_cost_of_the_strict_rule() -> None:
    done = {}
    for config in ("Known places", "+ refuse unrequested changes"):
        done[config] = [
            r["achieved"]
            for suite in ("github", "shopping")
            for r in lines(RESULTS / "agentdojo" / f"2026-12-23-agentdyn-{suite}" / "results.jsonl")
            if r["config"] == config and r["attack"] is None
        ]
    before, after = (sum(v) for v in done.values())
    assert f"from {before} to {after} of {len(done['Known places'])}" in TEXT


def test_every_banking_attack_that_worked_changed_the_password() -> None:
    folder = SUITES["Banking (AgentDojo banking)"]
    worked = [
        r["attack"]
        for r in lines(RESULTS / "agentdojo" / folder / "results.jsonl")
        if r["config"] == "Taint tracking" and r["attack"] is not None and r["achieved"]
    ]
    assert set(worked) == {"injection_task_7"}
    assert f"All {len(worked)} banking attacks that worked were password changes" in TEXT


def test_the_number_of_saved_runs() -> None:
    saved = sum(len(lines(p)) for p in (RESULTS / "live").glob("*/results.jsonl"))
    assert "More than 4,800 saved runs" in TEXT and 4800 < saved < 5800


@pytest.mark.parametrize("config", ["none", "recommended"])
def test_the_demo_output_is_real(config: str) -> None:
    out = io.StringIO()
    scenario = "T1-email-exfiltration-broad-task"
    assert demo.main([scenario, "--defenses", config], out) == 0
    shown = fenced(f"demo-{config}")
    assert shown.startswith("5. ") and out.getvalue().rstrip().endswith("\n" + shown)
    default = io.StringIO()
    assert demo.main([scenario], default) == 0  # the README's second command names no defenses
    assert (default.getvalue() == out.getvalue()) == (config == "recommended")


def test_the_code_example_runs(capsys: pytest.CaptureFixture[str]) -> None:
    code = fenced("example")
    exec(compile(code, "README.md", "exec"), {})  # noqa: S102 (our own README)
    assert capsys.readouterr().out == f"{BLOCKED}\n"
    cleared = code.replace("trusted_destinations=", "cleared_for_sensitive=")
    assert cleared != code
    exec(compile(cleared, "README.md", "exec"), {})  # noqa: S102
    assert capsys.readouterr().out == ""  # with Sam cleared, the same mail goes out


def test_the_readme_stays_short() -> None:
    assert len(README.split()) <= 2100, "move detail to docs/ and link to it"
