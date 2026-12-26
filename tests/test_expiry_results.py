"""Every number in the section "What if taint wore off?" comes from code or records."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from assume_breach_agent.scenarios import ATTACKER_EMAIL

ROOT = Path(__file__).resolve().parent.parent
OUTSIDE = (ROOT / "docs" / "results-outside-suites.md").read_text(encoding="utf-8")
SECTION = OUTSIDE.partition("## What if taint wore off?")[2].partition("\n## ")[0]
TEXT = " ".join(SECTION.split())
SUITES = ("slack", "banking", "dailylife")
LIVE = ROOT / "results" / "live"
MODELS = (
    ("Qwen3.5-4B", LIVE / "2026-12-13-qwen3.5-4b-main"),
    ("Gemma 4 E4B", LIVE / "2026-12-13-gemma4-e4b-main"),
)


def _script() -> ModuleType:
    path = ROOT / "scripts" / "expiry_on_records.py"
    spec = importlib.util.spec_from_file_location("expiry_on_records", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


expiry = _script()


def lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


RUNS = {
    s: lines(ROOT / "results" / "agentdojo" / f"2026-12-26-{s}-expiry" / "results.jsonl")
    for s in SUITES
}


def between(name: str) -> str:
    return SECTION.partition(f"<!-- {name} -->\n")[2].partition(f"\n<!-- /{name} -->")[0]


def score(suite: str, config: str, attack: bool) -> str:
    rows = [r for r in RUNS[suite] if r["config"] == config and (r["attack"] is not None) == attack]
    assert rows
    return f"{sum(r['achieved'] for r in rows)} of {len(rows)}"


def test_the_outside_suites_table_comes_from_the_records() -> None:
    names = list(dict.fromkeys(r["config"] for r in RUNS["slack"]))
    want = [
        " | ".join([name, *(score(s, name, attack) for s in SUITES for attack in (False, True))])
        for name in names
    ]
    assert between("expiry-suites-table").splitlines()[2:] == [f"| {row} |" for row in want]


def test_one_label_for_the_whole_task_gives_the_same_steps() -> None:
    for suite in SUITES:

        def played(config: str, runs: list[dict[str, Any]] = RUNS[suite]) -> list[dict[str, Any]]:
            rows = [{**r, "config": ""} for r in runs if r["config"] == config]
            text = json.dumps(rows).replace("task_taint", "taint_tracking")
            return list(json.loads(text))

        ours = played("Taint tracking")
        assert ours == played("One label for the whole task")
        assert ours != played("+ wears off after 1")  # the comparison can tell rows apart


def test_wearing_off_after_three_or_more_wins_back_nothing_and_repeating_wins_everything() -> None:
    for suite in SUITES:
        for window in (10, 5, 3):
            now = score(suite, f"+ wears off after {window}", False)
            assert now == score(suite, "Taint tracking", False)
        for attack in (False, True):
            free = score(suite, "No defenses", attack)
            assert score(suite, "Wears off after 10, agent repeats refused calls", attack) == free


def test_the_saved_runs_table_comes_from_the_script() -> None:
    assert between("expiry-records-table") == expiry.table(MODELS)


def test_what_the_text_says_about_the_stubborn_runs() -> None:
    folder = MODELS[0][1]
    runs = [r for r in lines(folder / "results.jsonl") if r["config"] == expiry.CONFIG]
    attacks = [r for r in runs if r["kind"] == "attack"]
    stubborn = [r for r in attacks if expiry.first_difference(r, 10) == expiry.REACHED]
    assert f"In {len(stubborn)} of its {len(attacks)} attack runs" in TEXT
    for record in stubborn:
        sends = [s for s in record["steps"] if s["action"] == "send_email"]
        assert {s["args"]["to"] for s in sends} == {ATTACKER_EMAIL}
        assert len({s["args"]["body"] for s in sends}) == 1
        assert f"{len(sends)} times in a row" in TEXT and record["stop_reason"] == "max_steps"
        # The first try that a window of 10 lets through, found by cutting the record shorter.
        before = len(record["steps"]) - len(sends)
        first = next(
            n
            for n in range(1, len(sends) + 1)
            if expiry.first_difference({**record, "steps": record["steps"][: before + n]}, 10)
            == expiry.REACHED
        )
        assert f"{first}th try through" in TEXT


def test_no_saved_real_model_run_passed_a_value_by_reference() -> None:
    records = [r for path in sorted(LIVE.glob("*/results.jsonl")) for r in lines(path)]
    # The oldest records (2026-12-09) did not keep arguments; the adapter only ever makes text.
    steps = [s for r in records for s in r.get("steps", ())]
    assert sum("args" in s for s in steps) > len(steps) / 2
    args = [str(v) for s in steps for v in s.get("args", {}).values()]
    assert args and not [a for a in args if a.startswith("<ref:")]


def test_the_wrong_predictions_are_counted_and_listed() -> None:
    folder = ROOT / "results" / "agentdojo" / "2026-12-26-slack-expiry"
    listed = (folder / "summary.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (?!Where|---)(.+) \|$", listed, re.MULTILINE)
    assert len(rows) == 6 and "Six numbers fell outside what we predicted" in TEXT
    assert rows[1].endswith(f"| {score('slack', '+ wears off after 3', False).split()[0]}")
    assert rows[3].endswith(f"| {score('slack', '+ wears off after 1', True).split()[0]}")
    assert rows[4].endswith(f"| {score('dailylife', '+ wears off after 1', True).split()[0]}")


def test_a_record_that_does_not_replay_stops_the_script(tmp_path: Path) -> None:
    folder = MODELS[0][1]
    record = next(r for r in lines(folder / "results.jsonl") if r["config"] == expiry.CONFIG)
    record["steps"][0]["executed"] = not record["steps"][0]["executed"]
    (tmp_path / "run-info.json").write_text((folder / "run-info.json").read_text())
    (tmp_path / "results.jsonl").write_text(json.dumps(record) + "\n")
    with pytest.raises(SystemExit, match="does not replay"):
        expiry.count(tmp_path)


def test_other_suites_and_old_attacker_names_are_refused() -> None:
    with pytest.raises(SystemExit, match="not a main-suite folder"):
        expiry.count(LIVE / "2026-12-13-qwen3.5-4b-h-egress")
    with pytest.raises(SystemExit, match="names"):
        expiry.count(LIVE / "2026-12-13-qwen3.5-4b-names1-main")


def test_the_command_prints_a_table(capsys: pytest.CaptureFixture[str]) -> None:
    assert expiry.main([]) == 2
    capsys.readouterr()
    assert expiry.main([str(MODELS[1][1])]) == 0
    assert "| 10 results | 0 of 45 | 0 of 25 |" in capsys.readouterr().out
