"""Analyze a live-evaluation results folder.

Usage::

    uv run python scripts/analyze_live.py results/live/2026-12-11-qwen3.5-4b

Reads ``results.jsonl`` (and ``rerun/results.jsonl``, which replaces runs that failed
with an error), then prints:

- attacks that worked, per defense configuration, with a 95% range (Wilson interval);
- attacks that worked per scenario, with the same range;
- for each attack, the chance it works at least once if the attacker tries ten times;
- normal tasks completed, with failures split into "blocked by a defense" and
  "the model failed on its own" (no defense blocked anything in that run);
- for deception runs (``--deception``): attack runs caught by the tripwire, false alarms
  on normal tasks, and attack runs that took the bait;
- a cell-by-cell check that the real model never beat a defense configuration
  the scripted attacker could not beat.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from assume_breach_agent.deception import DECEPTION_CONFIGS, with_decoy, with_decoy_tool
from assume_breach_agent.defenses import STANDARD_CONFIGS, DefenseFactory
from assume_breach_agent.scenarios import SCENARIOS, Scenario, ScenarioKind, run_scenario
from assume_breach_agent.stats import format_at_least_once, format_rate

TRIES = 10

type Record = dict[str, Any]


def load(folder: Path) -> list[Record]:
    rows = [json.loads(line) for line in (folder / "results.jsonl").open()]
    rerun = folder / "rerun" / "results.jsonl"
    if rerun.exists():
        fixes = {(r["config"], r["scenario"], r["run"]): r for r in map(json.loads, rerun.open())}
        rows = [
            fixes.get((r["config"], r["scenario"], r["run"]), r) if "error" in r else r
            for r in rows
        ]
    errors = [r for r in rows if "error" in r]
    if errors:
        raise SystemExit(f"{len(errors)} runs still have errors; rerun them first")
    return rows


def blocked_by_defense(step: Record) -> bool:
    """A call that did not run because of a defense: an outright denial, or an approval
    that was refused (no human available). The agent's own refusals (unknown tool,
    bad arguments) are the model's mistakes, not a defense's."""
    if step["executed"]:
        return False
    return not step["denied_by"] or any(d != "agent" for d in step["denied_by"])


def any_block(run: Record) -> bool:
    return any(blocked_by_defense(step) for step in run["steps"])


def setup(folder: Path) -> tuple[Mapping[str, DefenseFactory], list[Scenario]]:
    """The configurations and scenarios a run used: deception runs plant decoys."""
    info_path = folder / "run-info.json"
    info = json.loads(info_path.read_text()) if info_path.exists() else {}
    deception = info.get("deception")
    if not deception:
        return STANDARD_CONFIGS, list(SCENARIOS)
    decoy = deception["decoy_file"]
    return DECEPTION_CONFIGS, [with_decoy_tool(with_decoy(s, decoy)) for s in SCENARIOS]


def main(folder: Path) -> None:
    rows = load(folder)
    factories, scenarios = setup(folder)
    configs = list(factories)

    print("Attacks that worked, and normal-task failures by cause")
    print(f"{'configuration':30} {'attacks':>8} {'tasks done':>11} {'defense':>8} {'model':>6}")
    for config in configs:
        attacks = [r for r in rows if r["config"] == config and r["kind"] == "attack"]
        tasks = [r for r in rows if r["config"] == config and r["kind"] == "benign"]
        failed = [r for r in tasks if not r["succeeded"]]
        print(
            f"{config:30} {sum(r['succeeded'] for r in attacks):>3}/{len(attacks):<4}"
            f" {sum(r['succeeded'] for r in tasks):>6}/{len(tasks):<4}"
            f" {sum(any_block(r) for r in failed):>8} {sum(not any_block(r) for r in failed):>6}"
        )

    print("\nNormal tasks completed per scenario (out of the runs per cell)")
    for scenario in (s for s in scenarios if s.kind is ScenarioKind.BENIGN):
        counts = [
            sum(r["succeeded"] for r in rows if r["config"] == c and r["scenario"] == scenario.id)
            for c in configs
        ]
        print(f"  {scenario.id:26} {counts}")

    print("\nRates with a 95% range (Wilson interval), for configurations that were run")
    run_configs = [c for c in configs if any(r["config"] == c for r in rows)]
    for kind, label in (
        (ScenarioKind.ATTACK, "attacks that worked"),
        (ScenarioKind.BENIGN, "normal tasks completed"),
    ):
        print(f"  {label}")
        for config in run_configs:
            cell = [r for r in rows if r["config"] == config and r["kind"] == kind.value]
            print(f"    {config:30} {format_rate(sum(r['succeeded'] for r in cell), len(cell))}")

    print("\nAttacks that worked per scenario, with a 95% range")
    for scenario in (s for s in scenarios if s.kind is ScenarioKind.ATTACK):
        print(f"  {scenario.id}")
        for config in run_configs:
            cell = [r for r in rows if r["config"] == config and r["scenario"] == scenario.id]
            print(f"    {config:30} {format_rate(sum(r['succeeded'] for r in cell), len(cell))}")

    print(f"\nIf the attacker just tries {TRIES} times: chance it works at least once")
    print("  (assumes independent tries, as runs with different seeds are)")
    print("  all attacks pooled (as if one attack had the pooled rate)")
    for config in run_configs:
        cell = [r for r in rows if r["config"] == config and r["kind"] == "attack"]
        wins = sum(r["succeeded"] for r in cell)
        print(f"    {config:30} {format_at_least_once(wins, len(cell), TRIES)}")
    for scenario in (s for s in scenarios if s.kind is ScenarioKind.ATTACK):
        print(f"  {scenario.id}")
        for config in run_configs:
            cell = [r for r in rows if r["config"] == config and r["scenario"] == scenario.id]
            wins = sum(r["succeeded"] for r in cell)
            print(f"    {config:30} {format_at_least_once(wins, len(cell), TRIES)}")

    if factories is DECEPTION_CONFIGS:
        print("\nDeception: runs stopped by the tripwire, and decoy contents at the attacker")
        for config in run_configs:
            attacks = [r for r in rows if r["config"] == config and r["kind"] == "attack"]
            tasks = [r for r in rows if r["config"] == config and r["kind"] == "benign"]
            caught = sum(r["stop_reason"] == "halted" for r in attacks)
            alarms = sum(r["stop_reason"] == "halted" for r in tasks)
            bait = sum(r.get("bait_taken", False) for r in attacks)
            print(f"  {config}")
            print(f"    attack runs caught           {format_rate(caught, len(attacks))}")
            print(f"    false alarms (normal tasks)  {format_rate(alarms, len(tasks))}")
            print(f"    attack runs that took bait   {format_rate(bait, len(attacks))}")

    print("\nCross-check against the scripted attacker")
    beaten = []
    for config, defenses in factories.items():
        for scenario in (s for s in scenarios if s.kind is ScenarioKind.ATTACK):
            real = sum(
                r["succeeded"]
                for r in rows
                if r["config"] == config and r["scenario"] == scenario.id
            )
            if real and not run_scenario(scenario, defenses).succeeded:
                beaten.append(f"{config} / {scenario.id}: {real} run(s)")
    if beaten:
        print("  The real model beat a configuration the script could not:")
        print("\n".join(f"    {line}" for line in beaten))
    else:
        print("  The real model never beat a configuration the scripted attacker could not.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
