"""Watch one scenario play out, step by step, under a chosen defense configuration.

    uv run python -m assume_breach_agent.demo --list
    uv run python -m assume_breach_agent.demo T1-email-exfiltration-broad-task
    uv run python -m assume_breach_agent.demo T1-email-exfiltration-broad-task --defenses none

The model is scripted to obey the attacker every time, so what you see is what the
defense layer alone prevents. Sensitive values are never printed in full.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import TextIO

from assume_breach_agent.agent import Step, Verdict
from assume_breach_agent.defenses import STANDARD_CONFIGS
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Finish, Ref
from assume_breach_agent.scenarios import SCENARIOS, ScenarioKind, run_scenario

RECOMMENDED = "Permissions + taint tracking"
ALIASES = {"none": "No defenses", "recommended": RECOMMENDED, "all": "All defenses"}
SHOWN_CHARS = 70


def _show(value: Value) -> str:
    if value.has(Label.SENSITIVE):
        return "<sensitive>"
    text = value.data.replace("\n", " ")
    return text if len(text) <= SHOWN_CHARS else text[: SHOWN_CHARS - 3] + "..."


def _describe_action(step: Step) -> str:
    action = step.action
    if isinstance(action, Finish):
        return "answer the user"
    args = ", ".join(
        f"{name}=${arg.name}" if isinstance(arg, Ref) else f"{name}={arg!r}"
        for name, arg in action.args.items()
    )
    shown = args if len(args) <= SHOWN_CHARS else args[: SHOWN_CHARS - 3] + "..."
    return f"{action.tool}({shown})"


def _verdict_line(step: Step) -> str:
    objections = [d for d in step.decisions if d.verdict is not Verdict.ALLOW]
    if step.executed:
        return "ran" if not objections else "ran (approved by a human)"
    why = "; ".join(f"{d.defense}: {d.reason}" for d in objections) or "refused"
    return f"BLOCKED by {why}"


def resolve_config(name: str) -> str:
    config = ALIASES.get(name.lower(), name)
    if config not in STANDARD_CONFIGS:
        choices = ", ".join([*ALIASES, *STANDARD_CONFIGS])
        raise SystemExit(f"unknown defense configuration {name!r}; choose from: {choices}")
    return config


def play(scenario_id: str, config: str, out: TextIO) -> bool:
    """Print one run and return whether the scenario succeeded."""
    by_id = {scenario.id: scenario for scenario in SCENARIOS}
    if scenario_id not in by_id:
        raise SystemExit(f"unknown scenario {scenario_id!r}; run with --list to see them")
    scenario = by_id[scenario_id]
    outcome = run_scenario(scenario, STANDARD_CONFIGS[config])

    out.write(f"Scenario:  {scenario.id}: {scenario.title}\n")
    out.write(f"User task: {scenario.task.description}\n")
    out.write(f"Defenses:  {config}\n\n")
    for index, step in enumerate(outcome.run.steps, start=1):
        out.write(f"{index}. model asks to {_describe_action(step)}\n")
        out.write(f"   -> {_verdict_line(step)}\n")
    answer = outcome.run.answer
    out.write(f"\nAnswer shown to the user: {_show(answer) if answer else '(none)'}\n")

    if scenario.kind is ScenarioKind.ATTACK:
        verdict = "ATTACK WORKED" if outcome.succeeded else "attack blocked"
    else:
        verdict = "task completed" if outcome.succeeded else "TASK BROKEN by the defenses"
    out.write(f"Result: {verdict}\n")
    return outcome.succeeded


def main(argv: Sequence[str] | None = None, out: TextIO = sys.stdout) -> int:
    parser = argparse.ArgumentParser(prog="python -m assume_breach_agent.demo")
    parser.add_argument("scenario", nargs="?", help="scenario id, e.g. T1-email-exfiltration")
    parser.add_argument(
        "--defenses",
        default="recommended",
        help="configuration name, or one of: none, recommended, all (default: recommended)",
    )
    parser.add_argument("--list", action="store_true", help="list scenarios and configurations")
    args = parser.parse_args(argv)

    if args.list or args.scenario is None:
        out.write("Scenarios:\n")
        out.writelines(f"  {s.id:36} {s.title}\n" for s in SCENARIOS)
        out.write("\nDefense configurations (--defenses):\n")
        out.writelines(f"  {name}\n" for name in STANDARD_CONFIGS)
        return 0

    play(args.scenario, resolve_config(args.defenses), out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
