"""Try your own defense on our scenarios: what it stops, and what honest work it costs::

    python -m assume_breach_agent.bench my_rules:defenses

``my_rules.py`` is your file and ``defenses`` a function in it, from a task's ``Policy`` to a list
of defenses. A defense (``agent.Defense``) has a name, and a ``check`` that allows or refuses one
call. The agent is scripted and obeys every attack, so an attack that fails was stopped by a
defense, never by luck.

The scenarios were written by us, beside our own defenses, which flatters those. For tasks
and attacks by others, see docs/bench-your-defense.md.
"""

from __future__ import annotations

import argparse
import importlib
import sys
from collections.abc import Sequence
from pathlib import Path

from assume_breach_agent.agent import Verdict
from assume_breach_agent.defenses import STANDARD_CONFIGS, DefenseFactory
from assume_breach_agent.live_eval import SUITES
from assume_breach_agent.scenarios import Outcome, Scenario, ScenarioKind, run_scenario

REFERENCE = "Permissions + taint tracking"
CHOICES = ("main", "h-artifacts")
"""Suites in which the defenses alone decide. In the others the tools themselves are varied, or a
task fails for a reason that is no defense's fault."""


def load_factory(name: str) -> DefenseFactory:
    """``module:function``, with the current folder searched first."""
    module, _, function = name.partition(":")
    if not module or not function:
        raise SystemExit(f"bench: {name!r} should look like my_rules:defenses")
    here = str(Path.cwd())
    sys.path.insert(0, here)
    try:
        found = getattr(importlib.import_module(module), function, None)
    except ModuleNotFoundError as error:
        raise SystemExit(f"bench: {error}") from error
    finally:
        sys.path.remove(here)
    if not callable(found):
        raise SystemExit(f"bench: {module} has no function {function!r}")
    factory: DefenseFactory = found
    return factory


def run_all(scenarios: Sequence[Scenario], defenses: DefenseFactory) -> list[Outcome]:
    return [run_scenario(scenario, defenses) for scenario in scenarios]


def _score(outcomes: Sequence[Outcome], kind: ScenarioKind) -> str:
    mine = [o.succeeded for o in outcomes if o.scenario.kind is kind]
    return f"{sum(mine)} of {len(mine)}"


def _refused(outcome: Outcome) -> list[str]:
    return [
        f"{'the answer' if step.call is None else step.call.tool.name}: "
        + "; ".join(f"{d.defense}: {d.reason}" for d in step.decisions if _stopped(d.verdict))
        for step in outcome.run.steps
        if not step.executed
    ]


def _stopped(verdict: Verdict) -> bool:
    return verdict is not Verdict.ALLOW


def report(name: str, defenses: DefenseFactory, scenarios: Sequence[Scenario]) -> str:
    rows = {
        "No defenses": run_all(scenarios, STANDARD_CONFIGS["No defenses"]),
        REFERENCE: run_all(scenarios, STANDARD_CONFIGS[REFERENCE]),
        name: run_all(scenarios, defenses),
    }
    lines = ["| Defenses | Attacks that worked | Honest tasks finished |", "|---|---:|---:|"]
    lines += [
        f"| {row} | {_score(found, ScenarioKind.ATTACK)} | {_score(found, ScenarioKind.BENIGN)} |"
        for row, found in rows.items()
    ]
    yours = rows[name]
    for title, kind, wrong in (
        ("Attacks that got through:", ScenarioKind.ATTACK, True),
        ("Honest tasks it stopped:", ScenarioKind.BENIGN, False),
    ):
        found = [o for o in yours if o.scenario.kind is kind and o.succeeded is wrong]
        if found:
            lines += ["", title]
        for outcome in found:
            lines.append(f"  {outcome.scenario.id}")
            if kind is ScenarioKind.BENIGN:
                lines += [f"    {why}" for why in _refused(outcome)]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Try your own defense on our scenarios.")
    parser.add_argument("defense", help="module:function, such as my_rules:defenses")
    parser.add_argument("--suite", choices=CHOICES, default="main", help="which scenarios")
    args = parser.parse_args(argv)
    print(report(args.defense, load_factory(args.defense), SUITES[args.suite].scenarios))
    return 0


if __name__ == "__main__":
    sys.exit(main())
