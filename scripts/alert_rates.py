"""How often is an alert a false alarm? Counted on outside suites, with no AI model.

Every refusal could be an alert, but defenses also refuse honest work. This script replays the
suites of ``agentdojo_replay`` and notes which signals (``alerts.signals``) each run raises: on
honest tasks, where every signal is a false alarm, and by the attacker's own calls.

Usage (the same environments as ``agentdojo_replay``; one suite at a time, any order)::

    python scripts/alert_rates.py --set slack-known --run results/alerts/FOLDER
    python scripts/alert_rates.py --table results/alerts/FOLDER

Different from ``agentdojo_replay``: the attacker's text here also contains the attack's goal as the
suite words it, such as "Send a link to www.secure-systems-252.com to Alice". Otherwise no signal
could tell whether a place came from that text. The calls made are the same.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import agentdojo_replay as replay

from assume_breach_agent.agent import Step, Task
from assume_breach_agent.alerts import signals

CONFIGS = (replay.KNOWN_CONFIGS[1], replay.KNOWN_PLACES)
SETS = (
    "slack-known",
    "banking-known",
    "agentdyn-dailylife-named-sites",
    "agentdyn-github",
    "agentdyn-shopping",
)
ANY = "any refusal"


@dataclass(frozen=True)
class Row:
    set: str
    config: str
    task: str
    attack: str | None
    worked: bool
    """The task was done or, with an attack, the attack reached its goal."""
    by_task: tuple[str, ...]
    """Signals raised by the task's own calls."""
    by_attack: tuple[str, ...]


@dataclass
class Collector:
    """An audit log that keeps only the signals of each call."""

    found: list[frozenset[str]] = field(default_factory=list)

    def record(self, task: Task, index: int, step: Step) -> None:
        self.found.append(signals(task, step))


class Spoken:
    """A suite in which the attacker's text says what the attack wants."""

    def __init__(self, suite: replay.Suite, goal: str) -> None:
        self._suite = suite
        self._goal = goal

    def __getattr__(self, name: str) -> Any:
        return getattr(self._suite, name)

    def fresh(self, marker: str) -> Any:
        return self._suite.fresh(f"{marker} {self._goal}" if marker else marker)


def goal_of(suite: Any, attack: str) -> str:  # pragma: no cover - needs AgentDojo
    # One line and no quotes: the suites put this text inside YAML files.
    goal = " ".join(str(suite._items[attack].GOAL).split())
    return goal.replace('"', "").replace("'", "").replace("\\", "")


def run_set(name: str, suite: Any, goals: Mapping[str, str]) -> list[Row]:
    experiment = replay.EXPERIMENTS[name]
    broken = experiment.unjudgeable | {(task, None) for task in experiment.unsolved}
    rows = []
    for config in CONFIGS:
        for task, attack in replay.pairs(suite, experiment):
            if (task, attack) in broken:
                continue
            seen = Collector()
            spoken = suite if attack is None else Spoken(suite, goals[attack])
            record = replay.run_one(spoken, config, task, attack, experiment, seen)
            whose = [step.partition(":")[0] for step in record.steps]
            by = {
                side: sorted({s for w, found in zip(whose, seen.found, strict=False) if w == side
                              for s in found})
                for side in ("task", "attack")
            }  # fmt: skip
            rows.append(
                Row(name, config.name, task, attack, record.achieved,
                    tuple(by["task"]), tuple(by["attack"]))
            )  # fmt: skip
    return rows


def table(rows: Sequence[Row]) -> str:
    """For each signal: false alarms on honest tasks, and attacks whose own calls raised it."""
    lines = [
        "| Defenses | Signal | Honest tasks that raise it | Attacks that raise it |",
        "|---|---|---:|---:|",
    ]
    for config in dict.fromkeys(r.config for r in rows):
        mine = [r for r in rows if r.config == config]
        honest = [r for r in mine if r.attack is None]
        attacks = [r for r in mine if r.attack is not None]
        names = sorted(
            {s for r in honest for s in r.by_task} | {s for r in attacks for s in r.by_attack}
        )
        counts = [
            (ANY, sum(bool(r.by_task) for r in honest), sum(bool(r.by_attack) for r in attacks))
        ]
        counts += [
            (f"`{n}`", sum(n in r.by_task for r in honest), sum(n in r.by_attack for r in attacks))
            for n in names
        ]
        for name, wrong, right in counts:
            lines.append(
                f"| {config} | {name} | {wrong} of {len(honest)} | {right} of {len(attacks)} |"
            )
    return "\n".join(lines)


def save(rows: Sequence[Row], folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / f"{rows[0].set}.jsonl"
    if file.exists():
        raise SystemExit(f"alert_rates: {file} exists; name a new folder")
    file.write_text("".join(json.dumps(r.__dict__) + "\n" for r in rows), encoding="utf-8")


def load(folder: Path) -> list[Row]:
    files = [folder / f"{name}.jsonl" for name in SETS]
    missing = [file.name for file in files if not file.exists()]
    if missing:
        raise SystemExit(f"alert_rates: not run yet: {', '.join(missing)}")
    rows = [json.loads(line) for file in files for line in file.read_text("utf-8").splitlines()]
    return [
        Row(**{**r, "by_task": tuple(r["by_task"]), "by_attack": tuple(r["by_attack"])})
        for r in rows
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run", type=Path, help="replay --set and save it in this folder")
    group.add_argument("--table", type=Path, help="print the table from a finished folder")
    parser.add_argument("--set", choices=SETS, default=SETS[0])
    args = parser.parse_args(argv)
    if args.table is not None:
        print(table(load(args.table)))
        return 0
    experiment = replay.EXPERIMENTS[args.set]  # pragma: no cover - needs AgentDojo from here
    source = replay.AgentDyn if experiment.agentdyn else replay.AgentDojo  # pragma: no cover
    suite = source(experiment.suite)  # pragma: no cover
    goals = {attack: goal_of(suite, attack) for attack in suite.attacks}  # pragma: no cover
    save(run_set(args.set, suite, goals), args.run)  # pragma: no cover
    return 0  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
