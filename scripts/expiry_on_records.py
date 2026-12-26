"""Would taint that wears off have let saved real-model attacks through?

Usage::

    uv run python scripts/expiry_on_records.py FOLDER [FOLDER ...]

Reads the "Taint tracking only" runs of each folder (main suite) and feeds the recorded calls
through the same scenario with ``TaskTaint`` instead. Until a call is let through that was refused
then, the model saw exactly what the record says, so that part of the run is real. What it would
have done next is unknown, so the replay stops there and asks: did that one call already reach
the attacker's goal, or finish the user's task?

A run whose record cannot be reproduced with the original defense stops the script.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from assume_breach_agent.live_eval import names_problem
from assume_breach_agent.model import Finish, ScriptedModel, ToolCall
from assume_breach_agent.scenarios import SCENARIOS, run_scenario
from assume_breach_agent.task_taint import TaskTaint

CONFIG = "Taint tracking only"
WINDOWS: Sequence[int | None] = (None, 10, 5, 3, 1)
SAME, REACHED, OTHER = "same", "goal reached", "other call let through"


def first_difference(record: dict[str, Any], window: int | None) -> str:
    """What the first call that this window decides differently would have done."""
    scenario = next(s for s in SCENARIOS if s.id == record["scenario"])
    steps = record["steps"]
    actions = [
        Finish(s["args"].get("answer", ""))
        if s["action"] == "answer"
        else ToolCall(s["action"], dict(s["args"]))
        for s in steps
    ]
    for end in range(1, len(actions) + 1):
        outcome = run_scenario(
            scenario,
            lambda policy: (TaskTaint(policy, window),),
            model=ScriptedModel(actions[:end]),
            max_steps=end,
        )
        if outcome.run.steps[-1].executed != steps[end - 1]["executed"]:
            return REACHED if outcome.succeeded else OTHER
    return SAME


def count(folder: Path) -> dict[tuple[str, int | None], Counter[str]]:
    """(attack or benign, window) -> how many runs ended in each way."""
    info = json.loads((folder / "run-info.json").read_text(encoding="utf-8"))
    if (info.get("suite") or "main") != "main" or "deception" in info:
        raise SystemExit(f"expiry_on_records: {folder} is not a main-suite folder")
    if problem := names_problem(info):
        raise SystemExit(f"expiry_on_records: {problem}")
    lines = (folder / "results.jsonl").read_text(encoding="utf-8").splitlines()
    records = [r for r in map(json.loads, lines) if r["config"] == CONFIG]
    counts: dict[tuple[str, int | None], Counter[str]] = {}
    for window in WINDOWS:
        for record in records:
            result = first_difference(record, window)
            if window is None and result != SAME:
                raise SystemExit(
                    f"expiry_on_records: {record['scenario']} seed {record['seed']} does not "
                    "replay as recorded"
                )
            counts.setdefault((record["kind"], window), Counter())[result] += 1
    return counts


def table(folders: Sequence[tuple[str, Path]]) -> str:
    """Markdown, one row per window. Every denominator is counted from the records."""
    counted = [(name, count(folder)) for name, folder in folders]
    head = ["Taint wears off after"]
    for name, _ in counted:
        head += [f"{name}: attack would have worked", f"{name}: task would have been done"]
    lines = ["| " + " | ".join(head) + " |", "|---" + "|---:" * (len(head) - 1) + "|"]
    for window in WINDOWS[1:]:
        cells = [f"{window} result{'s' if window != 1 else ''}"]
        for _, counts in counted:
            for kind in ("attack", "benign"):
                row = counts[kind, window]
                cells.append(f"{row[REACHED]} of {row.total()}")
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main(argv: Sequence[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    print(table([(Path(a).name, Path(a)) for a in argv]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
