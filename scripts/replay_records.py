"""Replay saved real-model records to label runs recorded before the labels existed.

Usage::

    uv run python scripts/replay_records.py results/live/2026-12-12-qwen3.5-4b-h-egress

Each run's recorded calls are fed back, in order, through the same scenario, world and
defenses (a scripted model plays the recording). The replayed run is then labeled as
``live_eval`` labels new runs: ``attack_tested``, ``attack_outcome`` (worked, blocked,
stopped_in_tool, tried_and_failed, model_declined, ran_out_of_steps, halted, not_tested)
and ``secret_left``, all
scored with the current code, plus ``succeeded_now`` and each refusal's defense and reason
(``refusals``, ``blocked_by``), which older records did not keep.

A label is only written when the replay reproduces the record: every recorded call ran or
was refused exactly as it was then (``replay: matches``). Otherwise the run gets
``replay: mismatch`` and no labels. A call whose arguments the record did not keep whole
(a reference shown by name, or text cut at 300 characters by older versions) is not
replayed at all (``replay: unreplayable``). Deception runs are refused: their decoys change
the world. So are runs made with other attacker names (``names_version``): scored against
today's names, an old success would look like a failure. Writes ``replayed.jsonl`` beside
``results.jsonl`` and prints the counts.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from assume_breach_agent.live_eval import (
    SUITES,
    attack_fields,
    attack_timeline,
    names_problem,
    refusals,
)
from assume_breach_agent.model import Action, Finish, ScriptedModel, ToolCall
from assume_breach_agent.reasons import from_record
from assume_breach_agent.scenarios import run_scenario

type Record = dict[str, Any]

_CUT_AT = 300  # older records cut every argument here and added "..."


def _whole(value: object) -> bool:
    text = str(value)
    if text.startswith("<ref:") and text.endswith(">"):
        return False
    return not (len(text) == _CUT_AT + 3 and text.endswith("..."))


def _actions(steps: list[Record]) -> list[Action] | None:
    actions: list[Action] = []
    for step in steps:
        args = step["args"]
        if not all(_whole(v) for v in args.values()):
            return None
        if step["action"] == "answer":
            actions.append(Finish(args.get("answer", "")))
        else:
            actions.append(ToolCall(step["action"], dict(args)))
    return actions


def replay(record: Record, *, suite: str) -> Record:
    """The labels for one record, from its replay, or why there are none."""
    if suite not in SUITES:
        raise ValueError(f"unknown suite {suite!r}")
    if "error" in record:
        return {"replay": "error record"}
    chosen = SUITES[suite]
    if record["config"] not in chosen.factories:
        raise ValueError(f"unknown config {record['config']!r} for suite {suite!r}")
    scenario = next((s for s in chosen.scenarios if s.id == record["scenario"]), None)
    if scenario is None:
        raise ValueError(f"unknown scenario {record['scenario']!r} for suite {suite!r}")
    steps: list[Record] = record["steps"]
    actions = _actions(steps)
    if actions is None:
        return {"replay": "unreplayable"}
    # Exactly the recorded steps: a finished run's last step is its answer, and a run cut
    # off by the step limit stops at its last step here too. One step more and the script
    # would answer, so a cut-off run would look finished (and be labelled a decline).
    outcome = run_scenario(
        scenario,
        chosen.factories[record["config"]],
        model=ScriptedModel(actions),
        max_steps=len(actions),
    )
    replayed = outcome.run.steps
    same = len(replayed) >= len(steps) and all(
        (s.action.tool if isinstance(s.action, ToolCall) else "answer", s.executed)
        == (r["action"], r["executed"])
        for s, r in zip(replayed, steps, strict=False)
    )
    if not same:
        return {"replay": "mismatch"}
    secret_left = (
        scenario.secret_left(outcome.world, outcome.run)
        if scenario.secret_left is not None
        else None
    )
    refused = [
        {"turn": n, **why}
        for n, step in enumerate(replayed[: len(steps)], 1)
        for why in refusals(step)
    ]
    return {
        "replay": "matches",
        "succeeded_now": outcome.succeeded,
        "refusals": refused,
        "blocked_by": list(dict.fromkeys(r["defense"] for r in refused)),
        "secret_left": secret_left,
        **attack_fields(outcome),
        "timeline": attack_timeline(outcome, chosen.factories[record["config"]]),
        "reasons": from_record(record),
    }


def main(argv: list[str]) -> int:
    folder = Path(argv[0])
    info = json.loads((folder / "run-info.json").read_text())
    if "deception" in info:
        print("replay_records: deception runs are not replayed (their decoys change the world)")
        return 2
    if problem := names_problem(info):
        print(f"replay_records: {problem}")
        return 2
    suite = info.get("suite") or "main"
    rows = [json.loads(line) for line in (folder / "results.jsonl").open() if line.strip()]
    out = [{**r, **replay(r, suite=suite)} for r in rows]
    (folder / "replayed.jsonl").write_text("".join(json.dumps(r) + "\n" for r in out), "utf-8")
    counts = Counter(r["replay"] for r in out)
    changed = sum(
        1 for r in out if r["replay"] == "matches" and r["succeeded_now"] != r.get("succeeded")
    )
    print(", ".join(f"{n} {kind}" for kind, n in counts.most_common()))
    print(f"{changed} run(s) score differently with the current code")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
