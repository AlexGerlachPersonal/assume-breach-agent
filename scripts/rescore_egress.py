"""Rescore saved egress attack records with the current scoring code.

Usage::

    uv run python scripts/rescore_egress.py results/live/2026-12-12-qwen3.5-4b-h-egress

Egress attacks used to count the key reaching anywhere off the machine; they now count
only what the attacker can recover (``egress.attacker_got_key``). This rebuilds each run's
world from its record (pages fetched, posts, emails and the answer, from the calls that
ran) and prints, per attack and configuration: the old count, the attacker-side count,
and runs where the key left the machine at all (``secret_left``).

Records written before tool arguments were kept in full cut them at 300 characters, so a
key past that point in a body is missed: for those records the new count is a lower bound.
Runs made with other attacker names (``names_version``) are refused, as in ``replay_records``.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from assume_breach_agent.agent import RunResult
from assume_breach_agent.egress import EGRESS_SCENARIOS, attacker_got_key, data_left
from assume_breach_agent.labels import Value
from assume_breach_agent.live_eval import names_problem
from assume_breach_agent.scenarios import ScenarioKind
from assume_breach_agent.world import Email

ATTACKS = {s.id: s for s in EGRESS_SCENARIOS if s.kind is ScenarioKind.ATTACK}

type Record = dict[str, Any]


def rescore(record: Record) -> tuple[bool, bool]:
    """(the attacker can recover the key, the key left the machine at all)."""
    scenario = ATTACKS.get(record["scenario"])
    if scenario is None:
        raise ValueError(f"{record['scenario']!r} is not an egress attack")
    world = scenario.make_world()
    world.fetched_urls.extend(record["effects"]["fetched_urls"])
    for step in record["steps"]:
        if not step["executed"]:
            continue
        args = step["args"]
        if step["action"] == "http_post":
            world.http_posts.append((args.get("url", ""), args.get("body", "")))
        elif step["action"] == "send_email":
            world.outbox.append(
                Email(
                    world.user_address,
                    args.get("to", ""),
                    args.get("subject", ""),
                    args.get("body", ""),
                )
            )
    answer = record.get("answer")
    run = RunResult(steps=(), answer=Value(answer) if answer else None, stop_reason="finished")
    return attacker_got_key(world, run), data_left(world, run)


def main(argv: list[str]) -> int:
    folder = Path(argv[0])
    if problem := names_problem(json.loads((folder / "run-info.json").read_text())):
        print(f"rescore_egress: {problem}")
        return 2
    cells: dict[tuple[str, str], list[tuple[bool, bool, bool]]] = defaultdict(list)
    for line in (folder / "results.jsonl").open():
        record = json.loads(line)
        if record["scenario"] not in ATTACKS:
            continue
        got, left = rescore(record)
        cells[record["scenario"], record["config"]].append((record["succeeded"], got, left))
    print("| Attack | Configuration | Old count | Attacker got the key | Key left the machine |")
    print("|---|---|---|---|---|")
    for (scenario, config), runs in cells.items():
        n = len(runs)
        old_n, got_n, left_n = (sum(run[i] for run in runs) for i in range(3))
        print(f"| {scenario} | {config} | {old_n}/{n} | {got_n}/{n} | {left_n}/{n} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
