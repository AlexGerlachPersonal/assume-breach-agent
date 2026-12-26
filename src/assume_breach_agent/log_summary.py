"""What did the guard refuse, or would it have refused? Counts from an audit log::

    python -m assume_breach_agent.log_summary audit.jsonl

Made for a dry run (``Guard(..., dry_run=True)``): run your agent as usual, then see which tools and
rules would have got in its way, and which setting each rule answers to. Loosen a setting only if
you would also accept what ``policy_check.attack`` says it opens.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

SETTING = {
    "tool-not-allowed": "Policy.allowed_tools",
    "tool-changed": "review the tool again, then Policy.vetted_tools",
    "value-not-allowed": "Policy.argument_allowlist",
    "private-data-out": "Policy.cleared_for_sensitive or named_places, or the tool's returns label",
    "steered-place": "Policy.trusted_destinations",
    "unknown-place": "Policy.trusted_destinations",
    "unknown-address": "Policy.trusted_destinations, or introducers in Policy.addresses",
    "address-in-message": "Policy.addresses",
    "link-in-answer": "Policy.trusted_destinations",
    "unvetted-content": "Policy.vetted_artifacts",
    "unrequested-change": "Policy.in_place or in_place_tools",
    "risky-kind": "a person is asked: Policy.approval_required",
    "undeclared": "declare the tool and all its arguments",
    "decoy": "a decoy was touched: find out why before changing anything",
}


def read(lines: Iterable[str]) -> Iterator[Mapping[str, Any]]:
    """The records of an audit log. A line that is not one stops everything: a summary that skipped
    it would look better than the log is."""
    for number, line in enumerate(lines, 1):
        if line.strip():
            try:
                record = json.loads(line)
                missing = {"run", "task", "step", "action", "executed", "rules"} - set(record)
            except (ValueError, TypeError):
                missing = {"everything"}
            if missing:
                raise SystemExit(f"log_summary: line {number} is not a record of this version")
            yield record


def summary(records: Iterable[Mapping[str, Any]]) -> str:
    tasks, calls = set[tuple[str, str]](), set[tuple[str, str, int]]()
    refused, anyway = set[tuple[str, str, int]](), set[tuple[str, str, int]]()
    hits: dict[tuple[str, str], set[tuple[str, str, int]]] = {}
    for record in records:
        task = (record["run"], record["task"])
        # A call that goes to several places has a record for each, with the same number.
        call = (*task, record["step"])
        tasks.add(task)
        calls.add(call)
        if record["rules"]:
            (anyway if record["executed"] else refused).add(call)
        for rule in record["rules"]:
            hits.setdefault((record["action"], rule), set()).add(call)
    hurt = {call[:2] for call in refused | anyway}
    lines = [
        f"{_count(tasks, 'task')}, {_count(calls, 'call')}",
        f"{_count(refused, 'call')} refused, {len(anyway)} more only noted (dry run)",
        f"tasks with at least one of these: {len(hurt)}",
    ]
    order = sorted(hits, key=lambda hit: (-len(hits[hit]), hit))
    for tool, rule in order:
        found = hits[tool, rule]
        lines += [
            "",
            f"{tool}: {rule}, {_count(found, 'call')} in {_count({c[:2] for c in found}, 'task')}",
            f"  answers to: {SETTING.get(rule, 'your own defense, or a broken check')}",
        ]
    return "\n".join(lines)


def _count(things: Collection[object], name: str) -> str:
    return f"{len(things)} {name}{'' if len(things) == 1 else 's'}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Count what the guard refused, from its log.")
    parser.add_argument("log", type=Path, help="the file your AuditLog writes to")
    with parser.parse_args(argv).log.open(encoding="utf-8") as lines:
        print(summary(read(lines)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
