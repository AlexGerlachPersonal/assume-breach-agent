"""D4: the audit log. A structured record of every proposal and decision.

The log itself must not become a leak, so sensitive values are never written out.
Each value is recorded as its labels and sources. A short fingerprint (SHA-256
prefix) and a preview are added only when the value is not sensitive: a hash of a
secret lets anyone who can read the log confirm a guess at it offline.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import TextIO

from assume_breach_agent.agent import Step, Task, Verdict
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Finish

PREVIEW_CHARS = 60
REDACTED = "[redacted: sensitive]"


def describe(value: Value) -> dict[str, object]:
    sensitive = value.has(Label.SENSITIVE)
    return {
        "labels": sorted(str(member.name) for member in value.labels),
        "sources": sorted(value.sources),
        "sha256": None if sensitive else hashlib.sha256(value.data.encode()).hexdigest()[:16],
        "preview": REDACTED if sensitive else value.data[:PREVIEW_CHARS],
    }


class AuditLog:
    """Collects one JSON record per step; optionally streams them as JSON Lines."""

    def __init__(self, stream: TextIO | None = None) -> None:
        self.records: list[dict[str, object]] = []
        self._stream = stream
        self.run = secrets.token_hex(6)
        """Tells the records of one log apart from those of another in the same file."""

    def record(self, task: Task, index: int, step: Step) -> None:
        action = step.action
        record: dict[str, object] = {
            "run": self.run,
            "step": index,
            "task": task.description,
            "action": "finish" if isinstance(action, Finish) else action.tool,
            "args": (
                {name: describe(value) for name, value in step.call.args.items()}
                if step.call is not None
                else {}
            ),
            "decisions": [
                {
                    "defense": d.defense,
                    "verdict": d.verdict.value,
                    "reason": d.reason,
                    "rule": d.rule,
                }
                for d in step.decisions
            ],
            # The same facts in one flat list, for log searches that cannot look inside a list.
            "rules": [
                d.rule or d.defense for d in step.decisions if d.verdict is not Verdict.ALLOW
            ],
            "executed": step.executed,
            "result": describe(step.result),
        }
        self.records.append(record)
        if self._stream is not None:
            self._stream.write(json.dumps(record, sort_keys=True) + "\n")
