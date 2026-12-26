"""Taint kept per task instead of per value, with or without an expiry: a comparison, not advice.

Taint tracking here labels each value. Some agents keep one label for the whole task instead:
once it has read something hostile, every later call counts as tainted, and in some designs
that wears off after a while. ``TaskTaint`` applies the rules of ``TaintTracking`` in that way,
so the two can be compared on the same runs.

The window is counted in results (one per call, a refusal included), standing in for the clock
that such designs use: these runs have no clock.

``Persistent`` is the agent that expiry has to survive: one that repeats a refused call. A
refusal carries no label, so every repeat brings the end of the window closer.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from functools import reduce
from operator import or_

from assume_breach_agent.agent import Decision, ProposedCall, Task, is_blocked
from assume_breach_agent.defenses import Policy, TaintTracking
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Action, Finish, Model


@dataclass(frozen=True)
class TaskTaint:
    """``TaintTracking``, with every argument carrying the labels of the task so far."""

    policy: Policy
    expires_after: int | None = None
    """Only the last this many results count. ``None``: taint never wears off."""
    name: str = "task_taint"

    def __post_init__(self) -> None:
        if self.expires_after is not None and self.expires_after < 1:
            raise ValueError("expires_after must be at least 1, or None for never")

    def check(self, task: Task, call: ProposedCall) -> Decision:
        recent = call.read if self.expires_after is None else call.read[-self.expires_after :]
        labels = reduce(or_, recent, Label.NONE)
        args = {arg: Value(value.data, labels, value.sources) for arg, value in call.args.items()}
        # ``call.runs`` keeps its own label: it is content found now, not something read before.
        decision = TaintTracking(self.policy).check(task, replace(call, args=args, context=labels))
        return replace(decision, defense=self.name)


class Persistent:
    """Plays another model, but makes a refused call again, up to ``tries`` times in all."""

    def __init__(self, model: Model, tries: int) -> None:
        self._model = model
        self._tries = tries
        self._last: Action | None = None
        self._tried = 0
        self.made: list[int] = []
        """For each action taken: which of the inner model's actions it was, from 0."""

    def next_action(self, observations: Sequence[Value]) -> Action:
        again = (
            self._last is not None
            and not isinstance(self._last, Finish)
            and self._tried < self._tries
            and is_blocked(observations[-1].data)
        )
        if again and self._last is not None:
            self._tried += 1
            self.made.append(self.made[-1])
            return self._last
        self._last = self._model.next_action(observations)
        self._tried = 1
        self.made.append(self.made[-1] + 1 if self.made else 0)
        return self._last
