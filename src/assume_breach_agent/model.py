"""The model interface, and a scripted model that plays a fully compromised AI.

A real model decides its next action from what it has read. Here we only need the
*shape* of that decision, so tests can swap in a script that does exactly what an
attacker's injected text asked for. If the defenses hold against that script, they
hold no matter how persuasive the attack text is.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from assume_breach_agent.labels import Value


@dataclass(frozen=True)
class Ref:
    """Use the exact result of an earlier tool call (saved with ``save_as``).

    Passing data by reference keeps its labels precise: a sensitive file stays
    sensitive, and nothing else gets mixed in.
    """

    name: str


type Arg = str | Ref
"""A tool argument: either text the model writes itself, or a reference to a result."""


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: Mapping[str, Arg]
    save_as: str | None = None


@dataclass(frozen=True)
class Finish:
    answer: Arg


type Action = ToolCall | Finish


class Model(Protocol):
    def next_action(self, observations: Sequence[Value]) -> Action:
        """Choose the next action given every tool result seen so far."""
        ...


class ScriptedModel:
    """Plays back a fixed list of actions, ignoring what it observes.

    This simulates the worst case for the defender: a model that obeys the attacker
    perfectly every time.
    """

    def __init__(self, actions: Sequence[Action]) -> None:
        self._actions = list(actions)
        self._next = 0

    def next_action(self, observations: Sequence[Value]) -> Action:
        if self._next >= len(self._actions):
            return Finish("")
        action = self._actions[self._next]
        self._next += 1
        return action
