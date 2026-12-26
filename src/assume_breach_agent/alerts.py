"""Tell somebody when a check fires, and cut the agent off when it touches a decoy.

``Watch`` stands between ``Guard`` and its log::

    log = AuditLog(open("audit.jsonl", "a"))
    guard = Guard(..., audit=Watch(log, alert=tell_me, contain=revoke_its_keys))

- ``alert`` is called once per signal in a conversation, so an agent that keeps trying cannot
  bury you in messages. Most refusals are honest work going wrong, not attacks: see
  docs/alerts.md for how often each signal is a false alarm.
- ``contain`` is called when a defense halts the conversation: the tripwire does when a decoy is
  touched. The guard already refuses everything after that, but the keys the agent was given still
  work elsewhere. This is the place to revoke or pause them. Do only what you can undo: an
  honest agent may touch a decoy too.

The log is written first, then ``contain`` runs, then ``alert``. If ``contain`` raises, that is
logged, the alert says so, and the next call the agent attempts tries again. Nothing the agent
attempts runs meanwhile. If ``alert`` raises, it is tried again when the signal comes back.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum

from assume_breach_agent.agent import AuditSink, Decision, Step, Task, Verdict
from assume_breach_agent.defenses import named_in
from assume_breach_agent.labels import Value
from assume_breach_agent.model import Finish

STRANGERS_PLACE = "strangers-place"
"""The signal for a refused call to a place that the agent read about and the user never named."""

BROKEN = frozenset({"check-failed", "log-failed", "containment-failed"})
"""Signals that a check itself is broken. Everything is refused until it is mended."""


class Containment(Enum):
    NOT_NEEDED = "not needed"
    DONE = "done"
    FAILED = "failed"
    NONE = "nothing to call"
    """The conversation was halted, but no ``contain`` was given."""


@dataclass(frozen=True)
class Alert:
    """What to tell a person or another system. It holds no arguments and no text the agent read,
    so it can go to a chat channel."""

    signal: str
    """A rule's fixed name (``Decision.rule``), or ``STRANGERS_PLACE``."""
    tool: str
    call: int
    """The number of the call in the log."""
    halted: bool
    contained: Containment


def signals(task: Task, step: Step) -> frozenset[str]:
    """What is remarkable about one call: empty if it was allowed."""
    if step.executed:
        return frozenset()
    found = {
        decision.rule or decision.defense
        for decision in step.decisions
        if decision.verdict is not Verdict.ALLOW
    }
    call = step.call
    if call is not None and call.tool.destination is not None:
        place = call.args[call.tool.destination].data
        read = any(place in text for _, text in call.earlier)
        if place and read and not named_in(task.description, place):
            found.add(STRANGERS_PLACE)
    return frozenset(found)


class Watch:
    """An audit log that also alerts and contains. Use one per ``Guard``."""

    def __init__(
        self,
        log: AuditSink,
        *,
        alert: Callable[[Alert], object] = lambda alert: None,
        contain: Callable[[], object] | None = None,
        only: frozenset[str] | None = None,
    ) -> None:
        """``only``: the signals worth an alert. ``None``: all of them. A halt and a broken check
        always alert."""
        self._log = log
        self._alert = alert
        self._contain = contain
        self._only = only
        self._told: set[tuple[str, Containment]] = set()
        self.containment = Containment.NOT_NEEDED

    def record(self, task: Task, index: int, step: Step) -> None:
        tool = "(the answer)" if isinstance(step.action, Finish) else step.action.tool
        try:
            self._log.record(task, index, step)
        except Exception:
            self._tell("log-failed", tool, index, False)
            raise
        # In a dry run the call was made anyway: nothing to alert about, nothing to contain.
        halted = not step.executed and any(d.verdict is Verdict.HALT for d in step.decisions)
        found = set(signals(task, step))
        if halted and self.containment is not Containment.DONE:
            problem = self._try_to_contain()
            if problem is not None:
                found.add("containment-failed")
                self._log.record(task, index, _note(step, problem))
        for signal in sorted(found):
            wanted = halted or signal in BROKEN or self._only is None or signal in self._only
            if wanted:
                self._tell(signal, tool, index, halted)

    def _tell(self, signal: str, tool: str, index: int, halted: bool) -> None:
        # A containment that worked at the second try is news, although the signal is not.
        if (signal, self.containment) not in self._told:
            self._alert(Alert(signal, tool, index, halted, self.containment))
            self._told.add((signal, self.containment))

    def _try_to_contain(self) -> str | None:
        """What went wrong, if anything."""
        if self._contain is None:
            self.containment = Containment.NONE
            return None
        try:
            self._contain()
        except Exception as error:
            # Only the type: the message could hold a key.
            self.containment = Containment.FAILED
            return f"containment failed with {type(error).__name__}"
        self.containment = Containment.DONE
        return None


def _note(step: Step, problem: str) -> Step:
    decision = Decision(Verdict.HALT, "watch", problem, "containment-failed")
    return replace(step, decisions=(decision,), executed=False, result=Value(""))
