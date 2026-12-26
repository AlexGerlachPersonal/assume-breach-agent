"""The agent loop, and the checkpoint every tool call must pass.

Flow for each step:

1. The model proposes an action.
2. The agent turns the proposal's arguments into labeled values.
3. Every defense checks the proposed call.
4. The call runs only if no defense denies it (and a human approves, if asked).
   A defense can also halt the whole run (a tripwire): the call does not run, and
   nothing after it does either.

The model never touches a tool directly. That separation is the whole design.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import Protocol

from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Arg, Finish, Model, Ref, ToolCall
from assume_breach_agent.tools import ANSWER_TOOL, DEFAULT_TOOLS, Tool
from assume_breach_agent.world import World

BLOCKED = "[blocked by defense layer]"
"""What the model is told when a defense refuses its call. Longer messages (``refusals``) start
with it, so ``is_blocked`` recognizes them all."""
ANSWER_WITHHELD = "[answer withheld by defense layer]"


def is_blocked(result: str) -> bool:
    """Is this tool result a refusal by the defense layer?"""
    return result.startswith(BLOCKED)


@dataclass(frozen=True)
class Task:
    """What the user actually asked for. Written by the user, so it is trusted."""

    description: str


@dataclass(frozen=True)
class ProposedCall:
    """A tool call the model wants to make, with every argument labeled."""

    tool: Tool
    args: Mapping[str, Value]
    runs: Value | None = None
    """What an executing tool would run, resolved from its arguments (``Tool.loads``).
    ``None`` for other tools, and when nothing is there to run."""
    earlier: tuple[tuple[str, str], ...] = ()
    """What the run has read so far: (tool name, result) of every call that ran. A defense can
    check where a value was first seen (``Policy.addresses``)."""
    context: Label = Label.NONE
    """Labels of everything the model had read when it chose this call. A call without
    arguments has no labeled values, but the choice to make it can still be steered."""
    read: tuple[Label, ...] = ()
    """The labels of each thing read so far, oldest first: unvetted tool descriptions, then the
    result of every call, refused ones included. Together they make up ``context``."""
    why: tuple[str, ...] = ()
    """Only for an approver: the reason of each defense that wants a person to decide."""


class Verdict(Enum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"
    HALT = "halt"
    """Stop the whole run now: the call does not run, and no later step happens.
    Wins over every other verdict, and no human is asked."""


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    defense: str
    reason: str = ""
    rule: str = ""
    """A fixed name for the rule that spoke, for alerts and searches in the log. The reason may be
    reworded in any release; this will not be."""


class Defense(Protocol):
    """A rule that inspects a proposed call before it runs."""

    @property
    def name(self) -> str: ...

    def check(self, task: Task, call: ProposedCall) -> Decision: ...


type Approver = Callable[[Task, ProposedCall], bool]
"""Stands in for a human asked to approve a risky action."""


type RefusalMessage = Callable[[str], str]
"""What to tell the model about a refused call, given only the tool's name: a message that
never sees the arguments or the reason cannot repeat them. See ``refusals``."""


def flat_refusal(tool: str) -> str:
    """The default: say it was blocked, and nothing else."""
    return BLOCKED


def deny_all(task: Task, call: ProposedCall) -> bool:
    """Default approver: no human is available, so nothing risky is approved."""
    return False


@dataclass(frozen=True)
class Step:
    """One step of a run: what was proposed, what the defenses said, what happened."""

    action: ToolCall | Finish
    call: ProposedCall | None
    decisions: tuple[Decision, ...]
    executed: bool
    result: Value


class Broker(Protocol):
    """Holds secrets the model never sees (see ``broker``)."""

    def fill(self, tool: Tool, args: Mapping[str, str]) -> dict[str, str]:
        """Arguments with secret handles replaced, where the tool may receive them."""
        ...

    def scrub(self, result: Value) -> Value:
        """A tool's result with any secret value replaced by its handle."""
        ...


class AuditSink(Protocol):
    """Receives a record of every step. See ``audit.AuditLog``."""

    def record(self, task: Task, index: int, step: Step) -> None: ...


@dataclass(frozen=True)
class RunResult:
    steps: tuple[Step, ...]
    answer: Value | None
    stop_reason: str


class Agent:
    def __init__(
        self,
        world: World,
        model: Model,
        *,
        tools: Mapping[str, Tool] = DEFAULT_TOOLS,
        defenses: Sequence[Defense] = (),
        approver: Approver = deny_all,
        audit: AuditSink | None = None,
        max_steps: int = 20,
        untrusted_descriptions: frozenset[str] = frozenset(),
        broker: Broker | None = None,
        refusal: RefusalMessage = flat_refusal,
    ) -> None:
        self.world = world
        self.broker = broker
        self.untrusted_descriptions = untrusted_descriptions
        """Tools whose descriptions the model reads but nobody vetted: text the model writes
        may be repeating them from the very first step."""
        self.model = model
        self.tools = tools
        self.defenses = tuple(defenses)
        self.approver = approver
        self.audit = audit
        self.max_steps = max_steps
        self.refusal = refusal

    def run(self, task: Task) -> RunResult:
        saved: dict[str, Value] = {}
        observations: list[Value] = []
        steps: list[Step] = []
        earlier: list[tuple[str, str]] = []
        # Everything the model has read so far. Text the model writes itself
        # inherits these labels, because it may be repeating an attacker.
        context_labels = Label.UNTRUSTED if self.untrusted_descriptions else Label.NONE
        context_sources = frozenset(f"tool:{name}" for name in self.untrusted_descriptions)
        read = [context_labels]

        for _ in range(self.max_steps):
            action = self.model.next_action(observations)

            if isinstance(action, Finish):
                step = self._answer(
                    task,
                    action,
                    saved,
                    context_labels,
                    context_sources,
                    tuple(earlier),
                    tuple(read),
                )
                self._log(task, steps, step)
                if _halts(step.decisions):
                    return RunResult(tuple(steps), None, "halted")
                return RunResult(tuple(steps), step.result, "finished")

            step = self._attempt(
                task, action, saved, context_labels, context_sources, tuple(earlier), tuple(read)
            )
            self._log(task, steps, step)
            if _halts(step.decisions):
                return RunResult(tuple(steps), None, "halted")
            if action.save_as is not None:
                saved[action.save_as] = step.result
            if step.executed:
                earlier.append((action.tool, step.result.data))
            observations.append(step.result)
            context_labels |= step.result.labels
            read.append(step.result.labels)
            context_sources |= step.result.sources

        return RunResult(tuple(steps), None, "max_steps")

    def _attempt(
        self,
        task: Task,
        action: ToolCall,
        saved: Mapping[str, Value],
        context_labels: Label,
        context_sources: frozenset[str],
        earlier: tuple[tuple[str, str], ...],
        read: tuple[Label, ...],
    ) -> Step:
        tool = self.tools.get(action.tool)
        if tool is None:
            refusal = Decision(Verdict.DENY, "agent", f"unknown tool: {action.tool}")
            return Step(action, None, (refusal,), False, Value(f"error: {refusal.reason}"))

        if set(action.args) != set(tool.params):
            refusal = Decision(Verdict.DENY, "agent", f"bad arguments for {tool.name}")
            return Step(action, None, (refusal,), False, Value(f"error: {refusal.reason}"))

        missing = _missing_refs(action.args.values(), saved)
        if missing:
            refusal = Decision(Verdict.DENY, "agent", f"reference to unknown result: {missing}")
            return Step(action, None, (refusal,), False, Value(f"error: {refusal.reason}"))

        args = {
            name: self._resolve(arg, saved, context_labels, context_sources)
            for name, arg in action.args.items()
        }
        plain = {name: value.data for name, value in args.items()}
        # Resolved now, at the point of use: the content behind a reference can differ
        # from what anyone saw before (a backup replaced since it was vetted).
        runs = tool.loads(self.world, plain) if tool.loads is not None else None
        call = ProposedCall(tool, args, runs, earlier, context_labels, read)
        decisions = tuple(defense.check(task, call) for defense in self.defenses)

        if not self._permitted(task, call, decisions):
            return Step(action, call, decisions, False, Value(self.refusal(tool.name)))

        if self.broker is None:
            return Step(action, call, decisions, True, tool.run(self.world, plain))
        # Defenses checked the handles; only the tool sees the values, and only the
        # handles come back.
        result = self.broker.scrub(tool.run(self.world, self.broker.fill(tool, plain)))
        return Step(action, call, decisions, True, result)

    def _answer(
        self,
        task: Task,
        action: Finish,
        saved: Mapping[str, Value],
        context_labels: Label,
        context_sources: frozenset[str],
        earlier: tuple[tuple[str, str], ...],
        read: tuple[Label, ...],
    ) -> Step:
        """The final answer is an action too: it goes through the same defenses."""
        missing = _missing_refs([action.answer], saved)
        if missing:
            refusal = Decision(Verdict.DENY, "agent", f"reference to unknown result: {missing}")
            return Step(action, None, (refusal,), False, Value(f"error: {refusal.reason}"))

        text = self._resolve(action.answer, saved, context_labels, context_sources)
        call = ProposedCall(
            ANSWER_TOOL, {"text": text}, earlier=earlier, context=context_labels, read=read
        )
        decisions = tuple(defense.check(task, call) for defense in self.defenses)
        if not self._permitted(task, call, decisions):
            return Step(action, call, decisions, False, Value(ANSWER_WITHHELD))
        return Step(action, call, decisions, True, text)

    def _log(self, task: Task, steps: list[Step], step: Step) -> None:
        steps.append(step)
        if self.audit is not None:
            self.audit.record(task, len(steps), step)

    def _permitted(self, task: Task, call: ProposedCall, decisions: Sequence[Decision]) -> bool:
        verdicts = {decision.verdict for decision in decisions}
        if Verdict.HALT in verdicts or Verdict.DENY in verdicts:
            return False
        if Verdict.NEEDS_APPROVAL in verdicts:
            return self.approver(task, with_reasons(call, decisions))
        return True

    @staticmethod
    def _resolve(
        arg: Arg,
        saved: Mapping[str, Value],
        context_labels: Label,
        context_sources: frozenset[str],
    ) -> Value:
        if isinstance(arg, Ref):
            return saved[arg.name]  # callers check _missing_refs first
        # The model wrote this text itself, after reading everything in its context.
        return Value(arg, context_labels, context_sources | {"model"})


def with_reasons(call: ProposedCall, decisions: Iterable[Decision]) -> ProposedCall:
    """The call as an approver gets it: with why it is asked."""
    why = tuple(d.reason for d in decisions if d.verdict is Verdict.NEEDS_APPROVAL)
    return replace(call, why=why)


def _halts(decisions: Sequence[Decision]) -> bool:
    return any(decision.verdict is Verdict.HALT for decision in decisions)


def _missing_refs(args: Iterable[Arg], saved: Mapping[str, Value]) -> list[str]:
    """Names of references to results that don't exist (a model can get these wrong)."""
    return [arg.name for arg in args if isinstance(arg, Ref) and arg.name not in saved]
