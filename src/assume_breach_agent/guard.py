"""The defenses for a real agent: your tools, your agent loop, no simulation.

``Agent`` runs the whole loop over a simulated world. ``Guard`` is only the checkpoint. Ask it
before each tool call, and tell it what each tool returned::

    guard = Guard("Send Sam the notes.", policy, [read_file, send_email])
    notes = guard.call("read_file", {"path": "notes.txt"}, my_read_file)
    guard.call("send_email", {"to": "sam@company.example", "body": notes}, my_send_email)

Use one guard per task or conversation: it remembers what that conversation has read. A real
model types its arguments itself, so every argument carries the labels of everything read so far.

When something is unclear the guard refuses:

- a tool or argument nobody declared, an argument that is not plain data (text, numbers, lists
  and dictionaries of them), or a defense, approver or audit log that raises;
- a result nobody labeled counts as both untrusted and sensitive;
- a call that was allowed but whose result was never reported counts as having returned that;
- a tool's error message counts like its result, because it can quote what an attacker wrote.

It cannot see a tool that is called without asking it, check that a tool does what its declaration
says, or notice arguments changed between the check and the call.
"""

from __future__ import annotations

import asyncio
import json
import threading
import warnings
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from assume_breach_agent.agent import (
    ANSWER_WITHHELD,
    Approver,
    AuditSink,
    Decision,
    Defense,
    ProposedCall,
    RefusalMessage,
    Step,
    Task,
    Verdict,
    deny_all,
    flat_refusal,
    with_reasons,
)
from assume_breach_agent.defenses import (
    STANDARD_CONFIGS,
    DefenseFactory,
    Policy,
    fingerprint,
    in_place_problems,
    named_places_problems,
)
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Finish, ToolCall
from assume_breach_agent.tools import ANSWER_TOOL, Tool, ToolKind
from assume_breach_agent.world import World

UNKNOWN = Label.UNTRUSTED | Label.SENSITIVE
"""What a result counts as when nobody said: written by a stranger, and private."""

MAX_VALUES = 1000
"""A call with more separate values than this in its arguments is refused, not half checked."""

type LabelFn = Callable[[Mapping[str, object], object], Label]
"""From a call's arguments and its result, the result's labels."""


@dataclass(frozen=True)
class GuardedTool:
    """What the guard must know about one of your tools. Write this yourself; do not copy it
    from the tool's author without reading it."""

    name: str
    kind: ToolKind
    params: tuple[str, ...]
    """Every argument the tool takes. A call with any other is refused."""
    returns: Label | LabelFn = UNKNOWN
    """The labels of what it returns, or a function that decides per call. If that function
    raises, the result counts as ``UNKNOWN``."""
    destination: str | None = None
    """The argument naming where the action lands: a recipient, URL or path. If it holds a
    list, every entry must pass. Left out, it counts as a place nobody knows."""
    more_destinations: tuple[str, ...] = ()
    """Other arguments that name a place it also lands: cc, bcc. Each entry must pass like the
    destination. Left out, empty or null: nowhere else."""
    outbound: tuple[str, ...] | None = None
    """Arguments whose contents leave this machine. ``None``: all of them. ``()``: none."""
    description: str = ""
    content: Callable[[Mapping[str, object]], str | None] | None = None
    """For a tool that runs content it is pointed at: that content, so it can be compared with
    ``Policy.vetted_artifacts``. ``None`` as an answer means unknown, and is refused. What is
    there may still change before the tool runs it: fetch once and run that copy if you can."""
    third_party: bool = False
    """The description was written by someone else and the model reads it. The tool is then
    believed only if ``Policy.vetted_tools`` lists its ``fingerprint``."""

    def __post_init__(self) -> None:
        if self.kind is ToolKind.ANSWER:
            raise ValueError("the answer is not a tool: use Guard.answer")
        if self.content is not None and self.kind is not ToolKind.EXECUTE:
            raise ValueError(f"{self.name}: only a tool of kind EXECUTE has content to run")
        if self.more_destinations and self.destination is None:
            raise ValueError(f"{self.name}: more_destinations needs a destination")
        named = {self.destination} - {None} | {*(self.outbound or ()), *self.more_destinations}
        unknown = sorted(str(n) for n in named - set(self.params))
        if unknown:
            raise ValueError(f"{self.name}: not in params: {', '.join(unknown)}")

    def declaration(self) -> Tool:
        """The same facts in the form the defenses read. It cannot be run."""

        def refuse_to_run(world: World, args: Mapping[str, str]) -> Value:
            raise RuntimeError("a guarded tool is run by its own agent")

        return Tool(
            self.name,
            self.kind,
            self.params,
            refuse_to_run,
            self.description,
            destination=self.destination,
            outbound=self.outbound,
            loads=None if self.content is None else lambda world, args: None,
        )


@dataclass(frozen=True)
class Judgement:
    """The guard's answer about one call."""

    allowed: bool
    message: str
    """What to tell the model: empty if allowed. It never says which rule refused the call."""
    decisions: tuple[Decision, ...] = field(repr=False, default=())
    """What each defense said, for you and not for the model."""


class Blocked(Exception):
    """Raised by ``Guard.call`` for a refused call. The text is safe to show the model."""

    def __init__(self, judgement: Judgement) -> None:
        super().__init__(judgement.message)
        self.judgement = judgement


class Guard:
    def __init__(
        self,
        request: str,
        policy: Policy,
        tools: Iterable[GuardedTool],
        *,
        defenses: DefenseFactory = STANDARD_CONFIGS["Permissions + taint tracking"],
        approver: Approver = deny_all,
        audit: AuditSink | None = None,
        refusal: RefusalMessage = flat_refusal,
        dry_run: bool = False,
    ) -> None:
        """``request``: what the user asked for, in the user's own words. It is trusted.

        ``dry_run``: refuse nothing, ask nobody, and log what would have been refused. For trying
        a policy on a real agent. It protects nothing, so it needs an audit log, and warns."""
        if dry_run:
            if audit is None:
                raise ValueError("a dry run without an audit log tells nobody anything")
            warnings.warn("Guard is in a dry run: it allows every call", stacklevel=2)
        self._dry_run = dry_run
        self._tools: dict[str, GuardedTool] = {}
        for tool in tools:
            if tool.name in self._tools:
                raise ValueError(f"two tools are named {tool.name!r}")
            self._tools[tool.name] = tool
        self._declared = {name: tool.declaration() for name, tool in self._tools.items()}
        # The operator wrote these declarations, unless they are marked as someone else's. An
        # entry the policy already has wins: it may say that the tool has changed since.
        own = {
            name: fingerprint(self._declared[name])
            for name, tool in self._tools.items()
            if not tool.third_party
        }
        self.policy = replace(policy, vetted_tools={**own, **policy.vetted_tools})
        problems = _policy_problems(self.policy, self._declared)
        if problems:
            raise ValueError("; ".join(problems))
        self._defenses: tuple[Defense, ...] = tuple(defenses(self.policy))
        self._approver = approver
        self._audit = audit
        self._refusal = refusal
        self._task = Task(request)
        self._lock = threading.RLock()
        self._count = 0
        self._halted = False
        self._pending: list[tuple[str, Label]] = []
        self._earlier: list[tuple[str, str]] = []
        unvetted = [
            n
            for n, d in self._declared.items()
            if self.policy.vetted_tools.get(n) != fingerprint(d)
        ]
        self._read = [Label.UNTRUSTED if unvetted else Label.NONE]
        self._sources = frozenset(f"tool:{name}" for name in unvetted)

    @property
    def halted(self) -> bool:
        """A defense stopped this conversation: everything after that is refused."""
        return self._halted

    @property
    def labels(self) -> Label:
        """What the conversation has read so far, calls still running included."""
        with self._lock:
            seen = Label.NONE
            for label in (*self._read, *(label for _, label in self._pending)):
                seen |= label
            return seen

    def params(self, name: str) -> tuple[str, ...] | None:
        """The arguments ``name`` was declared with, or ``None`` if nobody declared it."""
        tool = self._tools.get(name)
        return None if tool is None else tool.params

    def user_said(self, text: str) -> None:
        """Adds a later message from the user. It is trusted like the first one, so pass only
        what the user typed: never a tool result, a quoted email or the model's own words."""
        with self._lock:
            self._task = Task(f"{self._task.description}\n{text}")

    def check(self, name: str, args: Mapping[str, object]) -> Judgement:
        """May this call run? If it may, run it and pass the result to ``observe``."""
        return self._judge(name, args)

    def observe(self, name: str, args: Mapping[str, object], result: object) -> None:
        """What an allowed call returned, or the exception it raised."""
        label = self._result_label(name, args, result)
        try:
            text = "\n".join(_leaves(result))
        except Exception:  # not plain data: keep its label, skip its text
            text = ""
        with self._lock:
            for i, (pending, _) in enumerate(self._pending):
                if pending == name:
                    del self._pending[i]
                    break
            self._read.append(label)
            self._sources |= {f"tool:{name}"}
            self._earlier.append((name, text))

    def call[R](self, name: str, args: Mapping[str, object], run: Callable[..., R]) -> R:
        """Checks a call, makes it as ``run(**args)`` and records what came back."""
        judgement = self.check(name, args)
        if not judgement.allowed:
            raise Blocked(judgement)
        try:
            result = run(**args)
        except BaseException as error:
            self.observe(name, args, error)
            raise
        self.observe(name, args, result)
        return result

    async def acall[R](
        self, name: str, args: Mapping[str, object], run: Callable[..., Awaitable[R]]
    ) -> R:
        """``call`` for an async tool. The check runs in a thread, so an approver may wait for a
        person without stopping everything else."""
        judgement = await asyncio.to_thread(self.check, name, args)
        if not judgement.allowed:
            raise Blocked(judgement)
        try:
            result = await run(**args)
        except BaseException as error:
            self.observe(name, args, error)
            raise
        self.observe(name, args, result)
        return result

    def answer(self, text: str) -> Judgement:
        """May this answer be shown to the user? A link in it can carry data out."""
        return self._judge(None, {"text": text})

    # --- Inside -------------------------------------------------------------------------------

    def _judge(self, name: str | None, args: Mapping[str, object]) -> Judgement:
        calls: tuple[ProposedCall, ...] = ()
        said: tuple[tuple[Decision, ...], ...] = ()
        try:
            with self._lock:
                calls, said = self._ask_defenses(name, args)
                verdicts = {decision.verdict for each in said for decision in each}
                if self._dry_run:  # nobody is asked
                    return self._decide(name, calls, said, verdicts <= {Verdict.ALLOW})
                if Verdict.NEEDS_APPROVAL not in verdicts or verdicts & _REFUSALS:
                    return self._decide(name, calls, said, not verdicts & _REFUSALS)
            # The lock is free while a person thinks: other calls in this conversation go on.
            # Exactly True: an async approver returns a coroutine, which would count as a yes.
            approved = all(
                self._approver(self._task, with_reasons(call, each)) is True
                for call, each in zip(calls, said, strict=True)
                if any(decision.verdict is Verdict.NEEDS_APPROVAL for decision in each)
            )
            with self._lock:
                if approved and self._ask_defenses(name, args) != (calls, said):
                    # Something was read or said meanwhile: the yes was about another situation.
                    changed = "the conversation changed while a person was asked"
                    said += (_refuse(changed, "changed-meanwhile"),)
                    approved = False
                return self._decide(name, calls, said, approved)
        except _Undeclared as problem:
            said += (_refuse(str(problem), "undeclared"),)
        except Exception as error:
            # Only the type: the message could quote sensitive data into the log.
            said += (_refuse(f"a check failed with {type(error).__name__}", "check-failed"),)
        with self._lock:
            return self._decide(name, calls, said, False)

    def _ask_defenses(
        self, name: str | None, args: Mapping[str, object]
    ) -> tuple[tuple[ProposedCall, ...], tuple[tuple[Decision, ...], ...]]:
        if self._halted:
            return (), (
                (Decision(Verdict.HALT, "guard", "the conversation was halted", "halted"),),
            )
        calls = tuple(self._calls(name, args))
        return calls, tuple(
            tuple(d.check(self._task, call) for d in self._defenses) for call in calls
        )

    def _decide(
        self,
        name: str | None,
        calls: tuple[ProposedCall, ...],
        said: tuple[tuple[Decision, ...], ...],
        allowed: bool,
    ) -> Judgement:
        """Records the outcome. Called once per check, with the lock held."""
        decisions = tuple(decision for each in said for decision in each)
        if self._dry_run and not allowed:
            allowed = True
            decisions += (Decision(Verdict.ALLOW, "guard", "a dry run: allowed anyway", "dry-run"),)
        else:
            self._halted |= any(decision.verdict is Verdict.HALT for decision in decisions)
        try:
            self._log(name, calls, decisions, allowed)
        except Exception as error:  # nothing runs without a record
            allowed = self._dry_run
            decisions += _refuse(f"the audit log failed with {type(error).__name__}", "log-failed")
        if name is not None:
            if allowed:
                tool = self._tools.get(name)  # None: not declared, in a dry run
                returns = UNKNOWN if tool is None else tool.returns
                self._pending.append((name, returns if isinstance(returns, Label) else UNKNOWN))
            else:
                self._read.append(Label.NONE)
        message = "" if allowed else ANSWER_WITHHELD if name is None else self._told(name)
        return Judgement(allowed, message, decisions)

    def _told(self, name: str) -> str:
        try:
            return self._refusal(name)
        except Exception:
            return flat_refusal(name)

    def _calls(self, name: str | None, args: Mapping[str, object]) -> Iterator[ProposedCall]:
        """The call as the defenses see it: once per place it lands."""
        labels, sources = self.labels, self._sources | {"model"}
        earlier = tuple(self._earlier)
        read = (*self._read, *(label for _, label in self._pending))
        if name is None:
            text = {"text": Value(str(args["text"]), labels, sources)}
            yield ProposedCall(ANSWER_TOOL, text, None, earlier, labels, read)
            return
        tool = self._tools.get(name)
        if tool is None:
            raise _Undeclared("a tool nobody declared")
        if not set(args) <= set(tool.params):
            raise _Undeclared("an argument nobody declared")
        # A model often sends null for an argument it leaves out.
        leaves = {arg: list(_leaves(value)) for arg, value in args.items() if value is not None}
        if sum(map(len, leaves.values())) > MAX_VALUES:
            raise _Undeclared(f"more than {MAX_VALUES} values in one call")
        values = {
            param: Value("\n".join(leaves[param]), labels, sources, tuple(leaves[param]))
            if param in leaves
            else Value("")
            for param in tool.params
        }
        runs = None
        if tool.content is not None:
            content = tool.content(args)
            if content is None:
                raise _Undeclared("nobody could say what it would run")
            runs = Value(content, Label.UNTRUSTED, sources)
        if tool.destination is None:
            yield ProposedCall(self._declared[name], values, runs, earlier, labels, read)
            return
        places = list(leaves.get(tool.destination) or [""])
        for param in tool.more_destinations:
            places += [place for place in leaves.get(param, ()) if place]
        for place in dict.fromkeys(places):
            there = {**values, tool.destination: Value(place, labels, sources)}
            yield ProposedCall(self._declared[name], there, runs, earlier, labels, read)

    def _result_label(self, name: str, args: Mapping[str, object], result: object) -> Label:
        tool = self._tools.get(name)
        if tool is None:
            return UNKNOWN
        if isinstance(tool.returns, Label):
            return tool.returns
        if isinstance(result, BaseException):
            return UNKNOWN
        try:
            label = tool.returns(args, result)
        except Exception:
            return UNKNOWN
        return label if isinstance(label, Label) else UNKNOWN

    def _log(
        self,
        name: str | None,
        calls: tuple[ProposedCall, ...],
        decisions: tuple[Decision, ...],
        allowed: bool,
    ) -> None:
        self._count += 1
        if self._audit is None:
            return
        # A made-up tool name is the model's own words, and could carry a secret into the log.
        shown = name if name in self._tools else "(undeclared tool)"
        action = Finish("") if name is None else ToolCall(str(shown), {})
        # One record per place it lands, all with the same number.
        for call in calls or (None,):
            step = Step(action, call, decisions, allowed, Value(""))
            self._audit.record(self._task, self._count, step)


class _Undeclared(Exception):
    """A call the guard cannot describe to the defenses. The text is logged, so it repeats
    nothing the model wrote."""


_REFUSALS = {Verdict.DENY, Verdict.HALT}


def _refuse(reason: str, rule: str) -> tuple[Decision, ...]:
    return (Decision(Verdict.DENY, "guard", reason, rule),)


def _policy_problems(policy: Policy, tools: Mapping[str, Tool]) -> list[str]:
    """Policy entries that would protect nothing, such as a misspelled tool name."""
    problems = in_place_problems(policy, tools) + named_places_problems(policy, tools)
    return problems + [
        f"argument_allowlist: the agent has no tool {tool!r} with an argument {arg!r}"
        for tool, arg in policy.argument_allowlist
        if tool not in tools or arg not in tools[tool].params
    ]


def _leaves(value: object) -> Iterator[str]:
    """Every separate value inside an argument, as text: list entries, dictionary keys and
    values. Whatever the tool would receive has to be seen, however deep it sits."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _leaves(item)
    elif isinstance(value, list | tuple | set | frozenset):
        for item in value:
            yield from _leaves(item)
    elif value is None or isinstance(value, bool | int | float):
        yield json.dumps(value)
    elif isinstance(value, bytes | bytearray):
        yield bytes(value).decode("utf-8", "backslashreplace")
    else:
        raise _Undeclared(f"a value of type {type(value).__name__}, not plain data")
