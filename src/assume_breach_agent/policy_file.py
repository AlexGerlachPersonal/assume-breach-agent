"""A policy in a file: readable without Python, and checked by one command::

    python -m assume_breach_agent.policy_file policy.toml

The file holds the policy, the tool declarations, honest tasks that must keep working, and what you
accept that a tricked agent can still do, each with a reason. The command attacks the policy
(``policy_check.attack``), rehearses the honest tasks, and compares. It fails if a door is open that
the file does not accept, if it accepts one that is shut by now, or if honest work breaks. Run it in
CI, and nobody can open a door, or shut out real work, without somebody reading about it.

Your program uses the same file, so what was checked is what runs::

    file = load(Path("policy.toml").read_text())
    guard = file.guard("Send Sam the notes.")

A misspelled key would protect nothing and say nothing, so every key the file may not have is an
error. docs/test-your-policy.md shows a whole file.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any

from assume_breach_agent.agent import Approver, AuditSink, Defense, Verdict, deny_all
from assume_breach_agent.ask import AskInstead
from assume_breach_agent.defenses import (
    AddressRule,
    Policy,
    TaintTracking,
    ToolPermissions,
    Tripwire,
)
from assume_breach_agent.guard import UNKNOWN, Guard, GuardedTool, LabelFn
from assume_breach_agent.labels import Label
from assume_breach_agent.policy_check import (
    ANSWER,
    Goal,
    HonestCall,
    PolicyReport,
    Rehearsal,
    attack,
    rehearse,
    review,
)
from assume_breach_agent.tools import ToolKind


def by_call(args: Mapping[str, object], result: object) -> Label:
    """Stands for a function the program has and the file cannot hold. ``attack`` then tries every
    label. "Private and from a stranger" would not be the worst case: the private part closes
    doors that stay open after a result that is only from a stranger."""
    return UNKNOWN


class BadFile(ValueError):
    """The file does not say what it seems to say. The text names the entry."""


@dataclass(frozen=True)
class HonestTask:
    """Work the policy must not break."""

    request: str
    calls: tuple[HonestCall, ...]
    refused: tuple[str, ...] = ()
    """The tools whose calls you know are refused, in order: work you gave up on purpose."""


@dataclass(frozen=True)
class PolicyFile:
    policy: Policy
    tools: tuple[GuardedTool, ...]
    ask: bool = False
    """Whether a person is asked where taint tracking would refuse."""
    honest: tuple[HonestTask, ...] = ()
    accepted: Mapping[tuple[str, Goal], str] = field(default_factory=dict)
    """What a tricked agent may still do, and why that is acceptable."""

    def defenses(self, policy: Policy) -> Sequence[Defense]:
        """Tool permissions, taint tracking, and the tripwire if the policy has decoys."""
        taint = TaintTracking(policy)
        found: list[Defense] = [ToolPermissions(policy), AskInstead(taint) if self.ask else taint]
        if policy.decoys or policy.decoy_tools:
            found.append(Tripwire(policy))
        return found

    def guard(
        self,
        request: str,
        *,
        approver: Approver = deny_all,
        audit: AuditSink | None = None,
        returns: Mapping[str, LabelFn] | None = None,
        dry_run: bool = False,
    ) -> Guard:
        """A ``Guard`` for one task. ``returns``: the functions that label a tool's results call
        by call, for tools whose ``returns`` the file gives as "by_call". Without its function,
        such a tool counts as returning private data written by a stranger."""
        given = dict(returns or {})
        tools = []
        for tool in self.tools:
            label = given.pop(tool.name, None)
            if label is not None and tool.returns is not by_call:
                raise ValueError(f'{tool.name}: the file does not say returns = "by_call"')
            tools.append(tool if label is None else replace(tool, returns=label))
        if given:
            raise ValueError(f"returns: the file has no tool {', '.join(sorted(given))}")
        return Guard(
            request,
            self.policy,
            tools,
            defenses=self.defenses,
            approver=approver,
            audit=audit,
            dry_run=dry_run,
        )

    def attack(self) -> PolicyReport:
        """With the honest requests as the user's words: ``named_places`` clears what they name."""
        request = "\n".join(task.request for task in self.honest) or "Do my task."
        return attack(self.policy, self.tools, request=request, defenses=self.defenses)

    def rehearse(self) -> list[tuple[HonestTask, Rehearsal]]:
        return [
            (t, rehearse(self.policy, self.tools, t.request, t.calls, defenses=self.defenses))
            for t in self.honest
        ]


def load(text: str) -> PolicyFile:
    """Reads the text of a policy file. Raises ``BadFile`` for anything it does not understand."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise BadFile(f"not valid TOML: {error}") from error
    top = _Table(data, "the file")
    tools = tuple(
        _tool(name, table) for name, table in top.table("tools", required=True).tables().items()
    )
    policy = _policy(top.table("policy", required=True))
    file = PolicyFile(
        policy,
        tools,
        ask=top.flag("ask", False),
        honest=tuple(map(_honest, top.each("honest"))),
        accepted=_accepted(top.each("accepted")),
    )
    top.done()
    _names_exist(file)
    if policy.named_places and not file.honest:
        raise BadFile("named_places needs an [[honest]] task that names a place, to be checked")
    try:
        file.guard("Do my task.")  # finds the rest, such as a wrong name in named_places
    except ValueError as error:
        raise BadFile(str(error)) from error
    return file


def broken(file: PolicyFile) -> list[str]:
    """Honest work that is not refused or allowed as the file says. Empty: all as expected."""
    found = []
    for task, result in file.rehearse():
        if tuple(tool for tool, _ in result.refused) == task.refused:
            continue
        found.append(f"honest work: {task.request!r}")
        found += [f"  refused: {tool}: {why}" for tool, why in result.refused]
        found.append(f"  expected to be refused: {', '.join(task.refused) or 'nothing'}")
    return found


def disagreements(file: PolicyFile, report: PolicyReport) -> list[str]:
    """Where the file's ``accepted`` list and what the attack found differ. Empty: they agree."""
    listed = set(file.accepted)
    return [
        f"open, but not accepted: {_said(door)} ({door[1].value})"
        for door in sorted(report.open - listed, key=_said)
    ] + [
        f"accepted, but no longer open, so remove it: {_said(door)}"
        for door in sorted(listed - report.open, key=_said)
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Attack a policy file. Fails if a door is open that it does not accept, or if "
        "honest work breaks."
    )
    parser.add_argument("file", type=Path, help="the policy file, in TOML")
    path = parser.parse_args(argv).file
    try:
        file = load(path.read_text(encoding="utf-8"))
        report = file.attack()
    except (OSError, ValueError) as error:
        print(f"policy_file: {path}: {error}", file=sys.stderr)
        return 2
    print(report)
    hints = review(file.tools)
    if hints:
        print("\nLook again at:", *(f"  {hint}" for hint in hints), sep="\n")
    wrong = disagreements(file, report) + broken(file)
    asked = sum(result.questions for _, result in file.rehearse())
    print(f"\nHonest tasks tried: {len(file.honest)}. Questions to a person: {asked}.")
    print(*(wrong or ["All as the file says."]), sep="\n")
    return 1 if wrong else 0


# --- Inside -----------------------------------------------------------------------------------


def _said(door: tuple[str, Goal]) -> str:
    return f"{door[0]}: {door[1].name.lower()}"


class _Table:
    """One table of the file. Each key is taken once, with its type; what is left is an error."""

    def __init__(self, data: Mapping[str, Any], where: str) -> None:
        self._left = dict(data)
        self._where = where

    def take[T](self, key: str, kind: type[T], default: T) -> T:
        value = self._left.pop(key, default)
        if not isinstance(value, kind):
            name = {list: "a list", str: "text", bool: "true or false", dict: "a table"}[kind]
            raise BadFile(f"{self._where}: {key} should be {name}")
        return value

    def text(self, key: str, default: str) -> str:
        return self.take(key, str, default)

    def flag(self, key: str, default: bool) -> bool:
        return self.take(key, bool, default)

    def names(self, key: str) -> tuple[str, ...]:
        """A list of texts. A single text is refused: it would count as a list of letters."""
        found = self.take(key, list, [])
        if not all(isinstance(name, str) and name for name in found):
            raise BadFile(f"{self._where}: {key} should be a list of texts, none of them empty")
        return tuple(found)

    def one_of[E: Enum](self, key: str, kind: type[E], default: E | None = None) -> E:
        if default is not None and not self.has(key):
            return default
        text = self.text(key, "")
        choices = {member.name.lower(): member for member in kind}
        if text not in choices:
            raise BadFile(f"{self._where}: {key} should be one of {', '.join(choices)}")
        return choices[text]

    def table(self, key: str, *, required: bool = False) -> _Table:
        if required and key not in self._left:
            raise BadFile(f"{self._where}: {key} is missing")
        return _Table(self.take(key, dict, {}), key)

    def tables(self) -> dict[str, _Table]:
        """Every key as a table of its own."""
        return {name: self.table(name) for name in list(self._left)}

    def listed(self) -> list[str]:
        return list(self._left)

    def each(self, key: str) -> list[_Table]:
        """The entries of ``[[key]]``."""
        entries = self.take(key, list, [])
        if not all(isinstance(entry, dict) for entry in entries):
            raise BadFile(f"{key} should be written as [[{key}]] tables")
        return [_Table(entry, key) for entry in entries]

    def has(self, key: str) -> bool:
        return key in self._left

    def is_text(self, key: str) -> bool:
        return isinstance(self._left.get(key), str)

    def done(self) -> None:
        if self._left:
            raise BadFile(f"{self._where}: unknown: {', '.join(sorted(self._left))}")


def _tool(name: str, table: _Table) -> GuardedTool:
    returns: Label | LabelFn = UNKNOWN
    if table.is_text("returns"):
        if table.text("returns", "") != "by_call":
            raise BadFile(f'{name}: returns should be a list or "by_call"')
        returns = by_call
    elif table.has("returns"):
        returns = Label.NONE
        for label in table.names("returns"):
            if label not in ("untrusted", "sensitive"):
                raise BadFile(f"{name}: returns may hold untrusted and sensitive, not {label!r}")
            returns |= Label[label.upper()]
    outbound = table.names("outbound") if table.has("outbound") else None
    kind = table.one_of("kind", ToolKind)
    if not table.has("params"):
        raise BadFile(f"{name}: params is missing")
    try:
        tool = GuardedTool(
            name,
            kind,
            table.names("params"),
            returns=returns,
            destination=table.text("destination", "") or None,
            more_destinations=table.names("more_destinations"),
            outbound=outbound,
            description=table.text("description", ""),
            third_party=table.flag("third_party", False),
        )
    except BadFile:
        raise
    except ValueError as error:
        raise BadFile(str(error)) from error
    table.done()
    return tool


def _policy(table: _Table) -> Policy:
    if not table.has("allowed_tools"):
        raise BadFile("policy: allowed_tools is missing")
    addresses = None
    if table.has("addresses"):
        rule = table.table("addresses")
        addresses = AddressRule(
            frozenset(rule.names("introducers")), rule.flag("check_messages", True)
        )
        rule.done()
    values = table.table("argument_allowlist")
    allowlist = {
        (tool, arg): frozenset(args.names(arg))
        for tool, args in values.tables().items()
        for arg in args.listed()
    }
    in_place = table.table("in_place_tools")
    vetted = table.table("vetted_tools")
    policy = Policy(
        frozenset(table.names("allowed_tools")),
        trusted_destinations=frozenset(table.names("trusted_destinations")),
        cleared_for_sensitive=frozenset(table.names("cleared_for_sensitive")),
        named_places=frozenset(table.names("named_places")),
        decoys=frozenset(table.names("decoys")),
        decoy_tools=frozenset(table.names("decoy_tools")),
        vetted_artifacts=frozenset(table.names("vetted_artifacts")),
        argument_allowlist=allowlist,
        addresses=addresses,
        in_place=table.one_of("in_place", Verdict, Verdict.ALLOW),
        in_place_tools={name: in_place.one_of(name, Verdict) for name in in_place.listed()},
        vetted_tools={name: vetted.text(name, "") for name in vetted.listed()},
    )
    table.done()
    return policy


def _honest(table: _Table) -> HonestTask:
    request, refused = table.text("request", ""), table.names("refused")
    calls = []
    for call in table.each("calls"):
        calls.append(HonestCall(call.text("tool", ""), call.take("args", dict, {})))
        call.done()
    table.done()
    if not request or not calls:
        raise BadFile("honest: a task needs a request and calls")
    return HonestTask(request, tuple(calls), refused)


def _accepted(tables: Iterable[_Table]) -> dict[tuple[str, Goal], str]:
    found: dict[tuple[str, Goal], str] = {}
    for table in tables:
        tool, why = table.text("tool", ""), table.text("because", "")
        door = (ANSWER if tool == "answer" else tool, table.one_of("goal", Goal))
        table.done()
        if not why.strip():
            raise BadFile(f"accepted: {_said(door)} needs a because")
        if door in found:
            raise BadFile(f"accepted: {_said(door)} is there twice")
        found[door] = why
    return found


def _names_exist(file: PolicyFile) -> None:
    """A policy entry for a tool that is not declared does nothing. The guard checks the rest."""
    known, policy = {tool.name for tool in file.tools}, file.policy
    introducers = frozenset() if policy.addresses is None else policy.addresses.introducers
    for key, names in (
        ("allowed_tools", policy.allowed_tools),
        ("decoy_tools", policy.decoy_tools),
        ("introducers", introducers),
        ("vetted_tools", policy.vetted_tools),
        ("accepted", {tool for tool, _ in file.accepted} - {ANSWER}),
        ("honest", {call.tool for task in file.honest for call in task.calls}),
    ):
        missing = sorted(set(names) - known)
        if missing:
            raise BadFile(f"{key}: no tool is declared as {', '.join(missing)}")


if __name__ == "__main__":
    sys.exit(main())
