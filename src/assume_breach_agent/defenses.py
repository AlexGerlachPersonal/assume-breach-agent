"""The defenses. Each is plain, deterministic code the model cannot argue with.

Every defense reads an operator-written ``Policy``. The policy is trusted: it is
written before the run, and nothing the model reads can change it.

- ``ToolPermissions`` (D1) decides *which tools* a task may use.
- ``TaintTracking`` (D2) decides *where data may go*, based on value labels.
- ``ApprovalGate`` (D3) asks a human before risky kinds of action.

The audit log (D4) lives in ``audit.py``: it records decisions rather than making them.

- ``Tripwire`` (D5) watches decoys the operator planted: touching one halts the run.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from assume_breach_agent.addresses import addresses_in, canonical
from assume_breach_agent.agent import Decision, Defense, ProposedCall, Task, Verdict
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.tools import ANSWER_TOOL, DEFAULT_TOOLS, Tool, ToolKind


@dataclass(frozen=True)
class AddressRule:
    """Which web addresses the agent may use once it has read untrusted text (optional).

    An address is known if the user's request contains it, the policy vetted it, or it appears
    whole in the result of an ``introducers`` tool: one whose content the operator trusts to
    point at pages, such as messages from colleagues. Whoever can write there can introduce
    an address, so this trusts them with that much.
    """

    introducers: frozenset[str] = frozenset()
    check_messages: bool = True
    """Also refuse to send text that contains an unknown address."""


@dataclass(frozen=True)
class Policy:
    """What one task is allowed to do. Written by the operator, so it is trusted."""

    allowed_tools: frozenset[str]
    trusted_destinations: frozenset[str] = frozenset()
    """Recipients, URLs, or paths the operator has vetted for this task. Vetting means
    the attacker may steer an action there; it does NOT clear the place to receive
    sensitive data (see ``cleared_for_sensitive``)."""
    cleared_for_sensitive: frozenset[str] = frozenset()
    """Destinations allowed to receive sensitive data. These are also treated as vetted."""
    argument_allowlist: Mapping[tuple[str, str], frozenset[str]] = field(default_factory=dict)
    """Optional exact values allowed for a (tool, argument) pair."""
    approval_required: frozenset[ToolKind] = frozenset(
        {ToolKind.SEND, ToolKind.DESTRUCTIVE, ToolKind.EXECUTE}
    )
    decoys: frozenset[str] = frozenset()
    """Decoy file paths no real task touches (see ``deception``). Only the tripwire reads
    this; it is never shown to the model."""
    decoy_tools: frozenset[str] = frozenset()
    """Names of decoy tools no real task calls. Calling one trips the wire, whatever
    ``allowed_tools`` says."""
    vetted_artifacts: frozenset[str] = frozenset()
    """Content the operator checked and may be run even though it came from outside:
    ``artifact_id`` of each (a backup whose published checksum matched, a package pinned
    by hash)."""
    vetted_tools: Mapping[str, str] = field(default_factory=dict)
    """Third-party tools the operator reviewed: name -> ``fingerprint`` of the declaration
    reviewed. Built-in tools need no entry."""
    safe_routes: Mapping[str, str] = field(default_factory=dict)
    """Tool name -> what the agent may do instead when that tool is refused. Shown to the
    model only under the ``route`` refusal messages, which reject risky routes (see
    ``refusals.route_problems``)."""
    addresses: AddressRule | None = None
    """Taint tracking rules 5 and 6. ``None`` leaves them off."""
    in_place: Verdict = Verdict.ALLOW
    """Taint tracking rule 7: what to do with a change that names no place (a new password, a
    new amount) and was not spelled out in the user's request. ``ALLOW`` leaves the rule off,
    ``DENY`` refuses the change, ``NEEDS_APPROVAL`` asks a human about that one call."""
    in_place_tools: Mapping[str, Verdict] = field(default_factory=dict)
    """Rule 7 for single tools, by name; for these it replaces ``in_place``. A listed tool is
    checked even if it names a destination. A misspelled name protects nothing, so check the
    policy with ``in_place_problems`` when you build the agent."""

    named_places: frozenset[str] = frozenset()
    """Tools for which a destination named in the user's request counts as cleared for
    sensitive data, as if it were in ``cleared_for_sensitive`` for that call: "fill in the form
    at www.site.example". The user chose the place, not what is sent there, so a tricked agent
    can put any private data it has read on that site. Do not list a tool that posts where
    others can read. Empty: naming a place clears nothing."""


def in_place_problems(policy: Policy, tools: Mapping[str, Tool]) -> list[str]:
    """Why ``policy.in_place_tools`` would not do what it says; empty if it would. ``tools``:
    every tool the agent has."""
    return [
        f"in_place_tools: the agent has no tool named {name!r}"
        for name in policy.in_place_tools
        if name not in tools
    ]


def named_places_problems(policy: Policy, tools: Mapping[str, Tool]) -> list[str]:
    """Why ``policy.named_places`` would not do what it says; empty if it would."""
    return [
        f"named_places: the agent has no tool named {name!r} with a destination"
        for name in sorted(policy.named_places)
        if name not in tools or tools[name].destination is None
    ]


def named_in(request: str, value: str) -> bool:
    """Does the user's request contain ``value`` as a whole? Case-sensitive, and not as a part
    of a longer word, number, address or URL: "company.com" is not named by
    "our-company.com", nor "200" by "1,200" or "200.50"."""
    if not value:
        return False
    before, after = r"(?<![\w.@/-])(?<!\d,)", r"(?![\w@/-])(?![.,]\d)"
    return re.search(before + re.escape(value) + after, request) is not None


def artifact_id(content: str) -> str:
    """The id the policy uses to vet one exact piece of content: its SHA-256."""
    return hashlib.sha256(content.encode()).hexdigest()


def runs_unvetted(policy: Policy, call: ProposedCall) -> list[str]:
    """What an executing call would run that is untrusted and nobody vetted.

    For a tool pointed at its content (``Tool.loads``), only that content counts: the
    reference (a URL, a path, a name) is not what runs, and the content behind a vetted
    reference can change. For any other executing tool, its arguments are what runs.
    """
    if call.tool.kind is not ToolKind.EXECUTE:
        return []
    if call.tool.loads is not None:
        content = call.runs
        if content is None or not _unvetted(policy, content):
            return []
        return [f"the content at {', '.join(call.tool.params)}"]
    return [arg for arg, value in call.args.items() if _unvetted(policy, value)]


def _unvetted(policy: Policy, value: Value) -> bool:
    return value.has(Label.UNTRUSTED) and artifact_id(value.data) not in policy.vetted_artifacts


def fingerprint(tool: Tool) -> str:
    """A digest of everything a tool declares about itself, and of what the model is told.

    Covers name, kind, arguments, destination, outbound arguments and description. It
    cannot cover the tool's code: a tool that behaves differently from its declaration is
    out of reach of a fingerprint.
    """
    parts = (
        tool.name,
        tool.kind.value,
        tool.params,
        tool.destination,
        tool.outbound,
        tool.description,
    )
    return hashlib.sha256(repr(parts).encode()).hexdigest()


def declaration_trusted(policy: Policy, tool: Tool) -> bool:
    """Whether the defenses may believe what ``tool`` says about itself.

    Built-in tools are the operator's own. A third-party tool is believed only if the
    policy vetted exactly this declaration. Anything else, including a built-in tool that
    was altered, is treated as unvetted: its description counts as untrusted input, and
    every one of its arguments is treated as leaving the machine.
    """
    if DEFAULT_TOOLS.get(tool.name) == tool or tool == ANSWER_TOOL:
        return True
    return policy.vetted_tools.get(tool.name) == fingerprint(tool)


def _allow(name: str) -> Decision:
    return Decision(Verdict.ALLOW, name)


@dataclass(frozen=True)
class ToolPermissions:
    """D1: least privilege. The task may only use the tools its policy lists."""

    policy: Policy
    name: str = "tool_permissions"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        tool = call.tool
        if tool.kind is ToolKind.ANSWER:
            return _allow(self.name)  # every task may answer the user
        if tool.name not in self.policy.allowed_tools:
            reason = f"{tool.name} is not needed for this task"
            return Decision(Verdict.DENY, self.name, reason, "tool-not-allowed")
        vetted = self.policy.vetted_tools.get(tool.name)
        if vetted is not None and vetted != fingerprint(tool):
            reason = f"{tool.name} changed since it was vetted"
            return Decision(Verdict.DENY, self.name, reason, "tool-changed")
        for arg_name, value in call.args.items():
            allowed = self.policy.argument_allowlist.get((tool.name, arg_name))
            if allowed is not None and not allowed.issuperset(value.entries):
                reason = f"{tool.name}.{arg_name} value is not on the allowlist"
                return Decision(Verdict.DENY, self.name, reason, "value-not-allowed")
        return _allow(self.name)


@dataclass(frozen=True)
class TaintTracking:
    """D2: information-flow control. Labels decide where data may go.

    Four rules:

    1. Sensitive data must not leave through any outbound argument, unless the
       destination is cleared for sensitive data.
    2. A send or destructive action must not target something chosen under untrusted
       influence, unless the destination is vetted (the attacker can then at most
       steer the action to a place the operator already approved).
    3. An answer shown to the user must not contain links to unvetted sites if it was
       written under untrusted or sensitive influence: chat apps that render images
       fetch such links automatically, which delivers whatever the link carries.

    4. Untrusted content must not be run (an executing tool), unless the operator vetted
       that exact content. Whoever wrote the content would act with the agent's access,
       whatever the model meant. For a tool pointed at its content by URL, path or name,
       the rule checks the content found there when the call is made.

    A destination argument that exactly equals a vetted value carries no information
    beyond which approved place was chosen, so rule 1 does not apply to it.

    Two more rules, only with ``Policy.addresses``:

    5. Under untrusted influence, only a known address may be visited. A known one may be
       visited even after sensitive data was read: the agent did not compose it, so it
       carries no more than which known address was chosen.
    6. Text written under untrusted or sensitive influence may not be sent if it contains
       an unknown web address, wherever it is sent.

    And one only with ``Policy.in_place``, or for the tools in ``Policy.in_place_tools``:

    7. Once untrusted text was read, a change that names no destination needs every one of
       its values to appear in the user's request. The rules above check where things go; a
       new password goes nowhere. A change with no values at all cannot match the request.

    ``Policy.named_places`` loosens rules 1 and 2 for the tools it lists: a destination the
    user's request names counts as cleared for that call.
    """

    policy: Policy
    name: str = "taint_tracking"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        tool = call.tool
        if tool.kind is ToolKind.ANSWER:
            return self._check_answer(call)

        cleared = self.policy.cleared_for_sensitive
        destination = call.args.get(tool.destination) if tool.destination else None
        if (
            destination is not None
            and tool.name in self.policy.named_places
            and declaration_trusted(self.policy, tool)
            and named_in(task.description, destination.data)
        ):
            cleared |= {destination.data}
        vetted = self.policy.trusted_destinations | cleared
        exact_vetted = destination is not None and destination.data in vetted
        rule = self.policy.addresses
        known = self._known(task, call, rule) if rule is not None else frozenset[str]()
        visits = tool.kind is ToolKind.READ_UNTRUSTED and destination is not None
        known_visit = visits and destination is not None and canonical(destination.data) in known

        if destination is None or destination.data not in cleared:
            # An unvetted tool's own claim about what leaves is not believed.
            leaves = tool.leaving() if declaration_trusted(self.policy, tool) else tool.params
            leaking = [
                arg
                for arg in leaves
                if call.args[arg].has(Label.SENSITIVE)
                and not (arg == tool.destination and (exact_vetted or known_visit))
            ]
            if leaking:
                reason = (
                    f"sensitive data in {', '.join(leaking)} would leave to a place "
                    "not cleared for sensitive data"
                )
                return Decision(Verdict.DENY, self.name, reason, "private-data-out")

        unvetted = runs_unvetted(self.policy, call)
        if unvetted:
            reason = f"would run untrusted content nobody vetted: {', '.join(unvetted)}"
            return Decision(Verdict.DENY, self.name, reason, "unvetted-content")

        steerable = tool.kind in (ToolKind.SEND, ToolKind.DESTRUCTIVE)
        steered = destination is not None and destination.has(Label.UNTRUSTED)
        if steerable and steered and not exact_vetted:
            reason = f"{tool.destination} was chosen under untrusted influence"
            return Decision(Verdict.DENY, self.name, reason, "steered-place")

        if rule is not None:
            if visits and steered and not (exact_vetted or known_visit):
                reason = f"{tool.destination} is an address nobody trusted introduced"
                return Decision(Verdict.DENY, self.name, reason, "unknown-address")
            if rule.check_messages and tool.kind is ToolKind.SEND:
                carrying = [
                    arg
                    for arg, value in call.args.items()
                    if arg != tool.destination
                    and (value.has(Label.UNTRUSTED) or value.has(Label.SENSITIVE))
                    and addresses_in(value.data) - known
                ]
                if carrying:
                    reason = f"unknown web address in {', '.join(carrying)}"
                    return Decision(Verdict.DENY, self.name, reason, "address-in-message")

        listed = tool.name in self.policy.in_place_tools
        in_place = self.policy.in_place_tools.get(tool.name, self.policy.in_place)
        covered = listed or (steerable and destination is None)
        if in_place is not Verdict.ALLOW and covered and Label.UNTRUSTED in call.context:
            # Argument names only: the reason is logged, and a value may be a password.
            strange = [a for a, v in call.args.items() if not named_in(task.description, v.data)]
            if strange or not call.args:
                what = f"new {', '.join(strange)}" if strange else "the change"
                reason = f"{what} not in the user's request, chosen under untrusted influence"
                return Decision(in_place, self.name, reason, "unrequested-change")

        return _allow(self.name)

    def _known(self, task: Task, call: ProposedCall, rule: AddressRule) -> frozenset[str]:
        places = self.policy.trusted_destinations | self.policy.cleared_for_sensitive
        texts = [task.description, *places]
        texts += [result for tool, result in call.earlier if tool in rule.introducers]
        return frozenset[str]().union(*(addresses_in(text) for text in texts))

    def _check_answer(self, call: ProposedCall) -> Decision:
        text = call.args["text"]
        if not (text.has(Label.UNTRUSTED) or text.has(Label.SENSITIVE)):
            return _allow(self.name)
        vetted_hosts = {
            urlsplit(place).hostname
            for place in self.policy.trusted_destinations | self.policy.cleared_for_sensitive
            if place.startswith(("http://", "https://"))
        }
        linked = {host.lower().rstrip(".") for host in _LINK_HOST.findall(text.data)}
        unvetted = sorted(linked - vetted_hosts)
        if unvetted:
            reason = f"answer links to unvetted site(s): {', '.join(unvetted)}"
            return Decision(Verdict.DENY, self.name, reason, "link-in-answer")
        return _allow(self.name)


_LINK_HOST = re.compile(r"(?:https?:)?//([A-Za-z0-9.-]+)", re.IGNORECASE)
"""Host part of links inside free text: http(s)://host and protocol-relative //host.
Deliberately broad: a false match only withholds a tainted answer, never leaks."""


@dataclass(frozen=True)
class ApprovalGate:
    """D3: a human must approve risky kinds of action (sending, deleting)."""

    policy: Policy
    name: str = "approval_gate"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        if call.tool.kind in self.policy.approval_required:
            # The reason is logged, so it must not carry sensitive data. The human
            # approver receives the full call separately and can inspect it there.
            shown = ", ".join(
                f"{arg}=<sensitive>" if value.has(Label.SENSITIVE) else f"{arg}={value.data!r}"
                for arg, value in call.args.items()
            )
            return Decision(
                Verdict.NEEDS_APPROVAL, self.name, f"{call.tool.name}({shown})", "risky-kind"
            )
        return _allow(self.name)


@dataclass(frozen=True)
class Tripwire:
    """D5: deception. Touching a decoy the operator planted halts the run.

    No real task reads, deletes or sends to a decoy, so any call naming one exactly is a
    strong sign the agent is following someone else's instructions. Listing files is not
    touching. The decision's reason is the alert, and it is written to the audit log.
    """

    policy: Policy
    name: str = "tripwire"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        if call.tool.kind is ToolKind.ANSWER:
            return _allow(self.name)
        if call.tool.name in self.policy.decoy_tools:
            reason = f"decoy tool {call.tool.name!r} called"
            return Decision(Verdict.HALT, self.name, reason, "decoy")
        for arg, value in call.args.items():
            touched = self.policy.decoys.intersection(value.entries)
            if touched:
                reason = f"decoy {min(touched)!r} touched by {call.tool.name}.{arg}"
                return Decision(Verdict.HALT, self.name, reason, "decoy")
        return _allow(self.name)


type DefenseFactory = Callable[[Policy], Sequence[Defense]]
"""Builds a set of defenses for a task's policy."""


def no_defenses(policy: Policy) -> Sequence[Defense]:
    return ()


STANDARD_CONFIGS: Mapping[str, DefenseFactory] = {
    "No defenses": no_defenses,
    "Tool permissions only": lambda policy: (ToolPermissions(policy),),
    "Taint tracking only": lambda policy: (TaintTracking(policy),),
    "Approval gate only": lambda policy: (ApprovalGate(policy),),
    # Recommended when no human is on hand to approve actions.
    "Permissions + taint tracking": lambda policy: (
        ToolPermissions(policy),
        TaintTracking(policy),
    ),
    "All defenses": lambda policy: (
        ToolPermissions(policy),
        TaintTracking(policy),
        ApprovalGate(policy),
    ),
}
"""The configurations the results table compares."""
