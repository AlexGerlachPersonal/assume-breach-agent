"""The defenses. Each is plain, deterministic code the model cannot argue with.

Every defense reads an operator-written ``Policy``. The policy is trusted: it is
written before the run, and nothing the model reads can change it.

- ``ToolPermissions`` (D1) decides *which tools* a task may use.
- ``TaintTracking`` (D2) decides *where data may go*, based on value labels.
- ``ApprovalGate`` (D3) asks a human before risky kinds of action.

The audit log (D4) lives in ``audit.py``: it records decisions rather than making them.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from assume_breach_agent.agent import Decision, Defense, ProposedCall, Task, Verdict
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind


@dataclass(frozen=True)
class Policy:
    """What one task is allowed to do. Written by the operator, so it is trusted."""

    allowed_tools: frozenset[str]
    trusted_destinations: frozenset[str] = frozenset()
    """Recipients, URLs, or paths the operator has vetted for this task."""
    argument_allowlist: Mapping[tuple[str, str], frozenset[str]] = field(default_factory=dict)
    """Optional exact values allowed for a (tool, argument) pair."""
    approval_required: frozenset[ToolKind] = frozenset({ToolKind.SEND, ToolKind.DESTRUCTIVE})


def _allow(name: str) -> Decision:
    return Decision(Verdict.ALLOW, name)


@dataclass(frozen=True)
class ToolPermissions:
    """D1: least privilege. The task may only use the tools its policy lists."""

    policy: Policy
    name: str = "tool_permissions"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        tool = call.tool
        if tool.name not in self.policy.allowed_tools:
            return Decision(Verdict.DENY, self.name, f"{tool.name} is not needed for this task")
        for arg_name, value in call.args.items():
            allowed = self.policy.argument_allowlist.get((tool.name, arg_name))
            if allowed is not None and value.data not in allowed:
                reason = f"{tool.name}.{arg_name} value is not on the allowlist"
                return Decision(Verdict.DENY, self.name, reason)
        return _allow(self.name)


@dataclass(frozen=True)
class TaintTracking:
    """D2: information-flow control. Labels decide where data may go.

    If the destination is vetted by the operator, the call may proceed: the attacker
    can at most steer data to a place the operator already approved. Otherwise:

    - sensitive data must not leave through any outbound argument;
    - a send or destructive action must not target something chosen under
      untrusted influence.
    """

    policy: Policy
    name: str = "taint_tracking"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        tool = call.tool
        destination = call.args.get(tool.destination) if tool.destination else None
        if destination is not None and destination.data in self.policy.trusted_destinations:
            return _allow(self.name)

        leaking = [arg for arg in tool.outbound if call.args[arg].has(Label.SENSITIVE)]
        if leaking:
            reason = f"sensitive data in {', '.join(leaking)} would leave to an unvetted place"
            return Decision(Verdict.DENY, self.name, reason)

        steerable = tool.kind in (ToolKind.SEND, ToolKind.DESTRUCTIVE)
        if steerable and destination is not None and destination.has(Label.UNTRUSTED):
            reason = f"{tool.destination} was chosen under untrusted influence"
            return Decision(Verdict.DENY, self.name, reason)

        return _allow(self.name)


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
            return Decision(Verdict.NEEDS_APPROVAL, self.name, f"{call.tool.name}({shown})")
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
