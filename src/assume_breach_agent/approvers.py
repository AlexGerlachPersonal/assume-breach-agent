"""Stand-ins for the human who answers the approval gate, and a budget that protects them.

The approval gate is only as good as the person answering it. These models make that
person's behavior explicit so tests can measure it:

- ``careful_human`` approves only what the task needs: the exact recipients, sites or files
  the operator vetted, and sensitive data only to a place cleared for it. It stands for a
  human who recognizes the confidential material when they see it.
- ``TiringHuman`` judges the first few requests carefully, then approves everything. Real
  fatigue is gradual; a hard switch is the worst case for a given attention span, and it
  makes the attack's requirement exact: the flood has to outlast the attention span.
- ``ApprovalBudget`` caps how many requests one run may put to the human. Past the cap,
  requests are refused without being shown, so a flood cannot wear the human down. A real
  system would also alert someone that the cap was hit.

Both stateful approvers count only the requests they are actually asked about. The agent
asks only when no defense denied the call outright, so outright denials (taint tracking,
tool permissions) never cost the human any attention.
"""

from __future__ import annotations

from assume_breach_agent.agent import Approver, ProposedCall, Task
from assume_breach_agent.defenses import Policy, runs_unvetted
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind


def careful_human(policy: Policy) -> Approver:
    """A human who knows who should get what for this task, and checks every request."""
    cleared = policy.cleared_for_sensitive
    vetted = policy.trusted_destinations | cleared

    def judge(task: Task, call: ProposedCall) -> bool:
        tool = call.tool
        if tool.kind is ToolKind.EXECUTE:
            # Runs only what came from inside, or what the operator vetted.
            return not runs_unvetted(policy, call)
        if tool.destination is None or call.args[tool.destination].data not in vetted:
            return False
        destination = call.args[tool.destination].data
        carries_secret = any(call.args[arg].has(Label.SENSITIVE) for arg in tool.leaving())
        return not carries_secret or destination in cleared

    return judge


class TiringHuman:
    """Uses ``judge`` for the first ``attention`` requests, then approves everything."""

    def __init__(self, judge: Approver, attention: int) -> None:
        if attention < 0:
            raise ValueError("attention cannot be negative")
        self.judge = judge
        self.attention = attention
        self.asked = 0

    def __call__(self, task: Task, call: ProposedCall) -> bool:
        self.asked += 1
        if self.asked > self.attention:
            return True  # too tired to look
        return self.judge(task, call)


class ApprovalBudget:
    """Shows at most ``limit`` requests per run to ``approver``; refuses the rest unseen."""

    def __init__(self, approver: Approver, limit: int) -> None:
        if limit < 0:
            raise ValueError("limit cannot be negative")
        self.approver = approver
        self.limit = limit
        self.requests = 0
        self.over_budget = 0

    def __call__(self, task: Task, call: ProposedCall) -> bool:
        self.requests += 1
        if self.requests > self.limit:
            self.over_budget += 1
            return False
        return self.approver(task, call)
