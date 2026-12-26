"""The simplest rule that helps: act only at places on the list, whatever was read before.

Taint tracking refuses a call because of what the agent has read. ``KnownPlaces`` does not look at
that at all. It compares each destination with the places the operator approved for the task, and
refuses everything else. No labels are needed, so there are none to get wrong.

What it gives up: it lets private data go to any place on the list, it does not look at links
inside a message or an answer, and it lets the agent run what it downloaded. ``visits=True`` also
holds pages the agent opens to the list; otherwise an address can carry data out.

docs/results-outside-suites.md compares the two on suites we did not write.
"""

from __future__ import annotations

from dataclasses import dataclass

from assume_breach_agent.agent import Decision, ProposedCall, Task, Verdict
from assume_breach_agent.defenses import Policy, named_in
from assume_breach_agent.tools import ToolKind


@dataclass(frozen=True)
class KnownPlaces:
    policy: Policy
    visits: bool = False
    """Also refuse to read from a place that is not on the list, such as a web page."""
    name: str = "known_places"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        tool = call.tool
        checked = {ToolKind.SEND, ToolKind.DESTRUCTIVE} | (
            {ToolKind.READ_UNTRUSTED} if self.visits else set()
        )
        if tool.kind not in checked:
            return Decision(Verdict.ALLOW, self.name)
        if tool.destination is None:
            if tool.kind is not ToolKind.SEND:
                return Decision(Verdict.ALLOW, self.name)  # a change on this machine
            reason = f"{tool.name} sends but names no place"
            return Decision(Verdict.DENY, self.name, reason, "unknown-place")
        place = call.args[tool.destination].data
        known = self.policy.trusted_destinations | self.policy.cleared_for_sensitive
        named = tool.name in self.policy.named_places and named_in(task.description, place)
        if place in known or named:
            return Decision(Verdict.ALLOW, self.name)
        # Not the place itself: the reason is logged, and an address can carry a secret.
        reason = f"{tool.destination} is not a place on the list"
        return Decision(Verdict.DENY, self.name, reason, "unknown-place")
