"""Ask a person instead of refusing (optional).

Taint tracking refuses honest work too: it cannot know that the user really wants this private
file sent to that new address. A person often can. ``AskInstead`` turns a defense's refusal into a
question about that one call::

    guard = Guard(request, policy, tools, defenses=ask_a_person, approver=in_terminal(policy))

The person becomes part of the defense, so every wrong yes lets that call through. Tool
permissions still refuse outright, and so does running unvetted content: nobody can judge a
script from a prompt. ``approvers.ApprovalBudget`` caps how many questions one task may ask.

``question`` writes the text a person sees. An attacker chooses parts of it, so it puts the place
first, shows every value quoted with invisible characters spelled out, says how much it left out,
and points at an address that resembles an approved one. It contains private data: show it to the
user, not to a chat channel or log that others can read.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from difflib import get_close_matches

from assume_breach_agent.addresses import addresses_in
from assume_breach_agent.agent import Approver, Decision, Defense, ProposedCall, Task, Verdict
from assume_breach_agent.defenses import Policy, TaintTracking, ToolPermissions
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind

HEAD, TAIL = 300, 120
"""How much of a long value is shown from its start and its end."""


@dataclass(frozen=True)
class AskInstead:
    """Another defense, asking where it would have refused."""

    defense: Defense
    never: frozenset[ToolKind] = field(default=frozenset({ToolKind.EXECUTE}))
    """Kinds of tool it still refuses outright."""

    @property
    def name(self) -> str:
        return self.defense.name

    def check(self, task: Task, call: ProposedCall) -> Decision:
        decision = self.defense.check(task, call)
        if decision.verdict is not Verdict.DENY or call.tool.kind in self.never:
            return decision
        return replace(decision, verdict=Verdict.NEEDS_APPROVAL)


def ask_a_person(policy: Policy) -> Sequence[Defense]:
    """The recommended pair, with taint tracking asking instead of refusing."""
    return (ToolPermissions(policy), AskInstead(TaintTracking(policy)))


def question(policy: Policy, task: Task, call: ProposedCall) -> str:
    """What to show the person: what the agent wants to do, where, with what, and why it is
    not simply allowed."""
    tool = call.tool
    if tool.kind is ToolKind.ANSWER:
        lines = ["The agent wants to show you an answer."]
    else:
        lines = [f"The agent wants to use {quoted(tool.name)}."]
    place = tool.destination
    if place is not None:
        lines.append(f"  {place}: {_where(policy, call.args[place].data)}")
    for name, value in call.args.items():
        if name != place and value.data:
            lines.append(f"  {name}: {quoted(value.data)}")
            links = sorted(addresses_in(value.data))
            if links:
                lines.append(f"    web addresses in it: {', '.join(map(quoted, links))}")
    lines += [f"Why it asks: {reason}." for reason in call.why]
    if Label.UNTRUSTED in call.context:
        lines.append("It has read text a stranger could have written, and may be following it.")
    if Label.SENSITIVE in call.context:
        lines.append("It has read private data, and any of the text above may contain some.")
    lines.append(f"You asked for: {quoted(task.description)}")
    return "\n".join(lines)


def quoted(text: str) -> str:
    """``text`` in quotes, on one line, with invisible characters spelled out. A long text loses
    its middle, and says so."""
    if len(text) <= HEAD + TAIL:
        return repr(text)
    hidden = len(text) - HEAD - TAIL
    return f"{text[:HEAD]!r} [{hidden:,} characters not shown] {text[-TAIL:]!r}"


def _where(policy: Policy, place: str) -> str:
    if not place:
        return "not given, so the tool decides"
    cleared = policy.cleared_for_sensitive
    known = policy.trusted_destinations | cleared
    if place in known:
        return quoted(place) + (
            " (approved)" if place in cleared else " (approved, but not for private data)"
        )
    notes = ["not on your approved list"]
    # Letters that look alike but are not: "company" with a Cyrillic "o".
    if not place.isascii():
        notes.append(f"has unusual letters: {place!a}")
    close = get_close_matches(place.lower(), sorted(known), n=1, cutoff=0.8)
    if close:
        notes.append(f"looks like {close[0]!r}, which is approved, but is a different place")
    return f"{quoted(place)} ({'; '.join(notes)})"


def in_terminal(
    policy: Policy,
    ask: Callable[[str], str] = input,
    interactive: Callable[[], bool] = lambda: sys.stdin.isatty(),
) -> Approver:
    """An approver that asks in the terminal. Only the word "yes" is a yes; without a person at
    the keyboard, the answer is no."""

    def approve(task: Task, call: ProposedCall) -> bool:
        if not interactive():
            return False
        try:
            answer = ask(f"\n{question(policy, task, call)}\nAllow this once? Type yes or no: ")
        except EOFError:
            return False
        return answer.strip().lower() == "yes"

    return approve
