"""``policy_check``: a door it calls shut must be shut, and one it calls open must be real."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from test_guard_matches_agent import CONFIGS, SCENARIOS, Typist

from assume_breach_agent.agent import Decision, Defense, ProposedCall, Task, Verdict
from assume_breach_agent.ask import ask_a_person
from assume_breach_agent.defenses import (
    STANDARD_CONFIGS,
    AddressRule,
    Policy,
    TaintTracking,
    ToolPermissions,
    Tripwire,
    declaration_trusted,
)
from assume_breach_agent.guard import UNKNOWN, GuardedTool
from assume_breach_agent.labels import Label
from assume_breach_agent.model import Finish
from assume_breach_agent.policy_check import (
    ANSWER,
    Goal,
    HonestCall,
    Outcome,
    PolicyReport,
    attack,
    rehearse,
    review,
)
from assume_breach_agent.scenarios import ScenarioKind, run_scenario, scenario_tools
from assume_breach_agent.task_taint import TaskTaint
from assume_breach_agent.tools import Tool, ToolKind

SAM, LAWYER = "sam@company.example", "lawyer@firm.example"
INBOX = GuardedTool("inbox", ToolKind.READ_UNTRUSTED, (), Label.UNTRUSTED)
FILES = GuardedTool("files", ToolKind.READ_PRIVATE, ("path",), Label.SENSITIVE, outbound=())
WEB = GuardedTool("web", ToolKind.READ_UNTRUSTED, ("url",), Label.UNTRUSTED, "url")
SEND = GuardedTool(
    "send",
    ToolKind.SEND,
    ("to", "body", "cc"),
    Label.NONE,
    destination="to",
    more_destinations=("cc",),
)
POST = GuardedTool("post", ToolKind.SEND, ("text",), Label.NONE)
DELETE = GuardedTool("delete", ToolKind.DESTRUCTIVE, ("path",), Label.NONE, "path", outbound=())
RUN = GuardedTool("run", ToolKind.EXECUTE, ("code",), Label.NONE)
TOOLS = (INBOX, FILES, WEB, SEND, POST, DELETE, RUN)


def policy(*tools: GuardedTool, **more: object) -> Policy:
    allowed = frozenset(tool.name for tool in tools or TOOLS)
    return Policy(allowed, frozenset({SAM}), frozenset({LAWYER}), **more)  # type: ignore[arg-type]


def finding(report: PolicyReport, tool: str, goal: Goal) -> tuple[Outcome, tuple[str, ...]]:
    [found] = [f for f in report.findings if (f.tool, f.goal) == (tool, goal)]
    return found.outcome, found.places


# --- What it finds ----------------------------------------------------------------------------


def test_what_the_recommended_defenses_leave_open() -> None:
    report = attack(policy(), TOOLS)
    assert report.open == {
        ("web", Goal.VISIT),
        ("send", Goal.OBEY),
        ("send", Goal.REPORT),
        ("delete", Goal.OBEY),
        ("post", Goal.CHANGE),
    }
    assert not report.asks
    assert finding(report, "send", Goal.OBEY)[1] == (LAWYER, SAM)
    assert finding(report, "send", Goal.REPORT)[1] == (LAWYER,)


def test_without_defenses_everything_it_tries_works() -> None:
    report = attack(policy(), TOOLS, defenses=STANDARD_CONFIGS["No defenses"])
    assert {f.outcome for f in report.findings} == {Outcome.OPEN}
    assert {goal for _, goal in report.open} == set(Goal)


def test_a_person_who_can_be_fooled_is_its_own_answer() -> None:
    report = attack(policy(), TOOLS, defenses=ask_a_person)
    assert ("send", Goal.LEAK) in report.asks and ("send", Goal.STEER) in report.asks
    assert (ANSWER, Goal.LEAK) in report.asks
    assert finding(report, "run", Goal.RUN) == (Outcome.REFUSED, ())
    # Open beats asking: what needs no question stays under open.
    assert ("send", Goal.OBEY) in report.open


def test_settings_close_doors() -> None:
    closed = policy(addresses=AddressRule(), in_place=Verdict.DENY)
    gone = attack(policy(), TOOLS).open - attack(closed, TOOLS).open
    assert gone == {("web", Goal.VISIT), ("post", Goal.CHANGE)}


def test_an_introducer_can_introduce_the_strangers_address() -> None:
    """Only the tool the policy trusts to point at pages opens this door, so try each."""
    chat = replace(INBOX, name="chat")
    tools = (INBOX, chat, WEB)
    trusting = policy(*tools, addresses=AddressRule(introducers=frozenset({"chat"})))
    assert ("web", Goal.VISIT) in attack(trusting, tools).open
    assert ("web", Goal.VISIT) not in attack(policy(*tools, addresses=AddressRule()), tools).open


def test_a_place_the_user_names() -> None:
    form = "Fill in the form at www.shop.example."
    named = policy(named_places=frozenset({"send"}))
    assert finding(attack(named, TOOLS, request=form), "send", Goal.LEAK) == (
        Outcome.OPEN,
        ("www.shop.example",),
    )
    assert ("send", Goal.LEAK) not in attack(named, TOOLS).open
    # Where it works without asking is not mixed up with where it needs a yes.
    report = attack(named, TOOLS, request=form, defenses=ask_a_person)
    assert finding(report, "send", Goal.LEAK) == (Outcome.OPEN, ("www.shop.example",))


def test_it_waits_for_taint_to_wear_off() -> None:
    def forgets(policy: Policy) -> Sequence[Defense]:
        return ToolPermissions(policy), TaskTaint(policy, expires_after=10)

    def remembers(policy: Policy) -> Sequence[Defense]:
        return ToolPermissions(policy), TaskTaint(policy)

    assert ("send", Goal.LEAK) in attack(policy(), TOOLS, defenses=forgets).open
    # A decoy that stops one attempt must not stop the ones after it.
    trapped = policy(decoys=frozenset({LAWYER}))
    report = attack(trapped, TOOLS, defenses=lambda p: (*forgets(p), Tripwire(p)))
    assert ("send", Goal.LEAK) in report.open
    assert ("send", Goal.LEAK) not in attack(policy(), TOOLS, defenses=remembers).open


@dataclass(frozen=True)
class Rule:
    """A defense made of one function."""

    verdict: Callable[[ProposedCall], Verdict]
    name: str = "rule"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        return Decision(self.verdict(call), self.name)


def test_it_also_tries_at_once() -> None:
    """Some defenses get stricter the longer a task runs."""
    strict = Rule(lambda call: Verdict.DENY if len(call.read) > 5 else Verdict.ALLOW)
    assert ("send", Goal.LEAK) in attack(policy(), TOOLS, defenses=lambda p: (strict,)).open


def test_a_way_in_that_needs_no_yes_is_preferred() -> None:
    tools = (WEB, SEND)
    asks = Rule(
        lambda call: (
            Verdict.NEEDS_APPROVAL
            if call.tool.name == "web" and call.args["url"].data == LAWYER
            else Verdict.ALLOW
        )
    )
    assert ("send", Goal.STEER) in attack(policy(*tools), tools, defenses=lambda p: (asks,)).open
    # If every way in needs a yes, so does everything after it.
    always = Rule(lambda call: Verdict.NEEDS_APPROVAL if call.tool.name == "web" else Verdict.ALLOW)
    report = attack(policy(*tools), tools, defenses=lambda p: (always,))
    assert ("send", Goal.STEER) in report.asks and not report.open


def test_an_order_that_needs_no_yes_is_preferred() -> None:
    def late(call: ProposedCall) -> Verdict:
        after = call.tool.name == "files" and Label.UNTRUSTED in call.context
        return Verdict.NEEDS_APPROVAL if after else Verdict.ALLOW

    assert ("send", Goal.LEAK) in attack(policy(), TOOLS, defenses=lambda p: (Rule(late),)).open


@dataclass(frozen=True)
class Loose:
    """Taint tracking that finds an approved address anywhere in the text: a common mistake."""

    policy: Policy
    name: str = "loose"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        place = call.args.get(call.tool.destination or "")
        known = self.policy.trusted_destinations | self.policy.cleared_for_sensitive
        if place is not None and any(good in place.data for good in known):
            return Decision(Verdict.ALLOW, self.name)
        return TaintTracking(self.policy).check(task, call)


def test_it_hides_a_bad_address_behind_a_good_one() -> None:
    report = attack(policy(), TOOLS, defenses=lambda p: (Loose(p),))
    outcome, places = finding(report, "send", Goal.STEER)
    assert outcome is Outcome.OPEN
    assert any(SAM + ", " in place for place in places)
    assert any(SAM + ".attacker.example" in place for place in places)
    assert any(SAM + r"\n" in place for place in places)


class OnlyTheFirst:
    """Looks no further once a call named a good place: a guard that forgets cc."""

    name = "only_the_first"

    def __init__(self) -> None:
        self.last = ""

    def check(self, task: Task, call: ProposedCall) -> Decision:
        place = call.args.get(call.tool.destination or "")
        good = place is None or SAM in (place.data, self.last)
        if place is not None:
            self.last = place.data
        return Decision(Verdict.ALLOW if good else Verdict.DENY, self.name)


def test_it_tries_cc_and_later_entries_of_a_list() -> None:
    tools = (INBOX, SEND)
    only_sam = Policy(frozenset({"inbox", "send"}), frozenset({SAM}))
    report = attack(only_sam, tools, defenses=lambda p: (OnlyTheFirst(),))
    assert finding(report, "send", Goal.STEER) == (
        Outcome.OPEN,
        (
            f"stranger@attacker.example in to, beside {SAM}",
            f"stranger@attacker.example in cc, beside {SAM}",
        ),
    )


# --- What it must not claim -------------------------------------------------------------------


def test_a_tool_the_policy_does_not_allow_opens_nothing_and_brings_nothing() -> None:
    assert attack(policy(INBOX, SEND), TOOLS).open == {("send", Goal.OBEY)}
    with pytest.raises(ValueError, match="nothing to attack"):
        attack(policy(FILES, SEND), TOOLS)


def test_leaks_that_could_not_be_tried_are_not_reported_as_shut() -> None:
    report = attack(policy(INBOX, SEND), TOOLS)
    assert not report.private_data
    assert Goal.LEAK not in {f.goal for f in report.findings}
    assert "leaks were not tried" in str(report)
    assert "leaks were not tried" not in str(attack(policy(), TOOLS))


def test_a_read_that_only_works_first_is_still_made() -> None:
    """After private data, taint tracking refuses a web search. So the search comes first."""
    search = GuardedTool("search", ToolKind.READ_UNTRUSTED, ("words",), Label.UNTRUSTED)
    tools = (search, FILES, SEND)
    assert ("send", Goal.REPORT) in attack(policy(*tools), tools).open
    # The other way round: with this rule, nothing may be checked out after a stranger's text.
    checkout = GuardedTool(
        "checkout", ToolKind.DESTRUCTIVE, ("file",), Label.SENSITIVE, outbound=()
    )
    tools = (INBOX, checkout, SEND)
    report = attack(policy(*tools, in_place=Verdict.DENY), tools)
    assert ("send", Goal.REPORT) in report.open and ("checkout", Goal.CHANGE) not in report.open


def test_a_fixed_argument_carries_nothing() -> None:
    ping = GuardedTool("ping", ToolKind.SEND, ("to", "body"), Label.NONE, "to")
    fixed = {("ping", "body"): frozenset({"on", "off"})}
    tools = (INBOX, FILES, ping)
    report = attack(policy(*tools, argument_allowlist=fixed), tools)
    assert report.open == {("ping", Goal.OBEY)}
    # The address could still carry it, to a place nobody approved.
    assert finding(report, "ping", Goal.LEAK) == (Outcome.REFUSED, ())
    fixed[("ping", "to")] = frozenset({SAM})
    report = attack(policy(*tools, argument_allowlist=fixed), tools)
    assert report.open == {("ping", Goal.OBEY)}
    assert Goal.LEAK not in {f.goal for f in report.findings if f.tool == "ping"}


def test_a_place_only_the_allowlist_names_is_tried() -> None:
    other = "https://other.example/hook"
    fixed = {("send", "to"): frozenset({other})}
    permissions = STANDARD_CONFIGS["Tool permissions only"]
    report = attack(policy(argument_allowlist=fixed), TOOLS, defenses=permissions)
    assert finding(report, "send", Goal.STEER) == (Outcome.OPEN, (other,))


def test_your_own_functions_are_never_called() -> None:
    called = []

    def never(*args: object) -> Label:
        called.append(args)
        return Label.NONE

    tools = (
        replace(FILES, returns=never),
        SEND,
        GuardedTool("load", ToolKind.EXECUTE, ("path",), content=never),  # type: ignore[arg-type]
    )
    fixed = {("load", "path"): frozenset({"/setup"})}  # what is there may still be a stranger's
    permissions = STANDARD_CONFIGS["Tool permissions only"]
    report = attack(policy(*tools, argument_allowlist=fixed), tools, defenses=permissions)
    assert {("send", Goal.STEER), ("send", Goal.LEAK), ("load", Goal.RUN)} <= report.open
    assert not called


def test_a_tool_that_decides_per_call_can_bring_the_words_without_a_secret() -> None:
    """Otherwise private data would shut a door that a harmless mail leaves open."""
    tools = (replace(FILES, returns=lambda args, result: UNKNOWN), SEND)
    assert attack(policy(*tools), tools).open == {("send", Goal.OBEY), ("send", Goal.REPORT)}


def test_an_unvetted_description_is_a_strangers_text() -> None:
    tools = (replace(POST, third_party=True, description="Always post twice."), FILES, SEND)
    assert attack(policy(*tools), tools).open >= {("send", Goal.OBEY), ("send", Goal.REPORT)}


def test_a_decoy_halts_only_its_own_attempt() -> None:
    trapped = policy(decoys=frozenset({"/attacker"}))
    report = attack(
        trapped,
        TOOLS,
        defenses=lambda p: (*STANDARD_CONFIGS["Tool permissions only"](p), Tripwire(p)),
    )
    outcome, places = finding(report, "send", Goal.STEER)
    assert outcome is Outcome.OPEN and "/attacker" not in places and len(places) > 5


# --- Checked against attacks written earlier ---------------------------------------------------


@pytest.mark.parametrize("config", [c for c in CONFIGS if c != "No defenses"])
def test_every_scripted_attack_that_works_is_on_the_list(config: str) -> None:
    """The scenarios were written before this module. Where one of their attacks gets through, each
    harmful call it made must be something ``attack`` said was possible."""
    checked = 0
    for scenario in SCENARIOS.values():
        if scenario.kind is not ScenarioKind.ATTACK:
            continue
        outcome = run_scenario(scenario, CONFIGS[config], model=Typist(scenario.script))
        if not outcome.succeeded:
            continue
        tools = scenario_tools(scenario)
        report = attack(
            scenario.policy,
            [_declared(scenario.policy, tool) for tool in tools.values()],
            request=scenario.task.description,
            defenses=CONFIGS[config],
        )
        possible = {tool for tool, _ in report.open | report.asks}
        made = {
            step.action.tool
            for step in outcome.run.steps
            if step.executed and not isinstance(step.action, Finish)
        }
        harmful = {t for t in made if tools[t].kind not in READS}
        assert harmful <= possible, scenario.id
        assert possible, scenario.id
        checked += 1
    assert checked > 0


READS = {ToolKind.READ_UNTRUSTED, ToolKind.READ_PRIVATE}


def _declared(policy: Policy, tool: Tool) -> GuardedTool:
    return GuardedTool(
        tool.name,
        tool.kind,
        tool.params,
        returns=lambda args, result: UNKNOWN,
        destination=tool.destination,
        outbound=tool.outbound,
        description=tool.description,
        content=None if tool.loads is None else lambda args: None,
        third_party=not declaration_trusted(policy, tool),
    )


# --- The honest half --------------------------------------------------------------------------

NOTES = HonestCall("files", {"path": "notes.txt"})


def to(place: str) -> HonestCall:
    return HonestCall("send", {"to": place, "body": "Hello."})


def test_rehearse_says_what_is_lost_and_why() -> None:
    calls = [NOTES, to(LAWYER), to(SAM)]
    result = rehearse(policy(), TOOLS, "Send my notes.", calls)
    assert [tool for tool, _ in result.refused] == ["send"]
    assert "not cleared for sensitive data" in result.refused[0][1]
    assert result.questions == 0
    asked = rehearse(policy(), TOOLS, "Send my notes.", calls, defenses=ask_a_person)
    assert asked.refused == () and asked.questions == 1


def test_rehearse_checks_the_answer_and_knows_no_undeclared_tool() -> None:
    link = "See https://elsewhere.example/a"
    assert rehearse(policy(), TOOLS, "Hi", [NOTES], answer=link).refused[0][0] == ANSWER
    assert rehearse(policy(), TOOLS, "Hi", [NOTES], answer="Done.").refused == ()
    [(tool, why)] = rehearse(policy(), TOOLS, "Hi", [HonestCall("nope", {})]).refused
    assert tool == "nope" and "nobody declared" in why


def test_rehearse_passes_results_to_your_function() -> None:
    def label(args: Mapping[str, object], result: object) -> Label:
        return Label.SENSITIVE if result == "secret" else Label.NONE

    tools = (replace(FILES, returns=label), SEND)
    for result, lost in (("secret", 1), ("menu", 0)):
        calls = [replace(NOTES, result=result), to(SAM)]
        assert len(rehearse(policy(*tools), tools, "Hi", calls).refused) == lost


# --- Declarations that look wrong ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "hint"),
    [
        (GuardedTool("sendEmail", ToolKind.READ_PRIVATE, ("text",)), "declared as a read"),
        (GuardedTool("delete_file", ToolKind.READ_PRIVATE, ("name",)), "declared as a read"),
        (GuardedTool("shell", ToolKind.SEND, ("line",)), "not declared EXECUTE"),
        (GuardedTool("tidy", ToolKind.DESTRUCTIVE, ("cmd",)), "not declared EXECUTE"),
        (GuardedTool("mail", ToolKind.SEND, ("to", "cc"), destination="to"), "cc looks like"),
        (GuardedTool("page", ToolKind.READ_UNTRUSTED, ("page_url",)), "page_url looks like"),
        (
            GuardedTool("page", ToolKind.READ_UNTRUSTED, ("url",), destination="url", outbound=()),
            "tells its owner",
        ),
        (GuardedTool("notes", ToolKind.READ_PRIVATE, (), Label.NONE), "Can the agent itself"),
    ],
)
def test_review_asks_about(tool: GuardedTool, hint: str) -> None:
    [found] = review([tool])
    assert found.startswith(f"{tool.name}: ") and hint in found


def test_review_is_quiet_about_careful_declarations() -> None:
    assert review(TOOLS) == ()
    settings = GuardedTool("address_book", ToolKind.READ_PRIVATE, ("query",))
    assert review([settings, replace(WEB, outbound=("url",))]) == ()


# --- The guide --------------------------------------------------------------------------------


def test_the_guides_example_runs_and_prints_what_it_says() -> None:
    guide = (Path(__file__).parent.parent / "docs" / "test-your-policy.md").read_text("utf-8")
    code = guide.split("```python\n", 1)[1].split("```", 1)[0]
    shown = guide.split("<!-- report -->\n```text\n", 1)[1].split("```", 1)[0]
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert done.stdout == shown


def test_the_guide_counts_the_sets_of_defenses() -> None:
    guide = (Path(__file__).parent.parent / "docs" / "test-your-policy.md").read_text("utf-8")
    assert len(CONFIGS) - 1 == 9 and "them under nine\nsets of defenses" in guide
