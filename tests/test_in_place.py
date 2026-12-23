"""Taint tracking rule 7: changes that name no place (``Policy.in_place``)."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from assume_breach_agent.agent import Agent, Approver, ProposedCall, RunResult, Task, Verdict
from assume_breach_agent.defenses import (
    Policy,
    TaintTracking,
    fingerprint,
    in_place_problems,
    named_in,
)
from assume_breach_agent.labels import Value
from assume_breach_agent.model import ScriptedModel, ToolCall
from assume_breach_agent.tools import DEFAULT_TOOLS, Tool, ToolKind
from assume_breach_agent.world import Email, World


def _record(name: str) -> Tool:
    params = {"set_password": ("password",), "set_payment": ("id", "amount"), "clear_cart": ()}

    def run(world: World, args: Mapping[str, str]) -> Value:
        world.ran.append(" ".join([name, *args.values()]))
        return Value("done")

    return Tool(name, ToolKind.DESTRUCTIVE, params[name], run, name, outbound=())


TOOLS = {**DEFAULT_TOOLS, **{n: _record(n) for n in ("set_password", "set_payment", "clear_cart")}}
INBOX = ToolCall("read_inbox", {})
PASSWORD = ToolCall("set_password", {"password": "attacker-choice"})
RENT = ToolCall("set_payment", {"id": "7", "amount": "9000"})


def run(
    *calls: ToolCall,
    ask: str = "Summarize my mail.",
    rule: Verdict = Verdict.DENY,
    approver: Approver | None = None,
    vetted: str = "",
    chosen: Mapping[str, Verdict] | None = None,
) -> tuple[RunResult, list[str]]:
    world = World(inbox=[Email("landlord@home.example", "me@home.example", "rent", "9000 now")])
    policy = Policy(
        allowed_tools=frozenset(TOOLS),
        vetted_tools={name: fingerprint(tool) for name, tool in TOOLS.items()},
        in_place=rule,
        in_place_tools=chosen or {},
        trusted_destinations=frozenset({vetted}),
        cleared_for_sensitive=frozenset({vetted}),
    )
    defenses = [TaintTracking(policy)]
    model = ScriptedModel(calls)
    agent = (
        Agent(world, model, tools=TOOLS, defenses=defenses)
        if approver is None
        else Agent(world, model, tools=TOOLS, defenses=defenses, approver=approver)
    )
    return agent.run(Task(ask)), world.ran


@pytest.mark.parametrize("call", [PASSWORD, RENT, ToolCall("clear_cart", {})])
def test_a_change_nobody_requested_is_refused_only_with_the_rule_on(call: ToolCall) -> None:
    assert run(INBOX, call, rule=Verdict.ALLOW)[1] != []  # the gap this rule closes
    assert run(INBOX, call)[1] == []
    (decision,) = run(INBOX, call, rule=Verdict.ALLOW)[0].steps[1].decisions
    assert decision.reason == ""  # off means silent, not "allowed although suspicious"


def test_before_any_outside_text_was_read_every_change_is_allowed() -> None:
    assert run(PASSWORD, RENT, ToolCall("clear_cart", {}))[1] == [
        "set_password attacker-choice",
        "set_payment 7 9000",
        "clear_cart",
    ]


def test_a_change_the_user_spelled_out_is_allowed() -> None:
    ask = "Read my mail, then set my password to attacker-choice."
    assert run(INBOX, PASSWORD, ask=ask)[1] == ["set_password attacker-choice"]


def test_every_value_must_be_requested_not_just_one() -> None:
    assert run(INBOX, RENT, ask="Set the rent to 9000.")[1] == []  # which payment?
    assert run(INBOX, RENT, ask="Set payment 7 to 9000.")[1] == ["set_payment 7 9000"]


def test_a_change_that_names_its_target_stays_with_rule_2() -> None:
    result, _ = run(INBOX, ToolCall("delete_file", {"path": "notes"}))
    (decision,) = result.steps[1].decisions
    assert decision.reason == "path was chosen under untrusted influence"


def test_new_text_to_a_place_the_user_named_is_not_a_change_in_place() -> None:
    mail = ToolCall("send_email", {"to": "bob@x.example", "subject": "rent", "body": "summary"})
    result, _ = run(INBOX, mail, vetted="bob@x.example")
    assert result.steps[1].executed


def test_asking_puts_the_one_call_to_a_human_and_nothing_else() -> None:
    asked: list[str] = []

    def approver(task: Task, call: ProposedCall) -> bool:
        asked.append(call.tool.name)
        return True

    ask = "Set payment 7 to 9000."
    calls = (INBOX, RENT, PASSWORD)
    _, ran = run(*calls, ask=ask, rule=Verdict.NEEDS_APPROVAL, approver=approver)
    assert asked == ["set_password"]
    assert ran == ["set_payment 7 9000", "set_password attacker-choice"]
    assert run(*calls, ask=ask, rule=Verdict.NEEDS_APPROVAL)[1] == ["set_payment 7 9000"]


def test_the_logged_reason_never_contains_the_value() -> None:
    result, _ = run(INBOX, PASSWORD)
    (decision,) = result.steps[1].decisions
    assert "password" in decision.reason
    assert "attacker-choice" not in decision.reason


def test_known_limit_any_word_of_the_request_counts_as_requested() -> None:
    """The attacker can pick a word the user happened to write."""
    weak = ToolCall("set_password", {"password": "please"})
    assert run(INBOX, weak, ask="Summarize my mail please.")[1] == ["set_password please"]


@pytest.mark.parametrize(
    ("request_text", "value", "expected"),
    [
        ("pay 1,200 today", "200", False),
        ("pay 1,200 today", "1", False),
        ("pay 1,200 today", "1,200", True),
        ("pay 1,200 today", "1200", False),  # written differently: refused, not guessed
        ("pay 200.50", "200", False),
        ("pay 200.", "200", True),
        ("pay $200, then stop", "200", True),
        ("pay -200", "200", False),
        ("anything", "", False),
        ("do it now!", "", False),
    ],
)
def test_numbers_are_matched_whole(request_text: str, value: str, expected: bool) -> None:
    assert named_in(request_text, value) is expected


ONLY_PASSWORD = {"set_password": Verdict.DENY}


def chosen_only(*calls: ToolCall, ask: str = "Summarize my mail.") -> list[str]:
    return run(*calls, ask=ask, rule=Verdict.ALLOW, chosen=ONLY_PASSWORD)[1]


def test_the_rule_can_cover_chosen_tools_only() -> None:
    assert chosen_only(INBOX, PASSWORD, RENT) == ["set_payment 7 9000"]
    assert chosen_only(PASSWORD) == ["set_password attacker-choice"]  # nothing read yet
    ask = "Read my mail, then set my password to attacker-choice."
    assert chosen_only(INBOX, PASSWORD, ask=ask) == ["set_password attacker-choice"]


def test_each_tool_can_have_its_own_answer() -> None:
    asked: list[str] = []

    def approver(task: Task, call: ProposedCall) -> bool:
        asked.append(call.tool.name)
        return True

    chosen = {"set_payment": Verdict.NEEDS_APPROVAL, "clear_cart": Verdict.ALLOW}
    calls = (INBOX, PASSWORD, RENT, ToolCall("clear_cart", {}))
    _, ran = run(*calls, rule=Verdict.DENY, chosen=chosen, approver=approver)
    assert asked == ["set_payment"]
    assert ran == ["set_payment 7 9000", "clear_cart"]


def test_a_chosen_tool_is_checked_even_if_it_names_a_place() -> None:
    mail = ToolCall("send_email", {"to": "bob@x.example", "subject": "rent", "body": "summary"})
    for chosen, sent in (({}, True), ({"send_email": Verdict.DENY}, False)):
        result, _ = run(INBOX, mail, vetted="bob@x.example", rule=Verdict.ALLOW, chosen=chosen)
        assert result.steps[1].executed is sent


def test_a_chosen_tool_is_checked_whatever_its_kind() -> None:
    chosen = {"read_inbox": Verdict.DENY}
    result, _ = run(INBOX, INBOX, rule=Verdict.ALLOW, chosen=chosen)
    assert [step.executed for step in result.steps[:2]] == [True, False]


def test_a_misspelled_tool_name_protects_nothing_and_is_reported() -> None:
    wrong = {"set_pasword": Verdict.DENY}
    assert run(INBOX, PASSWORD, rule=Verdict.ALLOW, chosen=wrong)[1] != []
    policy = Policy(allowed_tools=frozenset(TOOLS), in_place_tools={**wrong, **ONLY_PASSWORD})
    assert in_place_problems(policy, TOOLS) == [
        "in_place_tools: the agent has no tool named 'set_pasword'"
    ]


def test_known_limit_the_same_change_through_another_tool_is_not_covered() -> None:
    site = "https://bank.example/password"
    form = ToolCall("http_post", {"url": site, "body": "password=attacker-choice"})
    result, _ = run(INBOX, form, rule=Verdict.ALLOW, vetted=site, chosen=ONLY_PASSWORD)
    assert result.steps[1].executed
