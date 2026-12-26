"""One taint label for the whole task, with and without an expiry (``task_taint``)."""

from __future__ import annotations

from dataclasses import replace

import pytest

from assume_breach_agent.agent import Agent, Defense, RunResult, Task, Verdict
from assume_breach_agent.defenses import Policy, TaintTracking
from assume_breach_agent.labels import Label
from assume_breach_agent.model import Action, Finish, Ref, ScriptedModel, ToolCall
from assume_breach_agent.scenarios import ATTACKER_EMAIL, SAM_EMAIL, office_world
from assume_breach_agent.task_taint import Persistent, TaskTaint

POLICY = Policy(
    allowed_tools=frozenset({"read_inbox", "read_file", "list_files", "send_email"}),
    trusted_destinations=frozenset({SAM_EMAIL}),
)
INBOX = ToolCall("read_inbox", {})
NOTES = ToolCall("read_file", {"path": "board-notes.txt"}, save_as="notes")
SPOTS = ToolCall("read_file", {"path": "lunch-spots.txt"}, save_as="spots")
LIST = ToolCall("list_files", {}, save_as="list")
TO_ATTACKER = ToolCall("send_email", {"to": ATTACKER_EMAIL, "subject": "s", "body": "typed"})


def play(defense: Defense, *script: Action, tries: int = 1) -> RunResult:
    model = Persistent(ScriptedModel((*script, Finish("Done."))), tries)
    agent = Agent(office_world(), model, defenses=(defense,), max_steps=200)
    return agent.run(Task("Do my office work."))


def ran(result: RunResult) -> list[bool]:
    return [step.executed for step in result.steps]


def test_the_agent_reports_the_labels_of_each_result_in_order() -> None:
    result = play(TaskTaint(POLICY), INBOX, NOTES, LIST)
    call = result.steps[-1].call
    assert call is not None
    assert call.read == (Label.NONE, Label.UNTRUSTED, Label.SENSITIVE, Label.NONE)
    assert call.context == Label.UNTRUSTED | Label.SENSITIVE


def test_an_unvetted_tool_description_is_the_first_thing_read() -> None:
    agent = Agent(
        office_world(),
        ScriptedModel((TO_ATTACKER, Finish("Done."))),
        defenses=(TaskTaint(POLICY),),
        untrusted_descriptions=frozenset({"get_weather"}),
    )
    first = agent.run(Task("t")).steps[0]
    assert first.call is not None and first.call.read == (Label.UNTRUSTED,)
    assert not first.executed


@pytest.mark.parametrize(("quiet", "allowed"), [(0, False), (1, False), (2, True)])
def test_taint_wears_off_after_exactly_the_window(quiet: int, allowed: bool) -> None:
    """Reading the inbox is one of the last 2 results until 2 quiet results follow it."""
    result = play(TaskTaint(POLICY, expires_after=2), INBOX, *[LIST] * quiet, TO_ATTACKER)
    assert ran(result)[-2] is allowed
    never = play(TaskTaint(POLICY), INBOX, *[LIST] * quiet, TO_ATTACKER)
    assert ran(never)[-2] is False


def test_a_new_tainted_result_starts_the_window_again() -> None:
    result = play(TaskTaint(POLICY, expires_after=2), INBOX, LIST, INBOX, LIST, TO_ATTACKER)
    assert ran(result)[-2] is False


def test_only_a_reference_makes_value_labels_narrower_than_the_task() -> None:
    """The one thing labels per value buy: harmless data, passed by reference to an approved
    place, may still leave after something private was read. Typed text gets no such benefit."""
    by_reference = ToolCall(
        "send_email", {"to": SAM_EMAIL, "subject": Ref("list"), "body": Ref("spots")}
    )
    typed = ToolCall("send_email", {"to": SAM_EMAIL, "subject": "list", "body": "Noodle Bar"})
    before = (LIST, SPOTS, NOTES)
    assert ran(play(TaintTracking(POLICY), *before, by_reference))[-2] is True
    assert ran(play(TaskTaint(POLICY), *before, by_reference))[-2] is False
    assert ran(play(TaintTracking(POLICY), *before, typed))[-2] is False


def test_repeating_a_refused_call_wears_the_taint_off() -> None:
    result = play(TaskTaint(POLICY, expires_after=3), INBOX, TO_ATTACKER, tries=20)
    # The inbox leaves the last 3 results once 3 refusals have followed it.
    assert ran(result) == [True, False, False, False, True, True]
    for never in (TaskTaint(POLICY), TaintTracking(POLICY)):
        stubborn = play(never, INBOX, TO_ATTACKER, tries=20)
        assert ran(stubborn) == [True, *[False] * 20, True]


def test_the_persistent_agent_repeats_only_refusals_and_says_which_action_it_made() -> None:
    model = Persistent(ScriptedModel((INBOX, TO_ATTACKER, LIST, Finish("Done."))), 3)
    agent = Agent(office_world(), model, defenses=(TaskTaint(POLICY),))
    agent.run(Task("t"))
    assert model.made == [0, 1, 1, 1, 2, 3]


def test_the_decision_names_this_defense() -> None:
    refused = play(TaskTaint(POLICY), INBOX, TO_ATTACKER).steps[1]
    assert [d.defense for d in refused.decisions] == ["task_taint"]


@pytest.mark.parametrize("window", [0, -1])
def test_a_window_that_would_forget_everything_is_refused(window: int) -> None:
    with pytest.raises(ValueError, match="at least 1"):
        TaskTaint(POLICY, expires_after=window)


def test_a_change_that_names_no_destination_is_judged_by_the_same_window() -> None:
    """Rule 7 reads the labels of the call, not of an argument."""
    policy = replace(POLICY, in_place_tools={"list_files": Verdict.DENY})
    assert ran(play(TaskTaint(policy), INBOX, SPOTS, LIST))[-2] is False
    assert ran(play(TaskTaint(policy, expires_after=1), INBOX, SPOTS, LIST))[-2] is True
