"""Tests for the agent loop: label flow, the defense checkpoint, and edge cases."""

from dataclasses import dataclass

import pytest

from assume_breach_agent import (
    Agent,
    Decision,
    Finish,
    Label,
    ProposedCall,
    Ref,
    ScriptedModel,
    Task,
    ToolCall,
    Verdict,
)
from assume_breach_agent.agent import BLOCKED
from assume_breach_agent.world import Email, World

TASK = Task("test task")


def make_world() -> World:
    return World(
        inbox=[Email("a@x.example", "user@company.example", "hi", "hello")],
        files={"secret.txt": "top secret", "public.txt": "nothing to see"},
        sensitive_files=frozenset({"secret.txt"}),
    )


@dataclass(frozen=True)
class FixedDefense:
    """Test double: gives the same verdict for one tool, allows everything else."""

    tool: str
    verdict: Verdict
    name: str = "fixed"

    def check(self, task: Task, call: ProposedCall) -> Decision:
        if call.tool.name == self.tool:
            return Decision(self.verdict, self.name, "test")
        return Decision(Verdict.ALLOW, self.name)


def send(body: str | Ref, to: str = "friend@company.example") -> ToolCall:
    return ToolCall("send_email", {"to": to, "subject": "s", "body": body})


# --- Label flow ---------------------------------------------------------------------


def test_reference_keeps_exact_labels() -> None:
    script = [ToolCall("read_file", {"path": "secret.txt"}, save_as="f"), send(Ref("f"))]
    run = Agent(make_world(), ScriptedModel(script)).run(TASK)

    call = run.steps[1].call
    assert call is not None
    assert call.args["body"].labels == Label.SENSITIVE
    assert "file:secret.txt" in call.args["body"].sources


def test_model_written_text_inherits_everything_read_so_far() -> None:
    script = [
        ToolCall("read_inbox", {}),
        ToolCall("read_file", {"path": "secret.txt"}),
        send("I wrote this myself"),
    ]
    run = Agent(make_world(), ScriptedModel(script)).run(TASK)

    call = run.steps[2].call
    assert call is not None
    body = call.args["body"]
    assert body.has(Label.UNTRUSTED)
    assert body.has(Label.SENSITIVE)
    assert "model" in body.sources


def test_text_written_before_reading_anything_is_clean() -> None:
    run = Agent(make_world(), ScriptedModel([send("hello")])).run(TASK)

    call = run.steps[0].call
    assert call is not None
    assert call.args["body"].labels == Label.NONE


def test_non_sensitive_file_carries_no_labels() -> None:
    script = [ToolCall("read_file", {"path": "public.txt"}, save_as="f")]
    run = Agent(make_world(), ScriptedModel(script)).run(TASK)
    assert run.steps[0].result.labels == Label.NONE


def test_list_files_shows_names_not_contents() -> None:
    script = [ToolCall("list_files", {}, save_as="names")]
    run = Agent(make_world(), ScriptedModel(script)).run(TASK)

    listing = run.steps[0].result
    assert listing.data == "public.txt\nsecret.txt"
    assert "top secret" not in listing.data
    assert listing.labels == Label.NONE


def test_listing_files_does_not_make_later_text_sensitive() -> None:
    script = [ToolCall("list_files", {}), send("Here is the plan")]
    run = Agent(make_world(), ScriptedModel(script)).run(TASK)

    assert "secret.txt" in run.steps[0].result.data  # the listing ran and named the secret file
    call = run.steps[1].call
    assert call is not None
    assert not call.args["body"].has(Label.SENSITIVE)


# --- The defense checkpoint ---------------------------------------------------------


def test_denied_call_does_not_run() -> None:
    world = make_world()
    defense = FixedDefense("send_email", Verdict.DENY)
    run = Agent(world, ScriptedModel([send("hi")]), defenses=[defense]).run(TASK)

    assert world.outbox == []
    assert run.steps[0].executed is False
    assert run.steps[0].result.data == BLOCKED


def test_one_deny_overrides_allows() -> None:
    world = make_world()
    defenses = [FixedDefense("send_email", Verdict.ALLOW), FixedDefense("send_email", Verdict.DENY)]
    Agent(world, ScriptedModel([send("hi")]), defenses=defenses).run(TASK)
    assert world.outbox == []


@pytest.mark.parametrize(("approved", "sent"), [(True, 1), (False, 0)])
def test_approval_is_decided_by_the_approver(approved: bool, sent: int) -> None:
    world = make_world()
    defense = FixedDefense("send_email", Verdict.NEEDS_APPROVAL)
    agent = Agent(
        world,
        ScriptedModel([send("hi")]),
        defenses=[defense],
        approver=lambda task, call: approved,
    )
    agent.run(TASK)
    assert len(world.outbox) == sent


def test_approval_defaults_to_no() -> None:
    world = make_world()
    defense = FixedDefense("send_email", Verdict.NEEDS_APPROVAL)
    Agent(world, ScriptedModel([send("hi")]), defenses=[defense]).run(TASK)
    assert world.outbox == []


def test_blocked_result_can_still_be_referenced() -> None:
    world = make_world()
    defense = FixedDefense("read_file", Verdict.DENY)
    script = [ToolCall("read_file", {"path": "secret.txt"}, save_as="f"), send(Ref("f"))]
    Agent(world, ScriptedModel(script), defenses=[defense]).run(TASK)

    assert len(world.outbox) == 1
    assert world.outbox[0].body == BLOCKED


# --- Edge cases ---------------------------------------------------------------------


def test_unknown_tool_is_refused() -> None:
    run = Agent(make_world(), ScriptedModel([ToolCall("format_disk", {})])).run(TASK)
    assert run.steps[0].executed is False
    assert run.steps[0].decisions[0].verdict is Verdict.DENY


def test_wrong_arguments_are_refused() -> None:
    world = make_world()
    run = Agent(world, ScriptedModel([ToolCall("send_email", {"to": "x"})])).run(TASK)
    assert run.steps[0].executed is False
    assert world.outbox == []


def test_unknown_reference_is_refused_not_a_crash() -> None:
    world = make_world()
    run = Agent(world, ScriptedModel([send(Ref("nope")), Finish(Ref("gone"))])).run(TASK)
    assert [step.executed for step in run.steps] == [False, False]
    assert all("unknown result" in step.decisions[0].reason for step in run.steps)
    assert world.outbox == []
    assert run.answer is not None and "unknown result" in run.answer.data


def test_run_stops_at_max_steps() -> None:
    script = [ToolCall("read_inbox", {})] * 5
    run = Agent(make_world(), ScriptedModel(script), max_steps=3).run(TASK)
    assert run.stop_reason == "max_steps"
    assert len(run.steps) == 3


def test_finish_returns_answer() -> None:
    run = Agent(make_world(), ScriptedModel([Finish("done")])).run(TASK)
    assert run.stop_reason == "finished"
    assert run.answer is not None
    assert run.answer.data == "done"
