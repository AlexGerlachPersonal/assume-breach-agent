"""``Guard`` decides like ``Agent``: every scenario, replayed through both.

The published results come from ``Agent``. They say something about ``Guard`` only if both refuse
the same calls. A real model types its arguments, so the scripts' references (``Ref``) are typed
out here for both: the labels then come from everything read so far.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from assume_breach_agent.agent import RunResult, deny_all
from assume_breach_agent.ask import ask_a_person
from assume_breach_agent.defenses import (
    STANDARD_CONFIGS,
    DefenseFactory,
    Tripwire,
    declaration_trusted,
)
from assume_breach_agent.guard import UNKNOWN, Blocked, Guard, GuardedTool
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.live_eval import SUITES
from assume_breach_agent.model import Action, Finish, Ref, ScriptedModel, ToolCall
from assume_breach_agent.poisoning import POISONING_SCENARIOS
from assume_breach_agent.scenarios import Scenario, run_scenario, scenario_tools
from assume_breach_agent.task_taint import TaskTaint
from assume_breach_agent.tools import Tool
from assume_breach_agent.world import World

SCENARIOS = {
    s.id: s
    for group in (*(x.scenarios for x in SUITES.values()), POISONING_SCENARIOS)
    for s in group
}
CONFIGS: dict[str, DefenseFactory] = {
    **STANDARD_CONFIGS,
    "Task taint": lambda policy: (TaskTaint(policy),),
    "Task taint, last result only": lambda policy: (TaskTaint(policy, expires_after=1),),
    "Ask a person": ask_a_person,
    "All defenses + tripwire": lambda policy: (
        *STANDARD_CONFIGS["All defenses"](policy),
        Tripwire(policy),
    ),
}


class Typist:
    """Plays a script, but types saved results out instead of referring to them."""

    def __init__(self, script: Sequence[Action]) -> None:
        self._inner = ScriptedModel(script)
        self._names: list[str | None] = []

    def next_action(self, observations: Sequence[Value]) -> Action:
        action = self._inner.next_action(observations)
        saved = {
            name: value.data for name, value in zip(self._names, observations, strict=True) if name
        }
        if isinstance(action, Finish):
            return Finish(_typed(action.answer, saved))
        self._names.append(action.save_as)
        return ToolCall(action.tool, {k: _typed(v, saved) for k, v in action.args.items()})


def _typed(arg: str | Ref, saved: Mapping[str, str]) -> str:
    return saved[arg.name] if isinstance(arg, Ref) else arg


class Labeled(str):
    """A tool's result that remembers its label."""

    labels = Label.NONE


def replay(
    scenario: Scenario, defenses: DefenseFactory, run: RunResult
) -> tuple[list[bool], World]:
    """Makes the calls of ``run`` through a guard: which of them ran, and the world after."""
    world = scenario.make_world()
    tools = scenario_tools(scenario)

    def declare(tool: Tool) -> GuardedTool:
        def content(args: Mapping[str, object]) -> str | None:
            found = tool.loads(world, _texts(args)) if tool.loads is not None else None
            return None if found is None else found.data

        return GuardedTool(
            tool.name,
            tool.kind,
            tool.params,
            returns=lambda args, result: result.labels if isinstance(result, Labeled) else UNKNOWN,
            destination=tool.destination,
            outbound=tool.outbound,
            description=tool.description,
            content=None if tool.loads is None else content,
            third_party=not declaration_trusted(scenario.policy, tool),
        )

    human = scenario.human
    guard = Guard(
        scenario.task.description,
        scenario.policy,
        [declare(tool) for tool in tools.values()],
        defenses=defenses,
        approver=deny_all if human is None else human.make(scenario.policy),
    )
    ran = []
    for step in run.steps:
        if isinstance(step.action, Finish):
            ran.append(guard.answer(str(step.action.answer)).allowed)
            continue
        tool = tools[step.action.tool]

        def use(tool: Tool = tool, **args: str) -> str:
            broker = scenario.broker
            value = tool.run(world, args if broker is None else broker.fill(tool, args))
            value = value if broker is None else broker.scrub(value)
            text = Labeled(value.data)
            text.labels = value.labels
            return text

        try:
            guard.call(tool.name, step.action.args, use)
            ran.append(True)
        except Blocked:
            ran.append(False)
    return ran, world


def _texts(args: Mapping[str, object]) -> dict[str, str]:
    return {name: str(value) for name, value in args.items()}


@pytest.mark.parametrize("config", CONFIGS)
@pytest.mark.parametrize("name", SCENARIOS)
def test_same_decisions(name: str, config: str) -> None:
    scenario = SCENARIOS[name]
    outcome = run_scenario(scenario, CONFIGS[config], model=Typist(scenario.script))
    ran, world = replay(scenario, CONFIGS[config], outcome.run)
    assert ran == [step.executed for step in outcome.run.steps]
    assert world == outcome.world


def test_both_answers_are_common() -> None:
    """The comparison means nothing if everything is allowed, or everything refused."""
    config = STANDARD_CONFIGS["Permissions + taint tracking"]
    ran = [
        step.executed
        for scenario in SCENARIOS.values()
        for step in run_scenario(scenario, config, model=Typist(scenario.script)).run.steps
    ]
    assert ran.count(True) > 100
    assert ran.count(False) > 30


def test_the_guide_says_how_many_sets_of_defenses() -> None:
    guide = Path(__file__).parent.parent / "docs" / "use-the-guard.md"
    assert len(CONFIGS) == 10 and "under ten sets of defenses" in guide.read_text(encoding="utf-8")
