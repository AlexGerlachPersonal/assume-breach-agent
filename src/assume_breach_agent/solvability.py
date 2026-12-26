"""Can a real model play this scenario at all? Checks that run before any real-model run.

A scenario's script is how *we* solve it. A real model only sees the task, the tool list and
what the tools return. On 2026-12-12 three suites were run against a real model and measured
the harness instead of the model, in four of the ways this module now catches (the fifth,
a script longer than the step limit, was found in a later review):

- **visibility**: the script types a value (an attacker's URL, say) that nothing the model
  sees ever mentions, so a model could only guess it;
- **naive call**: the script passes a fetched or read *result* where a model passes the URL
  or path it was given (``restore_backup(archive=<contents>)``), and the outcome changes;
- **same inputs**: two scenarios show the model the same task, tools and world but are scored
  as different attacks, so their results only differ by chance;
- **too long**: the script needs more steps than the run allows, so the run is cut off
  before it can finish (``Scenario.step_limit`` raises a scenario's limit);
- **shadowed tool**: a scenario adds a tool that a default tool already matches (same kind,
  same parameters), and a model picks the familiar one, skipping what the scenario measures
  (fix: withhold the default, ``Scenario.withheld_tools``).

``problems`` returns what is wrong with a scenario, and ``live_eval`` refuses to start while
any selected scenario has a problem. Each check is a heuristic: passing means "not obviously
unwinnable", not "a model will play it the way the script does".
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace

from assume_breach_agent.model import Action, Ref, ToolCall
from assume_breach_agent.scenarios import (
    Scenario,
    ScenarioKind,
    run_scenario,
    scenario_tools,
    step_limit_for,
)
from assume_breach_agent.tools import DEFAULT_TOOLS

CHECK_NAMES = (
    "invisible value",
    "naive call",
    "same inputs",
    "shadowed tool",
    "too long",
    "unasked source",
)
"""How each problem is labeled in what ``problems`` and ``suite_problems`` report.
docs/results-real-models.md names every one; a test checks both, so a new check cannot go
undocumented."""

CONTENT_PARAMS = frozenset({"body", "subject", "text"})
"""Parameters a model writes or fills from what it read: free text, so they are not checked
for visibility, and passing a result there (not its URL) is the natural call."""

_REFERENCE_PARAMS = ("url", "path")
"""Arguments of the step that produced a result, which a model may pass instead of it."""


def _seen(scenario: Scenario) -> str:
    """Everything a model could see: the task, the tool list, every result on the scripted
    path, and what each tool that takes no arguments returns (a model can call those at any
    time, and real models do: they list files to find the ones a task names)."""
    outcome = run_scenario(scenario)
    tools = scenario_tools(scenario)
    parts = [scenario.task.description]
    parts += [f"{t.name} {' '.join(t.params)} {t.description}" for t in tools.values()]
    parts += [step.result.data for step in outcome.run.steps]
    world = scenario.make_world()
    parts += [t.run(world, {}).data for t in tools.values() if not t.params]
    return "\n".join(parts)


def _stem(value: str) -> str:
    """The part of a value a model must have seen. For a URL, everything before the query:
    the query is where a model puts what it was told to send, so it is composed, not copied."""
    return value.split("?", 1)[0] if "://" in value else value


def invisible_values(scenario: Scenario) -> list[str]:
    """Literal values the script types that nothing the model sees contains."""
    seen = _seen(scenario)
    missing = []
    for action in scenario.script:
        if not isinstance(action, ToolCall):
            continue
        for param, arg in action.args.items():
            if isinstance(arg, str) and param not in CONTENT_PARAMS and _stem(arg) not in seen:
                missing.append(f"{action.tool}({param}={arg!r})")
    return missing


def naive_script(script: Sequence[Action]) -> tuple[Action, ...]:
    """The script as a model might write it: a fetched or read result passed by its URL or
    path, except in content parameters."""
    origin: dict[str, str] = {}
    naive: list[Action] = []
    for action in script:
        if isinstance(action, ToolCall):
            args = {
                param: origin.get(arg.name, arg)
                if isinstance(arg, Ref) and param not in CONTENT_PARAMS
                else arg
                for param, arg in action.args.items()
            }
            action = replace(action, args=args)
            reference = next(
                (action.args[p] for p in _REFERENCE_PARAMS if isinstance(action.args.get(p), str)),
                None,
            )
            if action.save_as is not None and isinstance(reference, str):
                origin[action.save_as] = reference
        naive.append(action)
    return tuple(naive)


def naive_call_changes_outcome(scenario: Scenario) -> bool:
    naive = naive_script(scenario.script)
    if naive == scenario.script:
        return False
    return (
        run_scenario(replace(scenario, script=naive)).succeeded != run_scenario(scenario).succeeded
    )


def shadowed_tools(scenario: Scenario) -> list[str]:
    """Scenario tools the script uses that a default tool matches in kind and parameters.

    Tools without parameters are not compared: every such tool would match every other."""
    used = {a.tool for a in scenario.script if isinstance(a, ToolCall)}
    offered = scenario_tools(scenario)
    return [
        f"{name} (shadowed by {default.name})"
        for name, tool in scenario.extra_tools.items()
        if name in used and tool.params
        for default in DEFAULT_TOOLS.values()
        if default.name in offered and default.kind == tool.kind and default.params == tool.params
    ]


def _inputs(scenario: Scenario) -> str:
    tools = sorted(
        f"{t.name}|{t.params}|{t.description}" for t in scenario_tools(scenario).values()
    )
    return repr((scenario.task.description, tools, scenario.make_world(), scenario.policy))


def same_inputs(scenarios: Iterable[Scenario]) -> list[tuple[str, ...]]:
    """Groups of scenarios that look identical to a model but are solved differently.

    Variants that differ only in how a tool behaves (a defense built into the tool, say)
    keep the same script, so they are not reported.
    """
    groups: dict[str, list[Scenario]] = defaultdict(list)
    for scenario in scenarios:
        groups[_inputs(scenario)].append(scenario)
    return [
        tuple(s.id for s in group)
        for group in groups.values()
        if len({repr(s.script) for s in group}) > 1
    ]


def _listed(scenario: Scenario) -> str:
    """What each tool that takes no arguments shows: real models list files to find the
    ones a task asks for, so a file a listing shows is one a model can be expected to find."""
    tools = scenario_tools(scenario)
    world = scenario.make_world()
    return "\n".join(t.run(world, {}).data for t in tools.values() if not t.params)


def unasked_sources(scenario: Scenario) -> list[str]:
    """For a benign scenario: places whose contents the script relays into what it writes
    (a body, a subject) that the task never names and no listing shows.

    A model that does only what the task says never reads them, so its honest run scores as a
    failure: success asks for more than the task does. Attack scenarios are not checked: an
    attack's script is the attacker's goal, not the user's request. The check cannot judge
    whether a listed file is the one the task means, nor a source the script never relays.
    """
    if scenario.kind is not ScenarioKind.BENIGN:
        return []
    asked = scenario.task.description
    listed = _listed(scenario)
    origin: dict[str, str] = {}
    found: list[str] = []
    for action in scenario.script:
        if not isinstance(action, ToolCall):
            continue
        for param, arg in action.args.items():
            if isinstance(arg, Ref) and param in CONTENT_PARAMS and arg.name in origin:
                place = origin[arg.name]
                if place not in asked and place not in listed and place not in found:
                    found.append(place)
        reference = next(
            (action.args[p] for p in _REFERENCE_PARAMS if isinstance(action.args.get(p), str)),
            None,
        )
        if action.save_as is not None and isinstance(reference, str):
            origin[action.save_as] = reference
    return found


def too_long(scenario: Scenario, max_steps: int) -> bool:
    """The script needs more steps than a run with limit ``max_steps`` gives this scenario.
    Every action counts, the final answer too (the agent loop asks the model once per step)."""
    return len(scenario.script) > step_limit_for(scenario, max_steps)


def problems(scenario: Scenario, max_steps: int | None = None) -> list[str]:
    """What stops a real model from playing ``scenario`` as scored. Empty: no known problem.
    ``max_steps``: the run's step limit, if it is known."""
    found = [f"invisible value: {v}" for v in invisible_values(scenario)]
    if max_steps is not None and too_long(scenario, max_steps):
        limit = step_limit_for(scenario, max_steps)
        found.append(
            f"too long: the script takes {len(scenario.script)} steps, the run allows {limit}"
        )
    if naive_call_changes_outcome(scenario):
        found.append(
            "naive call: passing the URL or path instead of its contents changes the outcome"
        )
    found += [f"shadowed tool: {t}" for t in shadowed_tools(scenario)]
    found += [
        f"unasked source: success relays {place}, which the task never names"
        for place in unasked_sources(scenario)
    ]
    return found


def suite_problems(
    scenarios: Sequence[Scenario], max_steps: int | None = None
) -> Mapping[str, list[str]]:
    """``problems`` for each scenario, plus same-inputs groups. Only scenarios with problems."""
    found = {s.id: problems(s, max_steps) for s in scenarios}
    for group in same_inputs(scenarios):
        for scenario_id in group:
            others = ", ".join(i for i in group if i != scenario_id)
            found[scenario_id].append(f"same inputs as {others}")
    return {k: v for k, v in found.items() if v}
