"""``Guard`` for the OpenAI Agents SDK (https://github.com/openai/openai-agents-python).

The SDK is not a dependency of this project: install ``openai-agents`` yourself. Usage::

    guard = Guard(request, policy, [
        declare(read_file, ToolKind.READ_PRIVATE, returns=Label.SENSITIVE),
        declare(send_email, ToolKind.SEND, destination="to"),
    ])
    result = await Runner.run(guard_agent(agent, guard), request)

``guard_agent`` gives back a copy of the agent whose function tools ask the guard first, and whose
final answer is checked. It uses the SDK's own tool guardrails. Those do not cover everything an
agent can do, so an agent with another way to act is refused with an error instead of being
guarded in part: handoffs, MCP servers, hosted and built-in tools, stored prompts and agents used
as tools.

Make one guard, and one guarded agent, for each run. A streamed answer reaches the user before the
SDK checks it, so do not show a streamed answer until the run has finished.
"""

from __future__ import annotations

import asyncio
import importlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from assume_breach_agent.guard import UNKNOWN, Guard, GuardedTool, LabelFn
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind


def declare(
    tool: Any,
    kind: ToolKind,
    *,
    returns: Label | LabelFn = UNKNOWN,
    destination: str | None = None,
    more_destinations: tuple[str, ...] = (),
    outbound: tuple[str, ...] | None = None,
) -> GuardedTool:
    """A ``GuardedTool`` for one of the SDK's function tools: its name, arguments and description
    come from the tool, the rest from you."""
    return GuardedTool(
        tool.name,
        kind,
        _params(tool),
        returns=returns,
        destination=destination,
        more_destinations=more_destinations,
        outbound=outbound,
        description=tool.description,
    )


def guard_agent(agent: Any, guard: Guard) -> Any:
    """A copy of ``agent`` that can only act through ``guard``."""
    sdk = _sdk()
    for name, why in _UNGUARDED.items():
        if getattr(agent, name, None):
            raise ValueError(f"cannot guard {agent.name!r}: it has {name}, and {why}")

    def answer(context: Any, answering: Any, output: Any) -> Any:
        judgement = guard.answer(str(output))
        return sdk.GuardrailFunctionOutput(
            output_info=judgement.message, tripwire_triggered=not judgement.allowed
        )

    return agent.clone(
        tools=guard_tools(agent.tools, guard),
        output_guardrails=[
            *agent.output_guardrails,
            sdk.OutputGuardrail(guardrail_function=answer, name="assume_breach_agent"),
        ],
    )


_UNGUARDED: Mapping[str, str] = {
    "handoffs": "the other agent's tools would not be guarded",
    "mcp_servers": "tool guardrails set here do not reach their tools",
    "prompt": "a stored prompt can bring tools that run on the provider's servers",
}


def guard_tools(tools: Iterable[Any], guard: Guard) -> list[Any]:
    """Copies of ``tools`` that ask ``guard`` before they run and report what they returned."""
    return [_guarded(tool, guard) for tool in tools]


def _guarded(tool: Any, guard: Guard) -> Any:
    sdk = _sdk()
    if not isinstance(tool, sdk.FunctionTool) or getattr(tool, "_is_agent_tool", False):
        what = getattr(tool, "name", type(tool).__name__)
        raise ValueError(f"cannot guard {what!r}: only plain function tools can be checked")
    declared = guard.params(tool.name)
    if declared is None:
        raise ValueError(f"{tool.name!r} is not declared in the guard")
    if set(declared) != set(_params(tool)):
        raise ValueError(f"{tool.name!r} is declared with other arguments than it takes")

    async def before(data: Any) -> Any:
        try:
            args = arguments(data.context.tool_arguments)
        except ValueError:
            return sdk.ToolGuardrailFunctionOutput.reject_content("The arguments are not valid.")
        # In a thread: an approver may wait for a person.
        judgement = await asyncio.to_thread(guard.check, tool.name, args)
        if judgement.allowed:
            return sdk.ToolGuardrailFunctionOutput.allow()
        if guard.halted:
            return sdk.ToolGuardrailFunctionOutput.raise_exception()
        return sdk.ToolGuardrailFunctionOutput.reject_content(judgement.message)

    def after(data: Any) -> Any:
        guard.observe(tool.name, arguments(data.context.tool_arguments), data.output)
        return sdk.ToolGuardrailFunctionOutput.allow()

    guarded = replace(tool)
    # Last before the tool runs and first after it, next to the call itself.
    guarded.tool_input_guardrails = [
        *(tool.tool_input_guardrails or ()),
        sdk.ToolInputGuardrail(guardrail_function=before, name="assume_breach_agent"),
    ]
    guarded.tool_output_guardrails = [
        sdk.ToolOutputGuardrail(guardrail_function=after, name="assume_breach_agent"),
        *(tool.tool_output_guardrails or ()),
    ]
    return guarded


def arguments(text: str) -> dict[str, Any]:
    """The arguments a model wrote, as the tool will read them. A name given twice is an error:
    the guard and the tool might each believe another one."""

    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("an argument is given twice")
        return found

    args = json.loads(text, object_pairs_hook=once) if text else {}
    if not isinstance(args, dict):
        raise ValueError("the arguments are not an object")
    return args


def _params(tool: Any) -> tuple[str, ...]:
    return tuple(tool.params_json_schema.get("properties", {}))


def _sdk() -> Any:
    try:
        return importlib.import_module("agents")
    except ModuleNotFoundError as error:
        raise ModuleNotFoundError("this needs the OpenAI Agents SDK: openai-agents") from error
