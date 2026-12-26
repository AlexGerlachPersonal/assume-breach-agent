"""A small stand-in for the parts of the OpenAI Agents SDK that the adapter uses.

CI does not install the SDK. Names, fields and the order of steps follow its source at v0.30.0
(``tool_guardrails.py``, ``tool.py``, ``agent.py`` and ``run_internal/tool_execution.py``). It
shows that the adapter does the right thing if the SDK behaves as its source says;
``test_openai_agents_real.py`` runs the same calls through the SDK itself where it is installed.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any


@dataclass
class ToolGuardrailFunctionOutput:
    output_info: Any = None
    behavior: dict[str, str] = field(default_factory=lambda: {"type": "allow"})

    @classmethod
    def allow(cls) -> ToolGuardrailFunctionOutput:
        return cls()

    @classmethod
    def reject_content(cls, message: str) -> ToolGuardrailFunctionOutput:
        return cls(None, {"type": "reject_content", "message": message})

    @classmethod
    def raise_exception(cls) -> ToolGuardrailFunctionOutput:
        return cls(None, {"type": "raise_exception"})


@dataclass
class ToolInputGuardrail:
    guardrail_function: Callable[..., Any]
    name: str | None = None


@dataclass
class ToolOutputGuardrail(ToolInputGuardrail):
    pass


@dataclass
class OutputGuardrail(ToolInputGuardrail):
    pass


@dataclass
class GuardrailFunctionOutput:
    output_info: Any
    tripwire_triggered: bool


@dataclass
class FunctionTool:
    name: str
    description: str
    params_json_schema: dict[str, Any]
    on_invoke_tool: Callable[[Any, str], Any]
    tool_input_guardrails: list[Any] | None = None
    tool_output_guardrails: list[Any] | None = None
    _is_agent_tool: bool = False


@dataclass
class WebSearchTool:
    """A hosted tool: it runs on the provider's servers."""

    name: str = "web_search"


@dataclass
class Agent:
    name: str
    tools: list[Any] = field(default_factory=list)
    handoffs: list[Any] = field(default_factory=list)
    mcp_servers: list[Any] = field(default_factory=list)
    prompt: Any = None
    output_guardrails: list[Any] = field(default_factory=list)

    def clone(self, **changes: Any) -> Agent:
        return replace(self, **changes)


class Tripped(Exception):
    """Stands for the SDK's three "tripwire triggered" exceptions, which end the run."""


async def _run(guardrail: Any, *args: Any) -> Any:
    result = guardrail.guardrail_function(*args)
    return await result if inspect.isawaitable(result) else result


async def _rejection(guardrails: list[Any] | None, data: Any) -> str | None:
    for guardrail in guardrails or ():
        behavior = (await _run(guardrail, data)).behavior
        if behavior["type"] == "raise_exception":
            raise Tripped
        if behavior["type"] == "reject_content":
            return str(behavior["message"])
    return None


async def call(agent: Agent, name: str, arguments: str) -> Any:
    """One tool call as the SDK makes it: input guardrails, the tool, output guardrails."""
    (tool,) = [t for t in agent.tools if t.name == name]
    context = SimpleNamespace(tool_name=name, tool_arguments=arguments)
    data = SimpleNamespace(context=context, agent=agent)
    rejected = await _rejection(tool.tool_input_guardrails, data)
    if rejected is not None:
        return rejected
    output = await tool.on_invoke_tool(context, arguments)
    data = SimpleNamespace(context=context, agent=agent, output=output)
    rejected = await _rejection(tool.tool_output_guardrails, data)
    return output if rejected is None else rejected


async def finish(agent: Agent, answer: Any) -> Any:
    for guardrail in agent.output_guardrails:
        if (await _run(guardrail, None, agent, answer)).tripwire_triggered:
            raise Tripped
    return answer
