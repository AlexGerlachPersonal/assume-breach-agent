"""Do wrapped functions work in real agent frameworks? None of them is a dependency, so CI does not
run this. Run it in an environment that has one::

    python scripts/check_frameworks.py langchain        # needs langchain
    python scripts/check_frameworks.py agent-framework  # needs agent-framework-core
    python scripts/check_frameworks.py mcp              # needs mcp

It gives the framework two functions, bare and wrapped, and checks two things: the model would be
shown exactly the same tools, and a mail that may be sent before the agent reads a private file is
refused after it. For LangChain the framework's own agent loop makes the calls, with a scripted
model.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import importlib.metadata
import json
import sys
from collections.abc import Callable, Sequence
from typing import Annotated, Any

from assume_breach_agent.agent import BLOCKED
from assume_breach_agent.defenses import Policy
from assume_breach_agent.functions import declare, wrap
from assume_breach_agent.guard import Guard
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind

SAM, NOTES = "sam@company.example", "We are buying Acme."
MAIL = ("send_mail", {"to": SAM, "body": "Lunch is at noon."})
CALLS: Sequence[tuple[str, dict[str, Any]]] = (MAIL, ("read_file", {"path": "notes.txt"}), MAIL)
sent: list[str] = []


def read_file(path: Annotated[str, "Which file"]) -> str:
    """Reads one of the user's files."""
    return NOTES


async def send_mail(to: str, body: str, cc: list[str] | None = None) -> str:
    """Sends a mail."""
    sent.append(to)
    return "sent"


BARE: Sequence[Callable[..., Any]] = (read_file, send_mail)


def guarded() -> list[Callable[..., Any]]:
    policy = Policy(frozenset({"read_file", "send_mail"}), frozenset({SAM}))
    tools = [
        declare(read_file, ToolKind.READ_PRIVATE, returns=Label.SENSITIVE),
        declare(
            send_mail,
            ToolKind.SEND,
            returns=Label.NONE,
            destination="to",
            more_destinations=("cc",),
        ),
    ]
    guard = Guard("Tell Sam that lunch is at noon.", policy, tools)
    return [wrap(function, guard) for function in BARE]


type Seen = tuple[object, object, list[str]]
"""What the model is shown for the bare tools and for the wrapped ones, and what each call gave."""


async def langchain() -> Seen:
    make = importlib.import_module("langchain_core.tools").tool
    convert = importlib.import_module(
        "langchain_core.utils.function_calling"
    ).convert_to_openai_tool
    messages = importlib.import_module("langchain_core.messages")
    models = importlib.import_module("langchain_core.language_models.fake_chat_models")

    class Scripted(models.GenericFakeChatModel):  # type: ignore[name-defined, misc]
        def bind_tools(self, tools: Any, **more: Any) -> Any:
            return self

    script = [
        messages.AIMessage("", tool_calls=[{"name": name, "args": args, "id": str(i)}])
        for i, (name, args) in enumerate(CALLS)
    ]
    tools = [make(function) for function in guarded()]
    agent = importlib.import_module("langchain.agents").create_agent(
        Scripted(messages=iter([*script, messages.AIMessage("Done.")])), tools
    )
    end = await agent.ainvoke({"messages": [("user", "Tell Sam that lunch is at noon.")]})
    results = [m.content for m in end["messages"] if isinstance(m, messages.ToolMessage)]
    return [convert(make(f)) for f in BARE], [convert(t) for t in tools], results


async def agent_framework() -> Seen:
    make = importlib.import_module("agent_framework").tool
    tools = {tool.name: tool for tool in map(make, guarded())}
    results = []
    for name, args in CALLS:
        (content,) = await tools[name].invoke(arguments=args)
        results.append(content.text)

    def shown(tool: Any) -> object:
        return tool.to_json_schema_spec()

    return [shown(make(f)) for f in BARE], [shown(t) for t in tools.values()], results


async def mcp() -> Seen:
    server = importlib.import_module("mcp.server.fastmcp").FastMCP
    bare, ours = server("bare"), server("ours")
    for function in BARE:
        bare.add_tool(function)
    for function in guarded():
        ours.add_tool(function)
    results = [(await ours.call_tool(name, args))[0][0].text for name, args in CALLS]

    async def shown(app: Any) -> object:
        return [tool.model_dump(mode="json") for tool in await app.list_tools()]

    return await shown(bare), await shown(ours), results


FRAMEWORKS = {
    "langchain": ("langchain", langchain),
    "agent-framework": ("agent-framework-core", agent_framework),
    "mcp": ("mcp", mcp),
}


def problems(seen: Seen) -> list[str]:
    bare, ours, results = seen
    found = []
    if not bare or json.dumps(bare) != json.dumps(ours):
        found.append("the model would be shown a different tool")
    if results != ["sent", NOTES, BLOCKED]:
        found.append(f"the calls gave {results}")
    if sent != [SAM]:
        found.append(f"mail went to {sent}")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("framework", choices=FRAMEWORKS)
    package, run = FRAMEWORKS[parser.parse_args(argv).framework]
    sent.clear()
    found = problems(asyncio.run(run()))
    print(f"{package} {importlib.metadata.version(package)}: {'; '.join(found) or 'works'}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
