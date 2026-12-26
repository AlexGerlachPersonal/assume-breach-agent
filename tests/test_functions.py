"""``functions.wrap``: same tool for the framework, but nothing runs without the guard."""

from __future__ import annotations

import asyncio
import functools
import importlib.util
import inspect
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Annotated, Any, get_type_hints

import pytest

from assume_breach_agent.agent import BLOCKED
from assume_breach_agent.defenses import Policy
from assume_breach_agent.functions import declare, wrap
from assume_breach_agent.guard import UNKNOWN, Blocked, Guard, GuardedTool
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind

if TYPE_CHECKING:
    from decimal import Decimal

SAM, STRANGER = "sam@company.example", "x@evil.example"
type Sent = list[tuple[object, ...]]


class Mailbox:
    def __init__(self) -> None:
        self.sent: Sent = []

    def send(self, to: str, body: str, /, cc: str = "") -> int:
        """Sends a mail.

        To one person."""
        self.sent.append((to, body, cc))
        return len(self.sent)

    async def send_later(self, to: str, body: str, cc: str = STRANGER) -> int:
        await asyncio.sleep(0)
        self.sent.append((to, body, cc))
        return len(self.sent)


def inbox(count: Annotated[int, "how many"] = 5) -> str:
    """Reads mail."""
    return "text" * count


def _guard(*tools: GuardedTool, **more: Any) -> Guard:
    policy = Policy(frozenset(t.name for t in tools), frozenset({SAM}))
    return Guard("Do it.", policy, tools, **more)


def _send(box: Mailbox) -> GuardedTool:
    return declare(
        box.send,
        ToolKind.SEND,
        returns=Label.NONE,
        destination="to",
        more_destinations=("cc",),
        outbound=("body",),
    )


def test_a_declaration_is_read_from_the_function() -> None:
    assert _send(Mailbox()) == GuardedTool(
        "send",
        ToolKind.SEND,
        ("to", "body", "cc"),
        Label.NONE,
        "to",
        ("cc",),
        ("body",),
        description="Sends a mail.\n\nTo one person.",
    )
    plain = declare(inbox, ToolKind.READ_UNTRUSTED, name="mail")
    assert (plain.name, plain.returns, plain.outbound) == ("mail", UNKNOWN, None)

    def look(args: object) -> str:
        return "x"

    assert declare(inbox, ToolKind.EXECUTE, content=look).content is look


def test_a_refused_call_returns_text_and_does_not_run() -> None:
    box = Mailbox()
    guard = _guard(_send(box), declare(inbox, ToolKind.READ_UNTRUSTED, returns=Label.UNTRUSTED))
    send, read = wrap(box.send, guard), wrap(inbox, guard)
    assert send(SAM, "hi") == 1
    assert read(2) == "texttext"  # what it returned is reported: from here on, strangers matter
    assert guard.labels == Label.UNTRUSTED
    assert send(STRANGER, "hi") == BLOCKED  # type: ignore[comparison-overlap]
    assert send(SAM, "hi", cc=STRANGER) == BLOCKED  # type: ignore[comparison-overlap]
    assert send(SAM, "hi", cc=SAM) == 2
    assert box.sent == [(SAM, "hi", ""), (SAM, "hi", SAM)]
    with pytest.raises(Blocked):
        wrap(box.send, guard, raises=True)(STRANGER, "hi")


def test_an_async_function_stays_async_and_its_defaults_are_checked() -> None:
    box = Mailbox()
    tool = declare(box.send_later, ToolKind.SEND, destination="to", more_destinations=("cc",))
    guard = _guard(tool, declare(inbox, ToolKind.READ_UNTRUSTED, returns=Label.UNTRUSTED))
    wrap(inbox, guard)()
    later = wrap(box.send_later, guard)
    assert inspect.iscoroutinefunction(later)
    # Nobody wrote the cc, but the function would send to it.
    assert asyncio.run(later(SAM, "hi")) == BLOCKED  # type: ignore[comparison-overlap]
    assert asyncio.run(later(SAM, "hi", cc=SAM)) == 1
    with pytest.raises(Blocked):
        asyncio.run(wrap(box.send_later, guard, raises=True)(SAM, "hi"))
    assert box.sent == [(SAM, "hi", SAM)]


def test_the_framework_sees_the_same_function_and_no_way_around() -> None:
    guard = _guard(declare(inbox, ToolKind.READ_UNTRUSTED, name="mail"))
    guarded = wrap(inbox, guard, name="mail")
    assert guarded.__name__ == "mail" and guarded.__doc__ == "Reads mail."
    assert inspect.signature(guarded) == inspect.signature(inbox, eval_str=True)
    # Types written as text have to mean the same from inside another module.
    assert get_type_hints(guarded, include_extras=True) == get_type_hints(
        inbox, include_extras=True
    )
    assert guarded.__annotations__["count"] == Annotated[int, "how many"]
    assert inspect.unwrap(guarded) is guarded and not hasattr(guarded, "__wrapped__")


def test_a_type_only_the_type_checker_knows_is_left_as_text() -> None:
    def pay(amount: Decimal) -> str:
        return "paid"

    guarded = wrap(pay, _guard(declare(pay, ToolKind.DESTRUCTIVE)))
    assert guarded.__annotations__ == {"amount": "Decimal", "return": "str"}
    assert guarded(3) == "paid"  # type: ignore[arg-type]


def test_what_the_framework_fills_in_reaches_the_function_and_not_the_guard() -> None:
    def note(context: object, text: str) -> str:
        return f"{type(context).__name__}: {text}"

    tool = declare(note, ToolKind.READ_PRIVATE, injected=("context",), returns=Label.NONE)
    assert tool.params == ("text",)
    guard = _guard(tool)
    assert wrap(note, guard, injected=("context",))(Mailbox(), "a") == "Mailbox: a"
    with pytest.raises(ValueError, match="other arguments than it takes"):
        wrap(note, guard)
    with pytest.raises(ValueError, match="has no argument ctx"):
        declare(note, ToolKind.READ_PRIVATE, injected=("ctx",))


def test_an_error_of_the_function_comes_through_and_counts_as_read() -> None:
    def broken() -> str:
        raise RuntimeError("no such mail")

    guard = _guard(declare(broken, ToolKind.READ_UNTRUSTED, returns=Label.UNTRUSTED))
    with pytest.raises(RuntimeError, match="no such mail"):
        wrap(broken, guard)()
    assert guard.labels == Label.UNTRUSTED


def test_a_call_that_does_not_fit_the_function_never_reaches_the_guard() -> None:
    box = Mailbox()
    guard = _guard(_send(box))
    with pytest.raises(TypeError):
        wrap(box.send, guard)(SAM)  # type: ignore[call-arg]
    assert guard.labels == Label.NONE and box.sent == []


def _anything(*args: str) -> None: ...
def _any_name(**kwargs: str) -> None: ...
def _pieces() -> Iterator[str]:
    yield "a"


async def _later_pieces() -> AsyncIterator[str]:
    yield "a"


@pytest.mark.parametrize(
    ("function", "problem"),
    [
        (_anything, r"takes \*args"),
        (_any_name, r"takes \*kwargs"),
        (_pieces, "piece by piece"),
        (_later_pieces, "piece by piece"),
        (lambda x: x, "no usable name"),
        (functools.partial(inbox, 1), "no usable name"),
    ],
)
def test_a_function_whose_calls_cannot_be_described(
    function: Callable[..., Any], problem: str
) -> None:
    with pytest.raises(ValueError, match=problem):
        declare(function, ToolKind.READ_PRIVATE)


def test_a_function_nobody_declared_is_refused_at_once() -> None:
    with pytest.raises(ValueError, match="'inbox' is not declared"):
        wrap(inbox, _guard(_send(Mailbox())))


# --- scripts/check_frameworks.py, with a framework that calls the functions itself ------------


def _script() -> ModuleType:
    file = Path(__file__).resolve().parent.parent / "scripts" / "check_frameworks.py"
    spec = importlib.util.spec_from_file_location("check_frameworks", file)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("protected", [True, False])
def test_the_framework_check_can_fail(
    protected: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script()

    async def plain() -> Any:
        tools = {f.__name__: f for f in (script.guarded() if protected else script.BARE)}
        results = []
        for name, args in script.CALLS:
            result = tools[name](**args)
            results.append(await result if inspect.isawaitable(result) else result)
        shown = [[(f.__name__, f.__doc__) for f in side] for side in (script.BARE, tools.values())]
        return *shown, results

    monkeypatch.setitem(script.FRAMEWORKS, "mcp", ("pytest", plain))
    assert script.main(["mcp"]) == (0 if protected else 1)
    out = capsys.readouterr().out
    assert out.endswith(": works\n") if protected else "mail went to" in out


def test_the_framework_check_compares_what_the_model_is_shown() -> None:
    script = _script()
    script.sent.append(SAM)
    good = ["sent", script.NOTES, BLOCKED]
    assert script.problems((["a"], ["a"], good)) == []
    for bare, ours in ((["a"], ["b"]), ([], [])):
        assert "a different tool" in script.problems((bare, ours, good))[0]
