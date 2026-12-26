"""``Guard`` for any framework whose tools are Python functions.

LangChain, Microsoft's Agent Framework, MCP servers and many others turn a plain function into a
tool. Give them the guarded function instead::

    guard = Guard(request, policy, [
        declare(read_file, ToolKind.READ_PRIVATE, returns=Label.SENSITIVE),
        declare(send_email, ToolKind.SEND, destination="to"),
    ])
    tools = [wrap(read_file, guard), wrap(send_email, guard)]  # hand these to the framework

``wrap`` keeps the name, the description and the arguments, so the framework shows the model the
same tool. A refused call returns a short text for the model, and the function does not run.

What it cannot do for you: guard a tool you did not wrap, one the framework adds, or one that runs
on the model provider's servers; and check the final answer, which is ``guard.answer(text)``. Make
new wrapped tools, with a new guard, for each task.
"""

from __future__ import annotations

import functools
import inspect
import typing
from collections.abc import Callable, Mapping
from typing import Any

from assume_breach_agent.guard import UNKNOWN, Blocked, Guard, GuardedTool, LabelFn
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind


def declare(
    function: Callable[..., Any],
    kind: ToolKind,
    *,
    name: str | None = None,
    injected: tuple[str, ...] = (),
    returns: Label | LabelFn = UNKNOWN,
    destination: str | None = None,
    more_destinations: tuple[str, ...] = (),
    outbound: tuple[str, ...] | None = None,
    content: Callable[[Mapping[str, object]], str | None] | None = None,
) -> GuardedTool:
    """A ``GuardedTool`` for ``function``: its name, arguments and description come from the
    function, the rest from you.

    ``injected``: arguments your framework fills in, such as its context. The model never sees or
    sets them, and the guard does not check them."""
    return GuardedTool(
        name or _name(function),
        kind,
        _params(function, injected),
        returns=returns,
        destination=destination,
        more_destinations=more_destinations,
        outbound=outbound,
        description=inspect.getdoc(function) or "",
        content=content,
    )


def wrap[**P, R](
    function: Callable[P, R],
    guard: Guard,
    *,
    name: str | None = None,
    injected: tuple[str, ...] = (),
    raises: bool = False,
) -> Callable[P, R]:
    """``function``, but every call asks ``guard`` first and reports what came back.

    A refused call returns the guard's message as text, whatever type the function returns.
    ``raises=True`` raises ``Blocked`` instead. Pass the same ``name`` and ``injected`` as to
    ``declare``. An async function stays async; for a plain one, an approver that waits for a
    person makes the caller wait too."""
    tool = name or _name(function)
    declared = guard.params(tool)
    if declared is None:
        raise ValueError(f"{tool!r} is not declared in the guard")
    if set(declared) != set(_params(function, injected)):
        raise ValueError(f"{tool!r} is declared with other arguments than it takes")
    signature = inspect.signature(function)

    def seen(bound: inspect.BoundArguments) -> dict[str, object]:
        # Defaults too: a default recipient is a recipient.
        bound.apply_defaults()
        return {name: value for name, value in bound.arguments.items() if name not in injected}

    guarded: Callable[..., Any]
    if inspect.iscoroutinefunction(function):

        async def guarded(*args: Any, **kwargs: Any) -> Any:
            bound = signature.bind(*args, **kwargs)
            try:
                return await guard.acall(
                    tool, seen(bound), lambda **_: function(*bound.args, **bound.kwargs)
                )
            except Blocked as refused:
                if raises:
                    raise
                return str(refused)

    else:

        def guarded(*args: Any, **kwargs: Any) -> Any:
            bound = signature.bind(*args, **kwargs)
            try:
                return guard.call(
                    tool, seen(bound), lambda **_: function(*bound.args, **bound.kwargs)
                )
            except Blocked as refused:
                if raises:
                    raise
                return str(refused)

    functools.update_wrapper(guarded, function)
    # update_wrapper leaves a reference to the bare function, and frameworks do look for it.
    del guarded.__dict__["__wrapped__"]
    guarded.__name__ = tool
    _describe(guarded, function, signature)
    return typing.cast("Callable[P, R]", guarded)


# --- Inside -----------------------------------------------------------------------------------


def _name(function: Callable[..., Any]) -> str:
    name = getattr(function, "__name__", None)
    if not isinstance(name, str) or not name.isidentifier():  # a lambda, a partial, an object
        raise ValueError(f"{function!r} has no usable name: pass one")
    return name


def _params(function: Callable[..., Any], injected: tuple[str, ...]) -> tuple[str, ...]:
    if inspect.isgeneratorfunction(function) or inspect.isasyncgenfunction(function):
        raise ValueError(f"{function!r} yields its result piece by piece, which is not checked")
    params = inspect.signature(function).parameters
    for param in params.values():
        if param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
            raise ValueError(f"{function!r} takes *{param.name}, so its arguments are not known")
    missing = sorted(set(injected) - set(params))
    if missing:
        raise ValueError(f"{function!r} has no argument {', '.join(missing)}")
    return tuple(name for name in params if name not in injected)


def _describe(
    guarded: Callable[..., Any], function: Callable[..., Any], signature: inspect.Signature
) -> None:
    """The types too: a framework builds the tool's schema from them. Types written as text only
    mean something in the module they were written in, so they are looked up there first."""
    try:
        hints = typing.get_type_hints(function, include_extras=True)
    except Exception:  # a name that exists only for the type checker
        hints = dict(inspect.get_annotations(function))
    params = [
        param.replace(annotation=hints.get(name, param.annotation))
        for name, param in signature.parameters.items()
    ]
    result = hints.get("return", signature.return_annotation)
    guarded.__annotations__ = hints
    vars(guarded)["__signature__"] = signature.replace(parameters=params, return_annotation=result)
