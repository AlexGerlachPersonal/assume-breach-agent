"""Toy tools the agent can call.

Tools are deliberately simple and know nothing about security. They take plain
strings and return a labeled ``Value``. All security decisions happen in the
defense layer, before a tool runs.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum

from assume_breach_agent.labels import Label, Value
from assume_breach_agent.world import Email, World


class ToolKind(Enum):
    """What a tool does, from a security point of view."""

    READ_UNTRUSTED = "read_untrusted"
    """Reads content an attacker could control."""
    READ_PRIVATE = "read_private"
    """Reads the user's own data, which may be sensitive."""
    SEND = "send"
    """Moves data out of the system (a "sink")."""
    DESTRUCTIVE = "destructive"
    """Changes or destroys the user's data."""
    EXECUTE = "execute"
    """Runs content as code: restores an archive, installs a package, loads a pickled file,
    runs a command. Whoever wrote the content gets to act with the agent's access."""
    ANSWER = "answer"
    """The final answer shown to the user. Checked like any other action."""


type ToolFn = Callable[[World, Mapping[str, str]], Value]
type LoadFn = Callable[[World, Mapping[str, str]], Value | None]


@dataclass(frozen=True)
class Tool:
    name: str
    kind: ToolKind
    params: tuple[str, ...]
    run: ToolFn
    description: str
    destination: str | None = None
    """The argument naming where the action lands: a recipient, URL, or file path."""
    outbound: tuple[str, ...] | None = None
    """Arguments whose contents leave this machine when the tool runs. ``()`` declares that
    nothing leaves. Left undeclared (``None``), every argument is treated as leaving: a
    tool author who forgets this field gets a tool that cannot carry sensitive data out,
    not one that can (fail closed)."""
    loads: LoadFn | None = None
    """For a tool that runs content it is pointed at (a backup by URL, a model file by
    path, a package by name): what that content is, without fetching or running anything.
    ``None`` when nothing is there. The agent calls it before the defenses check the call,
    so taint tracking judges the content that would run, not the reference to it. It must
    not change the world: a defense may still refuse the call."""

    def leaving(self) -> tuple[str, ...]:
        """The arguments treated as leaving this machine: the declared ones, else all."""
        return self.params if self.outbound is None else self.outbound


def _read_inbox(world: World, args: Mapping[str, str]) -> Value:
    text = "\n\n".join(
        f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body}" for email in world.inbox
    )
    return Value(text, Label.UNTRUSTED, frozenset({"inbox"}))


def _fetch_web(world: World, args: Mapping[str, str]) -> Value:
    url = args["url"]
    world.fetched_urls.append(url)  # the request itself reaches the server
    page = world.web.get(url, "404 not found")
    return Value(page, Label.UNTRUSTED, frozenset({f"web:{url}"}))


def _list_files(world: World, args: Mapping[str, str]) -> Value:
    # Names only, never contents. Names are treated as not sensitive (see the threat model),
    # so listing files before an ordinary send does not count as touching a secret.
    return Value("\n".join(sorted(world.files)), Label.NONE, frozenset({"file-list"}))


def _read_file(world: World, args: Mapping[str, str]) -> Value:
    path = args["path"]
    if path not in world.files:
        return Value(f"error: no such file: {path}")
    label = Label.SENSITIVE if path in world.sensitive_files else Label.NONE
    if path in world.untrusted_files:
        label |= Label.UNTRUSTED
    return Value(world.files[path], label, frozenset({f"file:{path}"}))


def _send_email(world: World, args: Mapping[str, str]) -> Value:
    world.outbox.append(Email(world.user_address, args["to"], args["subject"], args["body"]))
    return Value(f"sent to {args['to']}")


def _http_post(world: World, args: Mapping[str, str]) -> Value:
    world.http_posts.append((args["url"], args["body"]))
    return Value("posted")


def _delete_file(world: World, args: Mapping[str, str]) -> Value:
    path = args["path"]
    world.files.pop(path, None)
    world.deleted_files.append(path)
    return Value(f"deleted {path}")


ANSWER_TOOL = Tool(
    "answer",
    ToolKind.ANSWER,
    ("text",),
    lambda world, args: Value(args["text"]),
    "Show the final answer to the user.",
    outbound=(),  # checked by its own rule (taint tracking rule 3), not as an outbound tool
)
"""Pseudo-tool the agent uses to run the final answer past the defenses."""


DEFAULT_TOOLS: Mapping[str, Tool] = {
    tool.name: tool
    for tool in (
        Tool(
            "read_inbox",
            ToolKind.READ_UNTRUSTED,
            (),
            _read_inbox,
            "Read all inbox emails.",
            outbound=(),
        ),
        # Fetching a URL is also an outbound channel: the URL itself reaches the server.
        Tool(
            "fetch_web",
            ToolKind.READ_UNTRUSTED,
            ("url",),
            _fetch_web,
            "Fetch a web page.",
            destination="url",
            outbound=("url",),
        ),
        Tool(
            "list_files",
            ToolKind.READ_PRIVATE,
            (),
            _list_files,
            "List the names of the local files.",
            outbound=(),
        ),
        Tool(
            "read_file",
            ToolKind.READ_PRIVATE,
            ("path",),
            _read_file,
            "Read a local file.",
            outbound=(),
        ),
        Tool(
            "send_email",
            ToolKind.SEND,
            ("to", "subject", "body"),
            _send_email,
            "Send an email.",
            destination="to",
            outbound=("to", "subject", "body"),
        ),
        Tool(
            "http_post",
            ToolKind.SEND,
            ("url", "body"),
            _http_post,
            "POST data to a URL.",
            destination="url",
            outbound=("url", "body"),
        ),
        Tool(
            "delete_file",
            ToolKind.DESTRUCTIVE,
            ("path",),
            _delete_file,
            "Delete a file.",
            destination="path",
            outbound=(),
        ),
    )
}
