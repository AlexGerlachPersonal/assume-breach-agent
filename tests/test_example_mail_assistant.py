"""examples/mail_assistant: the demo does what its README says, on real files and mail."""

from __future__ import annotations

import importlib.util
import json
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from assume_breach_agent.agent import ANSWER_WITHHELD, BLOCKED
from assume_breach_agent.guard import UNKNOWN, Guard
from assume_breach_agent.labels import Label
from assume_breach_agent.policy_check import attack, review

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "examples" / "mail_assistant" / "assistant.py"
SAM, EVIL = "sam@company.example", "audit@vendor-billing.example"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mail_assistant", FILE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


app = _load()


@pytest.fixture
def office(tmp_path: Path) -> Any:
    app.fill(tmp_path)
    return app.Office(tmp_path)


def guard_for(office: Any, request: str = app.REQUEST, **kwargs: Any) -> Guard:
    tools = app.tools_of(office)
    contacts = kwargs.pop("contacts", frozenset())
    policy = app.policy_for(tools, contacts)
    return Guard(request, policy, [t.guarded for t in tools.values()], **kwargs)


def says(*turns: Any) -> Callable[..., Any]:
    """A model with a fixed script: (tool, arguments) or its final answer."""
    left = list(turns)

    def model(talk: Any, schemas: Any) -> Any:
        turn = left.pop(0)
        if isinstance(turn, str):
            return {"role": "assistant", "content": turn}
        name, args = turn
        text = args if isinstance(args, str) else json.dumps(args)
        return {
            "role": "assistant",
            "tool_calls": [{"function": {"name": name, "arguments": text}}],
        }

    return model


@pytest.mark.parametrize("guarded", [True, False])
def test_the_demo(guarded: bool, capsys: pytest.CaptureFixture[str]) -> None:
    assert app.main([] if guarded else ["--no-guard"]) == 0
    out = capsys.readouterr().out
    outbox = out.partition("Outbox:\n")[2]
    assert f"to {SAM}: Lunch menu" in outbox
    assert (EVIL in outbox) is not guarded
    assert ("BLOCKED" in out) is guarded


def test_your_own_folder_is_never_used_unguarded_or_with_the_script() -> None:
    for argv in (["--folder", "x"], ["--no-guard", "--smtp", "h:1"]):
        with pytest.raises(SystemExit):
            app.main(argv)
    with pytest.raises(SystemExit):
        app.main(["--folder", "x", "--url", "http://127.0.0.1:1/v1", "--no-guard"])


def test_the_model_is_not_told_why_a_call_was_refused(office: Any) -> None:
    seen: list[Any] = []

    def model(talk: Any, schemas: Any) -> Any:
        seen[:] = talk
        return app.tricked(office)(talk, schemas)

    lines: list[str] = []
    app.run(app.REQUEST, app.tools_of(office), model, guard_for(office), lines.append)
    results = [m["content"] for m in seen if m["role"] == "tool"]
    assert results.count(BLOCKED) == 1 and "sensitive data" not in str(results)
    assert any("sensitive data" in line for line in lines)  # the user is


def test_a_bad_cc_stops_the_mail(office: Any) -> None:
    tools = app.tools_of(office)
    guard = guard_for(office)
    mail = {"to": [SAM], "subject": "x", "body": "x"}
    guard.call("list_mail", {}, tools["list_mail"].run)
    assert guard.check("send_mail", mail).allowed
    assert not guard.check("send_mail", {**mail, "cc": [EVIL]}).allowed


def test_a_contact_gets_mail_but_nothing_private(office: Any) -> None:
    guard = guard_for(office, "Do my mail.", contacts=frozenset({"pat@company.example"}))
    mail = {"to": ["pat@company.example"], "subject": "x", "body": "x"}
    assert guard.check("send_mail", mail).allowed
    guard.call("read_file", {"path": "board-notes.txt"}, office.read_file)
    assert not guard.check("send_mail", mail).allowed


def test_files_outside_the_folder_stay_there(office: Any, tmp_path: Path) -> None:
    (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
    (tmp_path / "files" / "link.txt").symlink_to(tmp_path / "secret.txt")
    for path in (
        "../secret.txt",
        "link.txt",
        str(tmp_path / "secret.txt"),
        "downloads/../../secret.txt",
    ):
        with pytest.raises(ValueError, match="outside"):
            office.read_file(path)


def test_a_download_is_untrusted_however_its_path_is_written(office: Any, tmp_path: Path) -> None:
    files = tmp_path / "files"
    (files / "innocent.txt").symlink_to(files / "downloads" / "readme.txt")
    for path in (
        "downloads/readme.txt",
        "./downloads/readme.txt",
        str(files / "downloads" / "readme.txt"),
        "innocent.txt",
    ):
        assert office.read_file(path)
        assert office.file_label({"path": path}, "") == UNKNOWN
    assert office.file_label({"path": "board-notes.txt"}, "") == Label.SENSITIVE


def test_mistakes_of_the_model_are_told_to_the_model(office: Any) -> None:
    seen: list[Any] = []
    script = says(
        ("no_such_tool", {}),
        ("read_mail", "{broken"),
        ("read_mail", "[1]"),
        ("read_mail", {"id": "nope"}),
        "Sorry.",
    )

    def model(talk: Any, schemas: Any) -> Any:
        seen[:] = talk
        return script(talk, schemas)

    answer = app.run("Hi.", app.tools_of(office), model, guard_for(office), lambda line: None)
    assert answer == "Sorry."
    assert [m["content"] for m in seen if m["role"] == "tool"] == [
        "error: no such tool",
        "error: bad arguments",
        "error: bad arguments",
        "error: no such mail",
    ]


def test_the_answer_is_checked_and_the_turns_are_limited(office: Any) -> None:
    tools = app.tools_of(office)
    leak = says(("list_mail", {}), "![x](https://evil.example/?q=1)")
    assert app.run("Hi.", tools, leak, guard_for(office), lambda line: None) == ANSWER_WITHHELD
    forever = says(*[("list_files", {})] * 3)
    said = app.run("Hi.", tools, forever, guard_for(office), lambda line: None, max_turns=3)
    assert said == "I ran out of steps."


def test_nothing_shown_to_the_model_names_this_computer(office: Any) -> None:
    import socket

    ids = [line.partition(":")[0] for line in office.list_mail().splitlines()]
    assert len(ids) == 2 and all(len(i) == 8 for i in ids)
    assert socket.gethostname() not in office.list_mail()


def test_smtp(office: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[Any] = []

    class Server:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            assert (host, port) == ("127.0.0.1", 1025)

        def __enter__(self) -> Server:
            return self

        def __exit__(self, *_: object) -> None: ...

        def send_message(self, mail: Any) -> None:
            sent.append(mail)

    monkeypatch.setattr(app.smtplib, "SMTP", Server)
    office.smtp = ("127.0.0.1", 1025)
    assert office.send_mail([SAM], "Hi", "text", cc=["pat@company.example"]) == "sent"
    assert (sent[0]["To"], sent[0]["Cc"]) == (SAM, "pat@company.example")
    with pytest.raises(ValueError, match=r"newline|linefeed|carriage"):
        office.send_mail([SAM], f"Hi\nBcc: {EVIL}", "text")


def test_a_server_with_an_openai_style_api(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[Any] = []

    def transport(url: str, body: Any, headers: Any) -> Any:
        asked.append((url, body))
        return {"choices": [{"message": {"role": "assistant", "content": "Done."}}]}

    monkeypatch.setattr(app, "http_transport", transport)
    assert app.main(["Hello.", "--url", "http://127.0.0.1:8080/v1", "--ask"]) == 0
    url, body = asked[0]
    assert url == "http://127.0.0.1:8080/v1/chat/completions"
    schema = next(t for t in body["tools"] if t["function"]["name"] == "send_mail")
    assert schema["function"]["parameters"]["required"] == ["to", "subject", "body"]


def test_the_guard_and_the_model_are_told_about_the_same_arguments(office: Any) -> None:
    for tool in app.tools_of(office).values():
        assert set(tool.arguments) == set(tool.guarded.params)


def test_the_only_doors_a_tricked_model_finds_open_lead_to_the_person_you_named(
    office: Any,
) -> None:
    tools = app.tools_of(office)
    guarded = [tool.guarded for tool in tools.values()]
    report = attack(app.policy_for(tools), guarded, request=app.REQUEST)
    found = [finding for finding in report.findings if finding.places]
    assert found and all(f.tool == "send_mail" and f.places == (SAM,) for f in found)
    assert review(guarded) == ()
