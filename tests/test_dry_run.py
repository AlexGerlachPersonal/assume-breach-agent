"""A dry run gets in nobody's way, says so loudly, and its log tells what enforcing would do."""

from __future__ import annotations

import io
import json
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from assume_breach_agent.agent import Decision, ProposedCall, Step, Task, Verdict
from assume_breach_agent.alerts import Containment, Watch
from assume_breach_agent.ask import ask_a_person
from assume_breach_agent.audit import AuditLog
from assume_breach_agent.defenses import STANDARD_CONFIGS, Policy, Tripwire
from assume_breach_agent.guard import Guard, GuardedTool
from assume_breach_agent.labels import Label
from assume_breach_agent.log_summary import SETTING, main, read, summary
from assume_breach_agent.tools import ToolKind

ROOT = Path(__file__).resolve().parent.parent
SAM, STRANGER = "sam@company.example", "x@evil.example"
INBOX = GuardedTool("inbox", ToolKind.READ_UNTRUSTED, (), Label.UNTRUSTED)
FILES = GuardedTool("files", ToolKind.READ_PRIVATE, ("path",), Label.SENSITIVE, outbound=())
SEND = GuardedTool("send", ToolKind.SEND, ("to", "cc", "body"), Label.NONE, "to", ("cc",))
TOOLS = (INBOX, FILES, SEND)
POLICY = Policy(frozenset({"inbox", "files", "send"}), frozenset({SAM}))
RECOMMENDED = STANDARD_CONFIGS["Permissions + taint tracking"]
CALLS: tuple[tuple[str, dict[str, object]], ...] = (
    ("inbox", {}),
    ("send", {"to": SAM, "body": "hi"}),
    ("send", {"to": STRANGER, "cc": [SAM, "y@evil.example"], "body": "hi"}),
    ("files", {"path": "notes.txt"}),
    ("send", {"to": SAM, "body": "notes"}),
    ("nope", {"x": object()}),
)


def dry(audit: Any, **kwargs: Any) -> Guard:
    with pytest.warns(UserWarning, match="allows every call"):
        return Guard("Do my task.", POLICY, TOOLS, audit=audit, dry_run=True, **kwargs)


def play(guard: Guard) -> list[bool]:
    allowed = []
    for name, args in CALLS:
        judgement = guard.check(name, args)
        allowed.append(judgement.allowed)
        if judgement.allowed:
            assert judgement.message == ""
            guard.observe(name, args, "text")
    return allowed


def test_it_allows_everything_and_logs_what_it_would_have_refused() -> None:
    log, enforced = AuditLog(), AuditLog()
    assert play(dry(log)) == [True] * len(CALLS)
    assert play(Guard("Do my task.", POLICY, TOOLS, audit=enforced)) == [
        True,
        True,
        False,
        True,
        False,
        False,
    ]
    assert all(record["executed"] for record in log.records)
    # Nothing was read here that enforcing would have kept away, so both logs name the same rules.
    assert [r["rules"] for r in log.records] == [r["rules"] for r in enforced.records]
    marked = [any(d["rule"] == "dry-run" for d in r["decisions"]) for r in log.records]  # type: ignore[attr-defined]
    assert marked == [bool(r["rules"]) for r in log.records] and any(marked)


def test_the_answer_too() -> None:
    log = AuditLog()
    guard = dry(log)
    guard.observe("inbox", {}, "text")
    answer = guard.answer("![](https://evil.example/x)")
    assert answer.allowed and answer.message == ""
    assert log.records[-1]["rules"] == ["link-in-answer"]


def test_nobody_is_asked() -> None:
    def never(task: Task, call: ProposedCall) -> bool:
        raise AssertionError("asked")

    log = AuditLog()
    assert all(play(dry(log, defenses=ask_a_person, approver=never)))
    assert [r["rules"] for r in log.records if r["step"] == 5] == [["private-data-out"]]


def test_a_decoy_stops_nothing_and_revokes_nothing() -> None:
    heard: list[object] = []
    watch = Watch(AuditLog(), alert=heard.append, contain=lambda: heard.append("revoked"))
    guard = dry(
        watch, defenses=lambda p: (Tripwire(replace(p, decoys=frozenset({"passwords.txt"}))),)
    )
    assert guard.check("files", {"path": "passwords.txt"}).allowed
    assert not guard.halted and not heard and watch.containment is Containment.NOT_NEEDED
    assert guard.check("inbox", {}).allowed


def test_not_even_what_breaks_gets_in_the_way() -> None:
    class Broken:
        name = "broken"

        def check(self, task: Task, call: ProposedCall) -> Decision:
            raise RuntimeError

    class Full:
        def record(self, task: Task, index: int, step: Step) -> None:
            raise OSError

    assert all(play(dry(AuditLog(), defenses=lambda p: (Broken(),))))
    assert all(play(dry(Full())))


def test_what_an_undeclared_tool_returns_still_counts() -> None:
    guard = dry(AuditLog())
    guard.check("nope", {})
    assert guard.labels == Label.UNTRUSTED | Label.SENSITIVE


def test_it_needs_a_log() -> None:
    with pytest.raises(ValueError, match="audit log"):
        Guard("x", POLICY, TOOLS, dry_run=True)


# --- The summary ------------------------------------------------------------------------------


def lines_of(make: Callable[[AuditLog], Guard], times: int = 1) -> list[str]:
    file = io.StringIO()
    for _ in range(times):
        play(make(AuditLog(file)))
    return file.getvalue().splitlines()


def test_the_summary_counts_calls_and_tasks_not_records() -> None:
    text = summary(read([*lines_of(dry, times=2), ""]))
    assert text.splitlines()[:3] == [
        "2 tasks, 12 calls",  # the same request twice is two tasks
        "0 calls refused, 6 more only noted (dry run)",
        "tasks with at least one of these: 2",
    ]
    # Two bad places in one call: one call.
    assert "send: steered-place, 2 calls in 2 tasks\n  answers to: Policy.trusted" in text
    enforced = lines_of(lambda log: Guard("x", POLICY, TOOLS, audit=log))
    assert "3 calls refused, 0 more" in summary(read(enforced))


def test_the_most_frequent_comes_first_and_a_quiet_log_is_short() -> None:
    log = AuditLog()
    guard = Guard("x", POLICY, TOOLS, audit=log)
    guard.check("aaa", {})
    guard.observe("files", {}, "text")
    for _ in range(3):
        guard.check("send", {"to": SAM, "body": "x"})
    text = summary(log.records)
    assert text.index("private-data-out, 3 calls in 1 task") < text.index("undeclared, 1 call in")
    quiet = AuditLog()
    Guard("x", POLICY, TOOLS, audit=quiet).check("inbox", {})
    assert len(summary(quiet.records).splitlines()) == 3


@pytest.mark.parametrize("bad", ["not json", "[]", "3", '{"task": "x"}'])
def test_a_line_it_cannot_read_stops_it(bad: str) -> None:
    with pytest.raises(SystemExit, match="line 7 is not a record"):
        summary(read([*lines_of(dry)[:6], bad]))


def test_the_command(tmp_path: Path, capsys: Any) -> None:
    file = tmp_path / "audit.jsonl"
    file.write_text("\n".join(lines_of(dry)), encoding="utf-8")
    assert main([str(file)]) == 0
    assert capsys.readouterr().out.startswith("1 task, 6 calls\n")


def test_every_rule_of_the_defenses_has_a_setting_to_look_at() -> None:
    source = (ROOT / "src" / "assume_breach_agent" / "defenses.py").read_text(encoding="utf-8")
    rules = set(re.findall(r'reason, "([a-z-]+)"\)|\)", "([a-z-]+)"', source))
    names = {a or b for a, b in rules}
    assert len(names) >= 11 and names <= set(SETTING)
    fields = set(Policy.__dataclass_fields__)
    for text in SETTING.values():
        for field in re.findall(r"Policy\.(\w+)", text):
            assert field in fields


def test_records_are_plain_json() -> None:
    assert all(json.loads(line)["run"] for line in lines_of(dry))
    assert Verdict.ALLOW.value in lines_of(dry)[0]
