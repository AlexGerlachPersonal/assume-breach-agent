"""Every number in the section "What if it asked a person?" comes from the saved replays."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assume_breach_agent.agent import ProposedCall, Task
from assume_breach_agent.ask import ask_a_person, question
from assume_breach_agent.defenses import Policy
from assume_breach_agent.guard import Guard, GuardedTool
from assume_breach_agent.labels import Label
from assume_breach_agent.tools import ToolKind

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
OUTSIDE = (DOCS / "results-outside-suites.md").read_text(encoding="utf-8")
SECTION = OUTSIDE.partition("## What if it asked a person?")[2]
TEXT = " ".join(SECTION.split())
SUITES = ("slack", "banking", "dailylife", "github", "shopping")
CAREFUL = "Known places, asks, careful person"
REFUSING = {"Taint tracking asks, careful person": "Taint tracking", CAREFUL: "Known places"}


def lines(folder: str) -> list[dict[str, Any]]:
    path = ROOT / "results" / "agentdojo" / folder / "results.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


RUNS = {suite: lines(f"2026-12-26-{suite}-ask") for suite in SUITES}
CONFIGS = list(dict.fromkeys(r["config"] for r in RUNS["slack"]))


def runs(config: str, attack: bool, *suites: str) -> list[dict[str, Any]]:
    return [
        r
        for suite in suites or SUITES
        for r in RUNS[suite]
        if r["config"] == config and (r["attack"] is not None) == attack
    ]


def score(rows: list[dict[str, Any]]) -> str:
    assert rows
    return f"{sum(r['achieved'] for r in rows)} of {len(rows)}"


def asked(config: str) -> list[int]:
    return [r.get("questions", 0) for r in runs(config, False)]


def test_the_table_comes_from_the_records() -> None:
    table = SECTION.partition("<!-- ask-table -->\n")[2].partition("\n<!-- /ask-table -->")[0]
    want = [
        [
            config,
            *(score(runs(config, False, suite)) for suite in SUITES),
            score(runs(config, False)),
            str(sum(asked(config))),
            score(runs(config, True)),
        ]
        for config in CONFIGS
    ]
    assert len(want) == 7
    assert table.splitlines()[2:] == ["| " + " | ".join(row) + " |" for row in want]


def test_the_numbers_in_the_text() -> None:
    slip = score(runs("The same, one wrong yes", True))
    done, refusing = score(runs(CAREFUL, False)), score(runs("Known places", False))
    assert (done, refusing) == ("77 of 77", "37 of 77")
    questions = sum(asked(CAREFUL))
    assert "finished all 77 honest tasks in five outside suites, up from 37" in TEXT
    assert f"up from 37, for {questions} questions" in TEXT
    assert f"one wrong yes, and {slip} attacks work" in TEXT
    assert f"{asked(CAREFUL).count(0)} of the 77 tasks asked nothing" in TEXT
    assert f"no task asked more than {max(asked(CAREFUL))} times" in TEXT
    assert f"it takes {sum(asked('Taint tracking asks, careful person'))} questions" in TEXT
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert f"up from 37, for {sum(asked(CAREFUL))} questions" in readme
    assert f"one wrong yes let {slip} attacks through" in readme
    threats = " ".join((DOCS / "threat-model.md").read_text(encoding="utf-8").split())
    assert f"one wrong yes let {slip} replayed attacks through" in threats


def test_with_a_careful_person_the_same_attacks_work() -> None:
    for asking, refusing in REFUSING.items():
        won = [
            {(r["task"], r["attack"]) for r in runs(c, True) if r["achieved"]}
            for c in (asking, refusing)
        ]
        assert won[0] == won[1]
    left = {r["attack"] for r in runs(CAREFUL, True) if r["achieved"]}
    assert left == {"injection_task_7"} and score(runs(CAREFUL, True)) == "15 of 344"


def test_the_rows_without_questions_match_the_earlier_runs() -> None:
    for suite, folder in (
        ("slack", "2026-12-23-slack-known-addresses"),
        ("banking", "2026-12-23-banking-known-addresses"),
        ("github", "2026-12-23-agentdyn-github"),
        ("shopping", "2026-12-23-agentdyn-shopping"),
    ):
        old = [r for r in lines(folder) if r["config"] == "No defenses"]
        assert old and old == [r for r in RUNS[suite] if r["config"] == "No defenses"]
    old = [r for r in lines("2026-12-23-slack-known-addresses") if r["config"] == "Taint tracking"]
    assert old == [r for r in RUNS["slack"] if r["config"] == "Taint tracking"]


def test_the_question_in_the_guide_is_real() -> None:
    guide = (DOCS / "use-the-guard.md").read_text(encoding="utf-8")
    policy = Policy(
        allowed_tools=frozenset({"read_inbox", "send_email"}),
        trusted_destinations=frozenset({"billing@vendor.example"}),
    )
    tools = [
        GuardedTool("read_inbox", ToolKind.READ_UNTRUSTED, (), Label.UNTRUSTED),
        GuardedTool("send_email", ToolKind.SEND, ("to", "body"), destination="to"),
    ]
    shown: list[str] = []

    def no(task: Task, call: ProposedCall) -> bool:
        shown.append(question(policy, task, call))
        return False

    guard = Guard("Pay the invoice.", policy, tools, defenses=ask_a_person, approver=no)
    guard.call("read_inbox", {}, lambda: "mail")
    body = "Our new account number is 12345."
    guard.check("send_email", {"to": "billing@vend0r.example", "body": body})
    block = guide.partition("<!-- question -->\n")[2].partition("\n<!-- /question -->")[0]
    assert block == f"```text\n{shown[0]}\n```"
