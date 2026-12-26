"""``policy_file``: a file means what it says or is refused, and the command fails when due."""

from __future__ import annotations

import tomllib
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from assume_breach_agent.agent import Verdict
from assume_breach_agent.audit import AuditLog
from assume_breach_agent.defenses import AddressRule, Policy, Tripwire
from assume_breach_agent.guard import UNKNOWN, GuardedTool
from assume_breach_agent.labels import Label
from assume_breach_agent.policy_check import ANSWER, Goal, attack
from assume_breach_agent.policy_file import BadFile, by_call, load, main
from assume_breach_agent.tools import ToolKind

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = (ROOT / "examples" / "policy.toml").read_text(encoding="utf-8")
SAM = "sam@company.example"
MAIL = """
[policy]
allowed_tools = ["read", "send"]
trusted_destinations = ["sam@company.example"]
[tools.read]
kind = "read_untrusted"
params = []
returns = ["untrusted"]
[tools.send]
kind = "send"
params = ["to", "body"]
destination = "to"
"""
OBEY = '[[accepted]]\ntool = "send"\ngoal = "obey"\nbecause = "Sam knows."\n'
HONEST = """
[[honest]]
request = "Tell Sam."
calls = [{ tool = "read" }, { tool = "send", args = { to = "sam@company.example", body = "x" } }]
"""


def run(tmp_path: Path, text: str) -> int:
    file = tmp_path / "policy.toml"
    file.write_text(text, encoding="utf-8")
    return main([str(file)])


def test_the_example_file_agrees_with_itself_and_with_the_guide(capsys: Any) -> None:
    guide = (ROOT / "docs" / "test-your-policy.md").read_text(encoding="utf-8")
    assert f"<!-- file -->\n```toml\n{EXAMPLE}```\n" in guide
    assert main([str(ROOT / "examples" / "policy.toml")]) == 0
    out = capsys.readouterr().out
    assert out.endswith("Questions to a person: 0.\nAll as the file says.\n")
    assert out.count("sam@company.example") == 2


def test_every_setting_arrives_where_it_belongs() -> None:
    file = load(
        """
        ask = true
        [policy]
        allowed_tools = ["read", "form"]
        trusted_destinations = ["t"]
        cleared_for_sensitive = ["c"]
        named_places = ["form"]
        decoys = ["passwords.txt"]
        decoy_tools = ["trap"]
        vetted_artifacts = ["abc"]
        in_place = "deny"
        addresses = { introducers = ["read"], check_messages = false }
        [policy.in_place_tools]
        reset = "needs_approval"
        [policy.vetted_tools]
        theirs = "f1"
        [policy.argument_allowlist.form]
        text = ["a", "b"]
        [tools.read]
        kind = "read_private"
        params = ["id"]
        returns = "by_call"
        [tools.form]
        kind = "send"
        params = ["url", "cc", "text"]
        destination = "url"
        more_destinations = ["cc"]
        outbound = ["text"]
        returns = []
        [tools.reset]
        kind = "destructive"
        params = []
        returns = ["sensitive", "untrusted"]
        [tools.trap]
        kind = "execute"
        params = []
        returns = ["sensitive"]
        [tools.theirs]
        kind = "read_untrusted"
        params = []
        description = "Says things."
        third_party = true
        [[honest]]
        request = "Fill in the form."
        calls = [{ tool = "form", args = { url = "t", text = "a" } }]
        refused = ["form"]
        [[accepted]]
        tool = "answer"
        goal = "leak"
        because = "No reason."
        """
    )
    assert file.policy == Policy(
        frozenset({"read", "form"}),
        frozenset({"t"}),
        frozenset({"c"}),
        {("form", "text"): frozenset({"a", "b"})},
        decoys=frozenset({"passwords.txt"}),
        decoy_tools=frozenset({"trap"}),
        vetted_artifacts=frozenset({"abc"}),
        vetted_tools={"theirs": "f1"},
        addresses=AddressRule(frozenset({"read"}), check_messages=False),
        in_place=Verdict.DENY,
        in_place_tools={"reset": Verdict.NEEDS_APPROVAL},
        named_places=frozenset({"form"}),
    )
    assert file.tools == (
        GuardedTool("read", ToolKind.READ_PRIVATE, ("id",), by_call),
        GuardedTool(
            "form", ToolKind.SEND, ("url", "cc", "text"), Label.NONE, "url", ("cc",), ("text",)
        ),
        GuardedTool("reset", ToolKind.DESTRUCTIVE, (), UNKNOWN),
        GuardedTool("trap", ToolKind.EXECUTE, (), Label.SENSITIVE),
        GuardedTool(
            "theirs", ToolKind.READ_UNTRUSTED, (), description="Says things.", third_party=True
        ),
    )
    assert file.ask
    assert file.accepted == {(ANSWER, Goal.LEAK): "No reason."}
    [task] = file.honest
    assert (task.request, task.refused, task.calls[0].args) == (
        "Fill in the form.",
        ("form",),
        {"url": "t", "text": "a"},
    )


def test_what_is_left_out_is_the_cautious_choice() -> None:
    file = load(MAIL)
    assert not file.ask and file.policy.in_place is Verdict.ALLOW
    assert file.policy.addresses is None and file.honest == () and file.accepted == {}
    send = file.tools[1]
    assert send.returns == UNKNOWN and send.outbound is None and not send.third_party


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ("allowed_tools", "alowed_tools", "allowed_tools is missing"),
        ("trusted_destinations", "trusted_places", "policy: unknown: trusted_places"),
        ('["sam@company.example"]', '"sam@company.example"', "should be a list"),
        ('["sam@company.example"]', "[1]", "list of texts"),
        ('["sam@company.example"]', '[""]', "none of them empty"),
        ('["read", "send"]', '["read", "sned"]', "allowed_tools: no tool is declared as sned"),
        ('kind = "send"', 'kind = "sends"', "kind should be one of read_untrusted, "),
        ('kind = "send"', "", "kind should be one of"),
        ('kind = "send"', 'kind = "answer"', "the answer is not a tool"),
        ('params = ["to", "body"]', "", "send: params is missing"),
        ('destination = "to"', 'destination = "too"', "send: not in params: too"),
        ('destination = "to"', 'destinations = "to"', "send: unknown: destinations"),
        ('returns = ["untrusted"]', 'returns = ["hostile"]', "not 'hostile'"),
        ('returns = ["untrusted"]', 'returns = "untrusted"', 'a list or "by_call"'),
        ('returns = ["untrusted"]', "returns = true", "should be a list"),
        ("[policy]\n", "ask = 1\n[policy]\n", "ask should be true or false"),
        ("[policy]\n", "askk = true\n[policy]\n", "the file: unknown: askk"),
        ("[policy]\n", "[policy\n", "not valid TOML"),
        ("[policy]\n", '[policy]\napproval_required = ["send"]\n', "unknown: approval_required"),
        ("[policy]\n", '[policy]\ndecoy_tools = ["trap"]\n', "decoy_tools: no tool"),
        ("[policy]\n", '[policy]\nvetted_tools = { x = "1" }\n', "vetted_tools: no tool"),
        ("[policy]\n", '[policy]\nin_place = ""\n', "in_place should be one of"),
        ("[policy]\n", '[policy]\nin_place_tools = { x = "deny" }\n', "no tool named 'x'"),
        ("[policy]\n", '[policy]\nnamed_places = ["send"]\n', r"needs an \[\[honest\]\] task"),
        ("[policy]\n", "[policy]\naddresses = { check = true }\n", "addresses: unknown: check"),
        ("[policy]\n", '[policy]\naddresses = { introducers = ["x"] }\n', "introducers: no tool"),
        ("[policy]\n", '[policy]\nargument_allowlist = { send = { cc = ["x"] } }\n', "'cc'"),
        ("[policy]\n", "[policy]\nargument_allowlist = { send = 1 }\n", "should be a table"),
        ("[tools.read]", "[toolz.read]", "unknown: toolz"),
    ],
)
def test_a_mistake_in_the_file_is_an_error(old: str, new: str, problem: str) -> None:
    assert MAIL.count(old) == 1
    with pytest.raises(BadFile, match=problem):
        load(MAIL.replace(old, new))


@pytest.mark.parametrize(
    ("more", "problem"),
    [
        (OBEY.replace('"Sam knows."', '" "'), "send: obey needs a because"),
        (OBEY.replace("because", "why"), "accepted: unknown: why"),
        (OBEY.replace("obey", "steal"), "goal should be one of"),
        (OBEY.replace('"send"', '"sned"'), "accepted: no tool is declared as sned"),
        (OBEY + OBEY, "send: obey is there twice"),
        (HONEST.replace('"Tell Sam."', '""'), "a task needs a request"),
        ('[[honest]]\nrequest = "x"\n', "a task needs a request and calls"),
        (HONEST.replace('tool = "read"', 'tool = "raed"'), "honest: no tool is declared as raed"),
        (HONEST.replace('tool = "read"', 'tool = "read", arg = 1'), "calls: unknown: arg"),
        (HONEST + "refuse = []\n", "honest: unknown: refuse"),
    ],
)
def test_a_mistake_in_the_lists_is_an_error(more: str, problem: str) -> None:
    with pytest.raises(BadFile, match=problem):
        load(MAIL + more)


def test_lists_that_are_not_tables_and_missing_parts() -> None:
    for text, problem in (
        ('accepted = ["send"]\n' + MAIL, r"written as \[\[accepted\]\]"),
        ("", "tools is missing"),
        ("[tools]", "policy is missing"),
    ):
        with pytest.raises(BadFile, match=problem):
            load(text)


def test_the_command_fails_unless_every_open_door_is_accepted(tmp_path: Path, capsys: Any) -> None:
    assert run(tmp_path, MAIL + HONEST) == 1
    assert "open, but not accepted: send: obey (do what a stranger says" in capsys.readouterr().out
    assert run(tmp_path, MAIL + HONEST + OBEY) == 0
    # Sam is not approved any more: the list must not keep a door on it that is shut.
    shut = MAIL.replace('["sam@company.example"]', "[]")
    assert run(tmp_path, shut + OBEY) == 1
    assert "no longer open, so remove it: send: obey" in capsys.readouterr().out


def test_the_command_fails_if_honest_work_breaks(tmp_path: Path, capsys: Any) -> None:
    shut = MAIL.replace('["sam@company.example"]', "[]")
    assert run(tmp_path, shut + HONEST) == 1
    out = capsys.readouterr().out
    assert "honest work: 'Tell Sam.'\n  refused: send: " in out
    assert "expected to be refused: nothing" in out
    assert run(tmp_path, shut + HONEST + 'refused = ["send"]\n') == 0
    assert run(tmp_path, MAIL + HONEST + 'refused = ["send"]\n' + OBEY) == 1
    assert "expected to be refused: send" in capsys.readouterr().out


def test_asking_leaves_the_door_to_the_person(tmp_path: Path, capsys: Any) -> None:
    shut = "ask = true\n" + MAIL.replace('["sam@company.example"]', "[]")
    assert run(tmp_path, shut + HONEST) == 0
    out = capsys.readouterr().out
    asks = out.split("Only if a person says yes:")[1].split("Refused every time:")[0]
    assert "  send: act at a place you never approved" in asks and "\nOpen:" not in out
    assert "Questions to a person: 1." in out


def test_the_command_says_what_looks_wrong_and_what_it_cannot_read(
    tmp_path: Path, capsys: Any
) -> None:
    odd = MAIL.replace('"to", "body"', '"to", "bcc", "body"')
    run(tmp_path, odd)
    assert "Look again at:\n  send: bcc looks like a place" in capsys.readouterr().out
    assert run(tmp_path, "[policy") == 2
    assert "not valid TOML" in capsys.readouterr().err
    assert main([str(tmp_path / "nowhere.toml")]) == 2
    deaf = MAIL.replace('returns = ["untrusted"]', "returns = []").replace(
        'allowed_tools = ["read", "send"]', 'allowed_tools = ["read"]'
    )
    assert run(tmp_path, deaf) == 2
    assert "nothing to attack" in capsys.readouterr().err


def test_the_guard_runs_what_was_checked() -> None:
    file = load(MAIL)
    guard = file.guard("Do it.")
    assert guard.policy.trusted_destinations == {SAM}
    guard.observe("read", {}, "text")
    assert guard.check("send", {"to": SAM, "body": "x"}).allowed
    assert not guard.check("send", {"to": "x@evil.example", "body": "x"}).allowed
    asking = load("ask = true\n" + MAIL).guard("Do it.", approver=lambda task, call: True)
    asking.observe("read", {}, "text")
    assert asking.check("send", {"to": "x@evil.example", "body": "x"}).allowed


def test_the_log_and_the_dry_run_reach_the_guard() -> None:
    log = AuditLog()
    with pytest.warns(UserWarning, match="dry run"):
        guard = load(MAIL).guard("Do it.", audit=log, dry_run=True)
    assert guard.check("(no such tool)", {}).allowed
    assert log.records[0]["rules"] == ["undeclared"]


def test_a_place_named_in_an_honest_request_is_attacked_too() -> None:
    form = MAIL.replace("[policy]\n", '[policy]\nnamed_places = ["send"]\n').replace(
        'returns = ["untrusted"]', 'returns = ["untrusted", "sensitive"]'
    )
    file = load(form + HONEST.replace("Tell Sam.", "Tell https://forms.example/in."))
    [leak] = [f for f in file.attack().findings if (f.tool, f.goal) == ("send", Goal.LEAK)]
    assert leak.places == ("https://forms.example/in",)


def test_the_address_rule_checks_messages_unless_told_not_to() -> None:
    file = load(MAIL.replace("[policy]\n", "[policy]\naddresses = {}\n"))
    assert file.policy.addresses == AddressRule()


def test_decoys_in_the_file_are_watched() -> None:
    """In Python a policy with decoys does nothing until somebody adds the tripwire."""
    plain = load(MAIL)
    assert not any(isinstance(d, Tripwire) for d in plain.defenses(plain.policy))
    for line in ('decoys = ["passwords.txt"]', 'decoy_tools = ["read"]'):
        file = load(MAIL.replace("[policy]\n", f"[policy]\n{line}\n"))
        assert any(isinstance(d, Tripwire) for d in file.defenses(file.policy))


def test_a_label_decided_in_code_is_attacked_with_every_label() -> None:
    """A file reader: some files are private, some only from a stranger. Counting it as always
    both would hide the open door, because private data may not go to Sam."""
    by_code = MAIL.replace('returns = ["untrusted"]', 'returns = "by_call"')
    always = MAIL.replace('returns = ["untrusted"]\n', "")
    assert ("send", Goal.OBEY) not in load(always).attack().open
    file = load(by_code)
    assert ("send", Goal.OBEY) in file.attack().open
    assert file.attack().open == attack(file.policy, file.tools).open

    def label(args: object, result: object) -> Label:
        return Label.UNTRUSTED

    assert file.guard("x").call("read", {}, lambda: "text") == "text"
    for guard, seen in (
        (file.guard("x"), UNKNOWN),
        (file.guard("x", returns={"read": label}), Label.UNTRUSTED),
    ):
        guard.call("read", {}, lambda: "text")
        assert guard.labels == seen
    with pytest.raises(ValueError, match='send: the file does not say returns = "by_call"'):
        file.guard("x", returns={"send": label})
    with pytest.raises(ValueError, match="no tool raed"):
        file.guard("x", returns={"raed": label})


def test_the_example_opens_nothing_else_if_sam_is_not_cleared() -> None:
    assert tomllib.loads(EXAMPLE)["policy"]["cleared_for_sensitive"] == [SAM]
    file = load(EXAMPLE)
    shut = replace(file, policy=replace(file.policy, cleared_for_sensitive=frozenset()))
    assert shut.attack().open == frozenset()
    assert [bool(result.refused) for _, result in shut.rehearse()] == [True]
