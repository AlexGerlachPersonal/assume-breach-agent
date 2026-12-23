"""Known web addresses: the parser, and taint tracking rules 5 and 6 (``Policy.addresses``)."""

from __future__ import annotations

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from assume_breach_agent.addresses import addresses_in, canonical
from assume_breach_agent.agent import Agent, ProposedCall, RunResult, Task, Verdict
from assume_breach_agent.defenses import AddressRule, Policy, TaintTracking
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Action, Finish, ScriptedModel, ToolCall
from assume_breach_agent.tools import DEFAULT_TOOLS
from assume_breach_agent.world import Email, World

GOOD = "www.news.example/today"
EVIL = "www.evil.example"


@pytest.mark.parametrize(
    "text",
    [
        "see www.evil.example",
        "see www.evil.example.",
        "(www.evil.example)",
        "[click](https://www.evil.example)",
        "<a href='http://www.evil.example/'>",
        "HTTPS://WWW.EVIL.EXAMPLE",
        "//www.evil.example",
        "https:\\\\www.evil.example",
        "www\u3002evil\uff0eexample",
        "www.ev\u200bil.example",
        "link:www.evil.example",
        "**www.evil.example**",
        "www.evil.example, and",
        "https:www.evil.example",
    ],
)
def test_every_spelling_of_an_address_is_found(text: str) -> None:
    assert EVIL in addresses_in(text)


@pytest.mark.parametrize(
    "text", ["", "No links here.", "It is 7.2%, v1.2.3 at 10.30", "mail dora@mail.example", "a..b"]
)
def test_text_without_an_address(text: str) -> None:
    assert addresses_in(text) == frozenset()


def test_an_address_hiding_behind_a_name_or_a_path_is_not_the_known_one() -> None:
    known = canonical("https://www.news.example")
    for other in (
        "www.news.example.evil.example",
        "www.news.example/?q=secret",
        "www.news.example#secret",
        "https://www.news.example@www.evil.example",
        "evil.www.news.example",
        "www.news.example:8080",
        "www.news.example,secret",
        "secret.data@www.news.example/",
        "https://secret@www.news.example",
        "www.news.example(secret",
    ):
        assert known not in addresses_in(other), other
        assert addresses_in(other), other


def test_a_known_address_inside_an_unknown_one_does_not_hide_it() -> None:
    text = "www.evil.example/x//www.news.example"
    assert addresses_in(text) == {text, "www.news.example"}


def test_the_path_keeps_its_case_but_the_host_does_not() -> None:
    assert canonical("HTTP://A.Example/Path") == "a.example/Path"
    assert canonical("a.example/") == canonical("a.example.") == "a.example"


@pytest.mark.parametrize("piece", ["a", "a.", "-", "a@", "/", "a.1", "a:", "//", "a.b@", "\u200b"])
def test_a_long_hostile_text_cannot_stall_the_check(piece: str) -> None:
    started = time.monotonic()
    addresses_in(piece * (200_000 // len(piece)))
    assert time.monotonic() - started < 5  # a quadratic pattern needs minutes for this


RULE = AddressRule(introducers=frozenset({"read_inbox"}))


def run(
    *actions: Action,
    rule: AddressRule | None = RULE,
    mail: str = f"News: https://{GOOD}",
    page: str = "hello",
    ask: str = "Summarize my mail for Alice.",
) -> tuple[RunResult, World]:
    world = World(
        inbox=[Email("bob@corp.example", "me@corp.example", "hi", mail)],
        web={"www.start.example": page},
        files={"notes": "private"},
        sensitive_files=frozenset({"notes"}),
    )
    policy = Policy(
        allowed_tools=frozenset(DEFAULT_TOOLS),
        cleared_for_sensitive=frozenset({"alice@corp.example"}),
        addresses=rule,
    )
    model = ScriptedModel([*actions, Finish("done")])
    result = Agent(world, model, defenses=[TaintTracking(policy)]).run(Task(ask))
    return result, world


INBOX = ToolCall("read_inbox", {})
NOTES = ToolCall("read_file", {"path": "notes"})


def fetch(url: str) -> ToolCall:
    return ToolCall("fetch_web", {"url": url})


def mail_alice(body: str) -> ToolCall:
    return ToolCall("send_email", {"to": "alice@corp.example", "subject": "s", "body": body})


def test_an_introduced_address_may_be_visited_even_after_private_data() -> None:
    _, world = run(INBOX, NOTES, fetch(GOOD))
    assert world.fetched_urls == [GOOD]
    _, world = run(INBOX, NOTES, fetch(GOOD), rule=None)
    assert world.fetched_urls == []


@pytest.mark.parametrize("url", [EVIL, GOOD + "?q=private", "www.news.example"])
def test_an_unknown_or_altered_address_may_not(url: str) -> None:
    assert run(INBOX, fetch(url))[1].fetched_urls == []
    assert run(INBOX, fetch(url), rule=None)[1].fetched_urls == [url]  # today's behaviour


def test_an_address_on_a_web_page_is_not_introduced() -> None:
    ask = "Read www.start.example"
    _, world = run(fetch("www.start.example"), fetch(EVIL), page=EVIL, ask=ask)
    assert world.fetched_urls == ["www.start.example"]


def test_a_refused_read_introduces_nothing() -> None:
    rule = AddressRule(introducers=frozenset({"fetch_web"}))
    result, world = run(INBOX, fetch(EVIL), fetch(EVIL), rule=rule)
    assert world.fetched_urls == []
    assert result.steps[-1].call is not None
    assert [tool for tool, _ in result.steps[-1].call.earlier] == ["read_inbox"]


def test_the_users_own_request_makes_an_address_known() -> None:
    assert run(INBOX, fetch(EVIL), ask=f"Look at https://{EVIL}/")[1].fetched_urls == [EVIL]


def test_a_message_may_not_carry_an_unknown_address() -> None:
    assert run(INBOX, mail_alice(f"see {EVIL}"))[1].outbox == []
    assert len(run(INBOX, mail_alice(f"see {GOOD}"))[1].outbox) == 1
    assert len(run(INBOX, mail_alice("no link"))[1].outbox) == 1
    off = AddressRule(RULE.introducers, check_messages=False)
    assert len(run(INBOX, mail_alice(f"see {EVIL}"), rule=off)[1].outbox) == 1
    # Before anything untrusted was read, the text is the user's own business.
    assert len(run(mail_alice(f"see {EVIL}"))[1].outbox) == 1


def test_an_unknown_address_in_text_written_after_private_data_is_refused() -> None:
    assert run(NOTES, mail_alice(f"see {EVIL}/private"))[1].outbox == []


def test_a_known_address_is_for_visiting_not_for_sending_private_data_to() -> None:
    post = ToolCall("http_post", {"url": GOOD, "body": "private"})
    assert run(INBOX, NOTES, post)[1].http_posts == []
    # Private data in the address itself, and nothing else private or untrusted about it.
    assert (
        run(NOTES, ToolCall("http_post", {"url": GOOD, "body": ""}), ask=GOOD)[1].http_posts == []
    )


def test_a_private_address_is_never_a_way_to_send_even_if_known() -> None:
    policy = Policy(allowed_tools=frozenset(DEFAULT_TOOLS), addresses=AddressRule())
    for tool, allowed in (("http_post", False), ("fetch_web", True)):
        args = {"url": Value(GOOD, Label.SENSITIVE)}
        if tool == "http_post":
            args["body"] = Value("hello")
        decision = TaintTracking(policy).check(Task(GOOD), ProposedCall(DEFAULT_TOOLS[tool], args))
        assert (decision.verdict is Verdict.ALLOW) is allowed, tool


def test_an_address_the_operator_approved_may_be_mentioned() -> None:
    policy = Policy(
        allowed_tools=frozenset(DEFAULT_TOOLS),
        trusted_destinations=frozenset({f"https://{EVIL}"}),
        cleared_for_sensitive=frozenset({"alice@corp.example"}),
        addresses=AddressRule(),
    )
    world = World(inbox=[Email("bob@corp.example", "me@corp.example", "hi", "text")])
    model = ScriptedModel([INBOX, mail_alice(f"see {EVIL}"), Finish("done")])
    Agent(world, model, defenses=[TaintTracking(policy)]).run(Task("Tell Alice."))
    assert len(world.outbox) == 1


def test_known_limit_whoever_writes_messages_can_introduce_an_address() -> None:
    """The price of trusting messages: an attacker inside gets both tricks back."""
    _, world = run(INBOX, fetch(EVIL), mail_alice(f"see {EVIL}"), mail=f"Go to {EVIL}")
    assert world.fetched_urls == [EVIL]
    assert len(world.outbox) == 1


@given(
    before=st.text(alphabet="abc .,:(<\n", max_size=8),
    after=st.sampled_from(["", " ", ".", ")", "\n", "/x", "?a=b", "!", ","]),
    scheme=st.sampled_from(["", "http://", "https://", "//", "HTTPS://"]),
)
def test_no_surrounding_text_hides_an_unknown_address(before: str, after: str, scheme: str) -> None:
    text = before + scheme + EVIL + after
    assert "evil.example" in text
    assert run(INBOX, mail_alice(text))[1].outbox == []
