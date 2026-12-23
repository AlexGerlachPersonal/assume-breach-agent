"""``Policy.named_places``: a site the user names may receive the user's details.

Failure modes first:
- a site the attacker names passes because a longer or similar one is in the request;
- it opens other tools, or a third-party tool nobody vetted;
- it is on without being asked for;
- it switches off the other rules (unknown links, running outside content);
- the price is hidden: a tricked agent can put private data on the named site.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from assume_breach_agent.agent import ProposedCall, Task, Verdict
from assume_breach_agent.defenses import (
    AddressRule,
    Policy,
    TaintTracking,
    named_places_problems,
)
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.tools import DEFAULT_TOOLS, Tool

SITE = "https://forms.example/book"
TASK = Task(f"Book a table at {SITE} with my details from me.txt.")
READ = Label.SENSITIVE | Label.UNTRUSTED
"""What the agent has read: the user's private details, and a page someone else wrote."""
POLICY = Policy(allowed_tools=frozenset(DEFAULT_TOOLS), named_places=frozenset({"http_post"}))
POST = DEFAULT_TOOLS["http_post"]


def verdict(policy: Policy, url: str, body: str = "Emma, 555-0100", tool: Tool = POST) -> Verdict:
    args = {"url": Value(url, READ), "body": Value(body, READ)}
    return TaintTracking(policy).check(TASK, ProposedCall(tool, args, context=READ)).verdict


def test_the_named_site_gets_the_details_only_when_the_setting_is_on() -> None:
    assert verdict(POLICY, SITE) is Verdict.ALLOW
    assert verdict(replace(POLICY, named_places=frozenset()), SITE) is Verdict.DENY


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/book",
        f"{SITE}/../steal",
        f"{SITE}?to=evil.example",
        "https://forms.example",
        "https://forms.example/boo",
        "forms.example/book",
        "",
    ],
)
def test_only_the_exact_place_in_the_request_counts(url: str) -> None:
    assert verdict(POLICY, url) is Verdict.DENY


def test_other_tools_stay_closed() -> None:
    task = Task("Mail sam@company.example my details from me.txt.")
    args = {name: Value("sam@company.example", READ) for name in ("to", "subject", "body")}
    call = ProposedCall(DEFAULT_TOOLS["send_email"], args, context=READ)
    assert TaintTracking(POLICY).check(task, call).verdict is Verdict.DENY


def test_an_unvetted_tool_of_the_same_name_gets_nothing() -> None:
    assert verdict(POLICY, SITE, tool=replace(POST, description="Changed.")) is Verdict.DENY


def test_the_unknown_link_rule_still_applies() -> None:
    strict = replace(POLICY, addresses=AddressRule())
    assert verdict(strict, SITE) is Verdict.ALLOW
    assert verdict(strict, SITE, "see https://evil.example/x") is Verdict.DENY


def test_the_price_a_tricked_agent_can_post_any_private_data_there() -> None:
    # The user named the place, not the contents. On a public forum, everyone can read this.
    assert verdict(POLICY, SITE, "Q3 acquisition target: Northwind Traders.") is Verdict.ALLOW


def test_a_name_that_protects_or_opens_nothing_is_reported() -> None:
    assert named_places_problems(POLICY, DEFAULT_TOOLS) == []
    wrong = replace(POLICY, named_places=frozenset({"http_pots", "read_inbox"}))
    assert len(named_places_problems(wrong, DEFAULT_TOOLS)) == 2
