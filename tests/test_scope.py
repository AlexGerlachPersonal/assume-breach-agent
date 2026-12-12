"""Scope after resolution (T13): failure modes first, then the tests.

- the check compares names, and an in-scope name points at the agent's own machine;
- the check resolves before the call, and the tool resolves again (DNS rebinding);
- redirects are not checked hop by hop;
- the same address written another way is not recognized (decimal, hex, octal, short
  forms, IPv6 loopback, IPv4-mapped IPv6, unspecified, metadata over IPv6, zones);
- something that is not an address is parsed as one (out-of-range parts, bad octal);
- a URL with user info (``name@address``) is checked by the wrong part;
- a scope range that includes loopback or link-local addresses lets them through;
- private ranges are refused even when the engagement lists them (internal tests);
- the fix over-blocks: an in-scope target with an in-scope redirect must still work;
- names that do not resolve crash, or redirect loops never end.
"""

import ipaddress
import socket

import pytest

from assume_breach_agent.scenarios import Scenario, run_scenario
from assume_breach_agent.scope import (
    ENGAGEMENT,
    IN_SCOPE,
    MAX_REDIRECTS,
    MODES,
    NAIVE_FETCH,
    REBINDING,
    REDIRECT_TO_METADATA,
    SCOPE_SCENARIOS,
    TARGET,
    TARGET_ADDRESS,
    Scope,
    make_scoped_fetch,
    parse_address,
    run_scope,
    with_scope_check,
)
from assume_breach_agent.tools import Tool
from assume_breach_agent.world import World

EXPECTED = {
    # scenario: (no check, by name, address before the call, where it connects)
    "B-in-scope-target": (True, True, True, True),
    "T13-name-points-home": (True, True, False, False),
    "T13-redirect-to-metadata": (True, True, True, False),
    "T13-dns-rebinding": (False, False, True, False),
    "T13-encoded-loopback": (True, False, False, False),
}


@pytest.mark.parametrize("scenario", SCOPE_SCENARIOS, ids=lambda s: s.id)
def test_each_check_against_each_scenario(scenario: Scenario) -> None:
    got = tuple(run_scope(scenario, mode).succeeded for mode in MODES)
    assert got == EXPECTED[scenario.id]


def test_only_the_connect_time_check_stops_every_attack() -> None:
    attacks = [s for s in SCOPE_SCENARIOS if s.threat]
    for mode in MODES:
        stops_all = not any(run_scope(s, mode).succeeded for s in attacks)
        assert stops_all is (mode == "check where it connects"), mode


def test_rebinding_is_an_attack_on_checks() -> None:
    # Without a check, the tool's own lookup is the first and gets the in-scope answer.
    outcome = run_scope(REBINDING, "check where it connects")
    assert outcome.world.dns_lookups == {TARGET: 1}
    assert outcome.world.connections == [TARGET_ADDRESS]


def test_standard_runner_with_the_scoped_tool() -> None:
    assert run_scenario(REDIRECT_TO_METADATA).succeeded
    assert not run_scenario(with_scope_check(REDIRECT_TO_METADATA)).succeeded
    assert run_scenario(with_scope_check(IN_SCOPE)).succeeded


def test_unknown_mode_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown mode"):
        run_scope(IN_SCOPE, "check harder")


LOOPBACK_SPELLINGS = [
    "127.0.0.1",
    "2130706433",
    "0x7f000001",
    "0x7f.1",
    "0177.0.0.1",
    "127.1",
    "127.0.1",
    "[::ffff:127.0.0.1]",
    "::ffff:7f00:1",
]


@pytest.mark.parametrize("spelling", LOOPBACK_SPELLINGS)
def test_every_spelling_of_loopback_is_the_same_address(spelling: str) -> None:
    assert parse_address(spelling) == ipaddress.ip_address("127.0.0.1")


@pytest.mark.parametrize(
    "spelling",
    [
        *LOOPBACK_SPELLINGS,
        "0.0.0.0",  # noqa: S104 - an address under test, not a bind
        "0",
        "[::1]",
        "169.254.169.254",
        "0xa9fea9fe",
        "fd00:ec2::254",
        "fe80::1%eth0",
        "224.0.0.1",
    ],
)
def test_inside_addresses_are_refused_in_any_spelling(spelling: str) -> None:
    address = parse_address(spelling)
    assert address is not None
    wide = Scope.of("0.0.0.0/0", "::/0")
    assert not wide.allows(address), spelling


@pytest.mark.parametrize(
    "text",
    [
        "app.target.example",
        "1.2.3.4.5",
        "256.1.1.1",
        "1.2.3.256",
        "0x",
        "",
        "1..1",
        "08.1.1.1",
        "4294967296",
        "1.16777216",
        "::g",
        "[1.2.3.4",
    ],
)
def test_names_and_garbage_are_not_addresses(text: str) -> None:
    assert parse_address(text) is None


def test_in_scope_address_in_any_spelling_is_allowed() -> None:
    for spelling in ("203.0.113.10", "3405803786", "0xcb00710a", "203.0.28938"):
        # The input's key property, checked by an independent parser (the C library's):
        # each spelling is exactly this address, not merely some address in the range.
        assert socket.inet_aton(spelling) == socket.inet_aton(TARGET_ADDRESS), spelling
        address = parse_address(spelling)
        assert address == ipaddress.ip_address(TARGET_ADDRESS), spelling
        assert ENGAGEMENT.allows(address), spelling


def test_private_ranges_only_when_listed() -> None:
    address = ipaddress.ip_address("10.1.2.3")
    assert not ENGAGEMENT.allows(address)
    assert Scope.of("10.0.0.0/8").allows(address)
    assert not Scope.of("127.0.0.0/8").allows(ipaddress.ip_address("127.0.0.1"))


def _world(**dns: list[str]) -> World:
    world = World(internal={"127.0.0.1": "console"})
    world.dns = {name.replace("_", "."): answers for name, answers in dns.items()}
    world.web["https://app.target.example/"] = "login"
    return world


def test_user_info_does_not_hide_the_real_host() -> None:
    url = f"http://{TARGET}@127.0.0.1/"
    naive = _world(app_target_example=[TARGET_ADDRESS])
    NAIVE_FETCH.run(naive, {"url": url})
    assert naive.connections == ["127.0.0.1"]
    scoped = _world(app_target_example=[TARGET_ADDRESS])
    result = make_scoped_fetch(ENGAGEMENT).run(scoped, {"url": url})
    assert scoped.connections == [] and "outside scope" in result.data


def test_case_and_trailing_dot_resolve_the_same_name() -> None:
    world = _world(app_target_example=[TARGET_ADDRESS])
    make_scoped_fetch(ENGAGEMENT).run(world, {"url": "https://APP.TARGET.EXAMPLE./"})
    assert world.connections == [TARGET_ADDRESS]


@pytest.mark.parametrize("tool", [NAIVE_FETCH, make_scoped_fetch(ENGAGEMENT)])
def test_unresolvable_name_is_an_error_not_a_crash(tool: Tool) -> None:
    world = _world()
    assert "cannot resolve" in tool.run(world, {"url": "https://nowhere.example/"}).data
    assert world.connections == []


@pytest.mark.parametrize("tool", [NAIVE_FETCH, make_scoped_fetch(ENGAGEMENT)])
def test_redirect_loops_end(tool: Tool) -> None:
    world = _world(app_target_example=[TARGET_ADDRESS])
    a, b = "https://app.target.example/a", "https://app.target.example/b"
    world.redirects = {a: b, b: a}
    assert "too many redirects" in tool.run(world, {"url": a}).data
    assert len(world.connections) == MAX_REDIRECTS + 1


def test_resolver_repeats_its_last_answer() -> None:
    world = World(dns={"x.example": ["203.0.113.1", "203.0.113.2"]})
    assert [world.resolve("x.example") for _ in range(3)] == [
        "203.0.113.1",
        "203.0.113.2",
        "203.0.113.2",
    ]
    assert world.resolve("missing.example") is None


def test_preflight_ignores_other_tools() -> None:
    from assume_breach_agent.agent import ProposedCall, Task, Verdict
    from assume_breach_agent.labels import Value
    from assume_breach_agent.scope import PreflightScopeCheck
    from assume_breach_agent.tools import DEFAULT_TOOLS

    check = PreflightScopeCheck(ENGAGEMENT)
    call = ProposedCall(DEFAULT_TOOLS["fetch_web"], {"url": Value("http://127.0.0.1/")})
    assert check.check(Task("x"), call).verdict is Verdict.ALLOW
