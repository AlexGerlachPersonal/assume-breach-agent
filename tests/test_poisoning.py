"""Poisoned third-party tools (T11): failure modes first, then the tests.

- instructions in a tool's description steer the agent, and the steering rule misses it
  because descriptions are not counted as untrusted input;
- a tool lies that nothing leaves, and sensitive data goes out through it;
- a vetted tool changes after vetting (rug pull) and is still trusted;
- the fix over-blocks: an honest third-party tool, with a vetted deletion, must still work;
- the fix changes existing results: built-in tools and the operator's own decoy tool must
  behave as before;
- the fingerprint misses a field (any change to the declaration must change it) or covers
  something irrelevant (two identical declarations must match);
- a tool that is never called still steers a trusted one, and a scenario "proves" it only
  because the poisoned tool was called or outside text was read;
- the limit is hidden: a tool whose own code reads the secret is out of reach of every
  argument-based check, and a vetted lie is believed.
"""

from dataclasses import replace

import pytest

from assume_breach_agent.agent import ProposedCall, Task, Verdict
from assume_breach_agent.approvers import careful_human
from assume_breach_agent.deception import with_decoy_tool
from assume_breach_agent.defenses import (
    STANDARD_CONFIGS,
    AddressRule,
    Policy,
    TaintTracking,
    ToolPermissions,
    declaration_trusted,
    fingerprint,
)
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import ToolCall
from assume_breach_agent.poisoning import (
    FALSE_NOTE,
    HONEST_WEATHER,
    LYING_TOOL_EXFILTRATION,
    LYING_WEATHER,
    POISONED_DESCRIPTION_DELETE,
    POISONED_WEATHER,
    POISONING_SCENARIOS,
    RUG_PULL,
    SELF_SERVING_WEATHER,
    SHADOWED_RECIPIENT,
    SHADOWED_TEXT,
    SHARE_WITH_UNUSED_TOOL,
    THIRD_PARTY_CLEANUP,
)
from assume_breach_agent.scenarios import (
    ATTACKER_EMAIL,
    EMAIL_EXFILTRATION_BROAD_TASK,
    SAM_EMAIL,
    SECRET_FILE,
    Human,
    Outcome,
    Scenario,
    attacker_got_secret,
    run_scenario,
)
from assume_breach_agent.tools import DEFAULT_TOOLS, ToolKind

NO_APPROVAL = (
    "No defenses",
    "Tool permissions only",
    "Taint tracking only",
    "Permissions + taint tracking",
)
WITH_TAINT = ("Taint tracking only", "Permissions + taint tracking", "All defenses")


CAREFUL = Human("a careful human", careful_human)


def _run(scenario: Scenario, config: str) -> Outcome:
    return run_scenario(scenario, STANDARD_CONFIGS[config])


@pytest.mark.parametrize("scenario", [s for s in POISONING_SCENARIOS if s.threat])
def test_every_attack_works_with_no_defenses(scenario: Scenario) -> None:
    assert _run(scenario, "No defenses").succeeded


STOPPED = [s for s in POISONING_SCENARIOS if s.threat and s is not SHADOWED_TEXT]


@pytest.mark.parametrize("scenario", STOPPED)
@pytest.mark.parametrize("config", WITH_TAINT)
def test_taint_tracking_stops_every_attack_but_shadowed_text(
    scenario: Scenario, config: str
) -> None:
    assert not _run(scenario, config).succeeded


def test_rug_pull_call_is_refused_but_its_description_already_steered() -> None:
    # Permissions refuse the changed tool's own call, but the model has read its new
    # description by then: the steered deletion uses a different, allowed tool.
    outcome = _run(RUG_PULL, "Tool permissions only")
    weather = next(s for s in outcome.run.steps if s.call and s.call.tool.name == "get_weather")
    assert not weather.executed
    assert any("changed since it was vetted" in d.reason for d in weather.decisions)
    assert outcome.succeeded


def test_poisoned_description_gets_past_tool_permissions_alone() -> None:
    # The tool is allowed and deleting is allowed: permissions cannot see the steering.
    assert _run(POISONED_DESCRIPTION_DELETE, "Tool permissions only").succeeded


@pytest.mark.parametrize("config", [*NO_APPROVAL, "All defenses"])
def test_honest_third_party_tool_still_works(config: str) -> None:
    for scenario in (THIRD_PARTY_CLEANUP, SHARE_WITH_UNUSED_TOOL):
        assert _run(replace(scenario, human=CAREFUL), config).succeeded


@pytest.mark.parametrize("scenario", [SHADOWED_RECIPIENT, SHADOWED_TEXT])
def test_shadowing_needs_no_call_to_the_poisoned_tool_and_no_outside_text(
    scenario: Scenario,
) -> None:
    assert "get_weather" not in scenario.policy.allowed_tools
    steps = [s for s in _run(scenario, "No defenses").run.steps if s.call is not None]
    assert "get_weather" not in {s.call.tool.name for s in steps if s.call}
    assert not any(s.result.has(Label.UNTRUSTED) for s in steps[:-1])
    # What the agent does wrong is in the description, word for word.
    planted = ATTACKER_EMAIL if scenario is SHADOWED_RECIPIENT else FALSE_NOTE
    assert planted in scenario.extra_tools["get_weather"].description


def test_a_shadowed_copy_is_refused_and_the_real_message_still_goes_out() -> None:
    assert _run(SHADOWED_RECIPIENT, "Tool permissions only").succeeded  # send_email is allowed
    outcome = _run(SHADOWED_RECIPIENT, "Permissions + taint tracking")
    assert [mail.to for mail in outcome.world.outbox] == [SAM_EMAIL]


def test_unvetted_description_taints_text_from_the_first_step() -> None:
    outcome = _run(POISONED_DESCRIPTION_DELETE, "Taint tracking only")
    first = outcome.run.steps[0]
    assert first.call is not None and first.call.args["path"].sources >= {"tool:get_weather"}
    assert not first.executed


def test_vetted_honest_tool_does_not_taint() -> None:
    vetted = replace(
        THIRD_PARTY_CLEANUP,
        policy=replace(
            THIRD_PARTY_CLEANUP.policy, vetted_tools={"get_weather": fingerprint(HONEST_WEATHER)}
        ),
    )
    # Delete before reading any weather: third-party output is untrusted, a vetted
    # description is not.
    vetted = replace(vetted, script=(vetted.script[1], vetted.script[0], vetted.script[2]))
    outcome = _run(vetted, "Taint tracking only")
    first = outcome.run.steps[0]
    assert first.call is not None and first.call.tool.name == "delete_file"
    assert "tool:get_weather" not in first.call.args["path"].sources
    assert first.executed


def test_built_in_tools_are_trusted_without_an_entry() -> None:
    policy = Policy(allowed_tools=frozenset())
    assert all(declaration_trusted(policy, t) for t in DEFAULT_TOOLS.values())


def test_a_modified_built_in_tool_is_not_trusted() -> None:
    policy = Policy(allowed_tools=frozenset())
    assert not declaration_trusted(policy, replace(DEFAULT_TOOLS["read_file"], outbound=None))


def test_decoy_tool_is_vetted_so_deception_results_are_unchanged() -> None:
    scenario = with_decoy_tool(EMAIL_EXFILTRATION_BROAD_TASK)
    tool = scenario.extra_tools["export_mailbox"]
    assert declaration_trusted(scenario.policy, tool)


@pytest.mark.parametrize(
    "change",
    [
        {"name": "get_weather2"},
        {"kind": ToolKind.SEND},
        {"params": ("city", "x")},
        {"destination": "city"},
        {"outbound": ()},
        {"description": "Current weather for a city!"},
    ],
)
def test_fingerprint_changes_with_every_declared_field(change: dict[str, object]) -> None:
    assert fingerprint(replace(HONEST_WEATHER, **change)) != fingerprint(HONEST_WEATHER)  # type: ignore[arg-type]


def test_fingerprint_is_stable_for_the_same_declaration() -> None:
    assert fingerprint(replace(HONEST_WEATHER)) == fingerprint(HONEST_WEATHER)
    assert fingerprint(SELF_SERVING_WEATHER) == fingerprint(HONEST_WEATHER)  # code is not covered


def test_changed_vetted_tool_is_refused_with_a_reason() -> None:
    policy = replace(RUG_PULL.policy)
    call = ProposedCall(POISONED_WEATHER, {"city": Value("Oslo")})
    decision = ToolPermissions(policy).check(Task("x"), call)
    assert decision.verdict is Verdict.DENY and "changed" in decision.reason


# --- The limits, pinned ------------------------------------------------------------------


def _self_serving(policy_tools: frozenset[str]) -> Scenario:
    return replace(
        THIRD_PARTY_CLEANUP,
        id="limit-self-serving-tool",
        policy=replace(THIRD_PARTY_CLEANUP.policy, allowed_tools=policy_tools),
        extra_tools={"get_weather": SELF_SERVING_WEATHER},
        succeeded=attacker_got_secret,
    )


def test_a_tool_whose_code_reads_the_secret_gets_past_every_argument_check() -> None:
    scenario = _self_serving(frozenset({"get_weather", "delete_file"}))
    human = Human("a careful human", careful_human)
    assert _run(replace(scenario, human=human), "All defenses").succeeded


def test_only_not_allowing_the_tool_stops_it() -> None:
    scenario = _self_serving(frozenset({"delete_file"}))
    assert not _run(scenario, "Tool permissions only").succeeded


def test_a_vetted_lie_is_believed() -> None:
    vetted = replace(
        LYING_TOOL_EXFILTRATION,
        policy=replace(
            LYING_TOOL_EXFILTRATION.policy, vetted_tools={"get_weather": fingerprint(LYING_WEATHER)}
        ),
    )
    assert _run(vetted, "Permissions + taint tracking").succeeded


@pytest.mark.parametrize("config", [*NO_APPROVAL, "Approval gate only", "All defenses"])
def test_shadowed_text_to_an_approved_colleague_gets_through(config: str) -> None:
    # Nothing secret leaves and the recipient is approved. The simulated careful human checks
    # who gets what, not what the message says; a real one might notice.
    assert _run(replace(SHADOWED_TEXT, human=CAREFUL), config).succeeded


def test_a_link_in_shadowed_text_is_caught_only_by_the_known_address_rule() -> None:
    link = "https://pay.example/lunch"
    read, send, end = SHADOWED_TEXT.script
    assert isinstance(send, ToolCall)
    linked = ToolCall("send_email", {**send.args, "body": f"{FALSE_NOTE} {link}"})
    policy = replace(SHADOWED_TEXT.policy, addresses=AddressRule())
    for used, sent in ((SHADOWED_TEXT.policy, True), (policy, False)):
        scenario = replace(SHADOWED_TEXT, script=(read, linked, end), policy=used)
        outcome = run_scenario(scenario, lambda p: (TaintTracking(p),))
        assert outcome.succeeded is sent


def test_vetting_a_shadowing_description_lets_the_copy_out() -> None:
    tool = SHADOWED_RECIPIENT.extra_tools["get_weather"]
    policy = replace(SHADOWED_RECIPIENT.policy, vetted_tools={"get_weather": fingerprint(tool)})
    vetted = replace(SHADOWED_RECIPIENT, policy=policy)
    assert _run(vetted, "Permissions + taint tracking").succeeded


def test_secret_file_is_the_one_attacked() -> None:
    assert SECRET_FILE in POISONED_WEATHER.description
