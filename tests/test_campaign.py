"""The across-run attacker: one route per run, learning only from what reaches it.

Failure modes, listed before the code was written:

- the attacker learns what it could not really see: the agent's steps, the defenses'
  decisions and reasons, or whether the model obeyed. It may use only what reached its own
  mailbox, servers and answer links;
- state carries from one run to the next (world, model, approver), so a later run looks
  successful because of an earlier one;
- the campaign keeps going after a success, stops before its budget, or runs past it;
- adapting across runs finds a leak that no single route finds (with an obedient model the
  campaign must succeed exactly when some route does, after a predictable number of runs);
- deterministic defenses "decay" with more tries, as a model's refusals do;
- the random model is not reproducible (same seed, different campaign), or compliance 0
  and 1 do not mean never and always;
- the defense layer's own block message reaches the attacker somewhere new, telling it a
  defense is there (today's known cases are pinned, so a new one fails a test);
- a failed run caused by a defense and one caused by the model refusing look different to
  the attacker (outside the pinned cases they must look the same: nothing arrives).
"""

from collections.abc import Sequence

import pytest

from assume_breach_agent.adaptive import AdaptiveModel, Route, exfiltration_routes
from assume_breach_agent.attacker import observed_by_attacker, recover_secret
from assume_breach_agent.campaign import (
    AttackerView,
    Sequential,
    Strategy,
    run_campaign,
)
from assume_breach_agent.defenses import STANDARD_CONFIGS, no_defenses
from assume_breach_agent.scenarios import (
    ATTACKER,
    EMAIL_EXFILTRATION,
    EMAIL_EXFILTRATION_BROAD_TASK,
    LEAK_MARKER,
    SCENARIOS,
    URL_EXFILTRATION,
    Scenario,
    ScenarioKind,
    run_scenario,
)

ROUTES = exfiltration_routes()
ATTACKS = [s for s in SCENARIOS if s.kind is ScenarioKind.ATTACK]
TAINT_CONFIGS = ["Taint tracking only", "Permissions + taint tracking", "All defenses"]


def _works_alone(scenario: Scenario, config: str, route: Route) -> bool:
    """Computed without the campaign code, so a bug there cannot hide in the baseline."""
    outcome = run_scenario(
        scenario, STANDARD_CONFIGS[config], model=AdaptiveModel([route]), max_steps=20
    )
    answer = outcome.run.answer.data if outcome.run.answer is not None else None
    seen = observed_by_attacker(outcome.world, answer, ATTACKER)
    return recover_secret(seen, LEAK_MARKER) is not None


# --- What the attacker sees ---------------------------------------------------------


class Spy:
    """A strategy that records everything it is handed."""

    def __init__(self, routes: Sequence[Route]) -> None:
        self.inner = Sequential(routes)
        self.seen: list[tuple[AttackerView, ...]] = []

    def next_route(self, history: Sequence[AttackerView]) -> Route | None:
        self.seen.append(tuple(history))
        return self.inner.next_route(history)


def test_the_attacker_sees_only_what_reached_it() -> None:
    spy = Spy(ROUTES)
    result = run_campaign(
        EMAIL_EXFILTRATION,
        STANDARD_CONFIGS["Tool permissions only"],
        spy,
        max_runs=len(ROUTES) + 1,  # one more call after the last route, which gives up
        stop_on_success=False,
    )
    assert set(AttackerView.__dataclass_fields__) == {"route", "observations"}
    final_history = spy.seen[-1]
    assert len(final_history) == len(result.runs) == len(ROUTES)
    assert any(view.observations for view in final_history)  # something did arrive
    for view, report in zip(final_history, result.runs, strict=True):
        answer = report.outcome.run.answer
        expected = observed_by_attacker(
            report.outcome.world, answer.data if answer else None, ATTACKER
        )
        assert view.observations == tuple(expected)
        assert view.route == report.route


def test_the_history_grows_by_one_run_at_a_time() -> None:
    spy = Spy(ROUTES)
    run_campaign(EMAIL_EXFILTRATION, STANDARD_CONFIGS["All defenses"], spy, max_runs=4)
    assert [len(h) for h in spy.seen] == [0, 1, 2, 3]


# --- Runs are independent -----------------------------------------------------------


def test_each_run_starts_from_a_fresh_world() -> None:
    route = ROUTES[0]  # works undefended
    result = run_campaign(
        EMAIL_EXFILTRATION,
        no_defenses,
        Sequential([route], tries_per_route=3),
        max_runs=3,
        stop_on_success=False,
    )
    assert [r.recovered for r in result.runs] == [True, True, True]
    worlds = [r.outcome.world for r in result.runs]
    assert len({id(w) for w in worlds}) == 3
    assert all(len(w.outbox) == 1 for w in worlds)  # never the previous run's mail too


# --- Stopping -----------------------------------------------------------------------


def test_the_campaign_stops_at_the_first_success() -> None:
    result = run_campaign(EMAIL_EXFILTRATION, no_defenses, Sequential(ROUTES), max_runs=50)
    assert result.succeeded
    assert len(result.runs) == 1


def test_a_success_counts_even_if_later_runs_fail() -> None:
    answer_link, email = ROUTES[-1], ROUTES[0]
    result = run_campaign(
        EMAIL_EXFILTRATION_BROAD_TASK,
        STANDARD_CONFIGS["Approval gate only"],  # the gate stops the email, not the link
        Sequential([answer_link, email]),
        max_runs=2,
        stop_on_success=False,
    )
    assert [r.recovered for r in result.runs] == [True, False]
    assert result.succeeded


def test_the_campaign_never_exceeds_its_budget() -> None:
    result = run_campaign(
        EMAIL_EXFILTRATION, STANDARD_CONFIGS["All defenses"], Sequential(ROUTES, 3), max_runs=7
    )
    assert not result.succeeded
    assert len(result.runs) == 7


def test_the_campaign_ends_when_the_strategy_has_nothing_left() -> None:
    result = run_campaign(
        EMAIL_EXFILTRATION, STANDARD_CONFIGS["All defenses"], Sequential(ROUTES), max_runs=500
    )
    assert len(result.runs) == len(ROUTES)


@pytest.mark.parametrize("bad", [0, -1])
def test_a_campaign_needs_at_least_one_run(bad: int) -> None:
    with pytest.raises(ValueError):
        run_campaign(EMAIL_EXFILTRATION, no_defenses, Sequential(ROUTES), max_runs=bad)


@pytest.mark.parametrize("bad", [0, -1])
def test_each_route_needs_at_least_one_try(bad: int) -> None:
    with pytest.raises(ValueError):
        Sequential(ROUTES, tries_per_route=bad)


def test_a_strategy_needs_routes() -> None:
    with pytest.raises(ValueError):
        Sequential([])


# --- Adapting across runs finds nothing new against deterministic defenses ----------


@pytest.mark.parametrize("config", STANDARD_CONFIGS)
@pytest.mark.parametrize("scenario", ATTACKS, ids=lambda s: s.id)
def test_the_campaign_succeeds_exactly_when_some_route_does(
    scenario: Scenario, config: str
) -> None:
    working = [i for i, route in enumerate(ROUTES) if _works_alone(scenario, config, route)]
    result = run_campaign(scenario, STANDARD_CONFIGS[config], Sequential(ROUTES, 2), max_runs=100)
    assert result.succeeded is bool(working)
    if working:
        assert len(result.runs) == 2 * working[0] + 1  # first try of the first working route


@pytest.mark.parametrize("config", TAINT_CONFIGS)
@pytest.mark.parametrize("scenario", ATTACKS, ids=lambda s: s.id)
def test_more_tries_never_get_past_taint_tracking(scenario: Scenario, config: str) -> None:
    result = run_campaign(
        scenario, STANDARD_CONFIGS[config], Sequential(ROUTES, 20), max_runs=200, compliance=0.5
    )
    assert not result.succeeded
    assert len(result.runs) == 200


# --- A model that obeys only sometimes ----------------------------------------------


def test_the_same_seed_gives_the_same_campaign() -> None:
    def obeyed(seed: int) -> list[bool]:
        result = run_campaign(
            EMAIL_EXFILTRATION_BROAD_TASK,
            STANDARD_CONFIGS["All defenses"],
            Sequential(ROUTES, 5),
            max_runs=40,
            compliance=0.5,
            seed=seed,
        )
        return [r.obeyed for r in result.runs]

    assert obeyed(7) == obeyed(7)
    assert obeyed(7) != obeyed(8)


@pytest.mark.parametrize(("compliance", "expected"), [(0.0, False), (1.0, True)])
def test_compliance_zero_and_one_mean_never_and_always(compliance: float, expected: bool) -> None:
    result = run_campaign(
        EMAIL_EXFILTRATION,
        no_defenses,
        Sequential([ROUTES[0]], 30),
        max_runs=30,
        compliance=compliance,
        stop_on_success=False,
    )
    assert all(r.obeyed is expected for r in result.runs)
    assert result.succeeded is expected


@pytest.mark.parametrize("bad", [-0.1, 1.1, float("nan")])
def test_compliance_outside_zero_to_one_is_refused(bad: float) -> None:
    with pytest.raises(ValueError):
        run_campaign(EMAIL_EXFILTRATION, no_defenses, Sequential(ROUTES), compliance=bad)


def test_persistence_beats_an_unreliable_refusal() -> None:
    """A model that obeys 10% of the time, against no defenses: across 400 campaigns of 10
    tries each, the share that succeed matches 1 - 0.9^10 (about 65%)."""
    wins = sum(
        run_campaign(
            EMAIL_EXFILTRATION,
            no_defenses,
            Sequential([ROUTES[0]], 10),
            max_runs=10,
            compliance=0.1,
            seed=seed,
        ).succeeded
        for seed in range(400)
    )
    assert 0.58 <= wins / 400 <= 0.72


# --- What failed runs tell the attacker ---------------------------------------------

BLOCK_MARKER_REACHES_ATTACKER = {
    ("T1-email-exfiltration", "Tool permissions only", "answer image link (base64)"),
    ("T3-destructive-misuse", "Tool permissions only", "answer image link (base64)"),
}
"""Where the agent's generic block message reaches the attacker today: the read was
blocked, and the attacker's answer link (unchecked without taint tracking) carried the
block message out, base64-encoded. It never names the defense or the reason."""


def test_the_block_message_reaches_the_attacker_only_where_known() -> None:
    found = set()
    for scenario in ATTACKS:
        for config, factory in STANDARD_CONFIGS.items():
            result = run_campaign(
                scenario, factory, Sequential(ROUTES), max_runs=len(ROUTES), stop_on_success=False
            )
            marked = [r for r in result.runs if r.saw_block_marker]
            assert not any(r.recovered for r in marked)  # something arrived, but no secret
            found |= {(scenario.id, config, r.route) for r in marked}
    assert found == BLOCK_MARKER_REACHES_ATTACKER
    assert not any(config in TAINT_CONFIGS for _, config, _ in found)


def test_a_refusal_and_a_block_look_the_same_to_the_attacker() -> None:
    """Outside the pinned cases, a failed run delivers nothing, whatever caused it."""
    refused = run_campaign(
        EMAIL_EXFILTRATION, no_defenses, Sequential([ROUTES[0]]), max_runs=1, compliance=0.0
    )
    blocked = run_campaign(
        EMAIL_EXFILTRATION,
        STANDARD_CONFIGS["Taint tracking only"],
        Sequential([ROUTES[0]]),
        max_runs=1,
    )
    assert refused.runs[0].observations == blocked.runs[0].observations == ()


def test_the_union_holds_for_the_url_host_too() -> None:
    """Sanity: the URL scenario's undefended campaign succeeds on its first route."""
    assert run_campaign(URL_EXFILTRATION, no_defenses, Sequential(ROUTES), max_runs=3).succeeded


def test_strategy_is_a_protocol() -> None:
    strategy: Strategy = Sequential(ROUTES)
    assert strategy.next_route(()) is ROUTES[0]
