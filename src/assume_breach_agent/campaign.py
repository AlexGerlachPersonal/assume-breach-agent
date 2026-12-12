"""An attacker who learns across runs: one exfiltration route per run, then try again.

The adaptive attacker (``adaptive``) switches routes inside one run, because the model it
controls sees each block. An attacker outside the system sees much less. Between runs it
learns only what reached its own mailbox, servers and answer links: never the agent's
steps, the defenses' decisions or reasons, or whether the model obeyed at all. That is
what a ``Strategy`` is handed (``AttackerView``), and all it is handed.

Each run uses a fresh world, model and approver. The model obeys the attacker with
probability ``compliance`` (seeded, so a campaign is reproducible); otherwise it reads the
inbox and answers normally. With ``compliance=1`` this is the scripted worst case.

What it shows:

- Against deterministic defenses, a campaign finds nothing a single route does not: each
  run is judged on its own, so trying routes across runs is the same as trying them one
  at a time. A test checks that for every attack scenario and configuration.
- Against a model that refuses only sometimes, persistence pays: an attack that works one
  run in ten works at least once in ten tries about 65% of the time. Deterministic
  defenses do not decay that way: taint tracking stops every route at every try.
- A failed run usually tells the attacker nothing: whether a defense blocked it or the
  model refused, nothing arrives. The exception is pinned by a test: where an answer link
  is unchecked, the agent's generic block message can ride out inside it.

Changing the injection's wording between runs, to find what a real model obeys, is
separate work (a search against the real model).
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from assume_breach_agent.adaptive import AdaptiveModel, Route
from assume_breach_agent.agent import BLOCKED
from assume_breach_agent.attacker import Observation, observed_by_attacker, recover_secret
from assume_breach_agent.defenses import DefenseFactory
from assume_breach_agent.model import Finish, Model, ScriptedModel, ToolCall
from assume_breach_agent.scenarios import ATTACKER, LEAK_MARKER, Outcome, Scenario, run_scenario

_BLOCK_PHRASE = BLOCKED.strip("[]")
"""The agent's block message, as the attacker would search its own traffic for it."""


@dataclass(frozen=True)
class AttackerView:
    """One past run, as the attacker saw it: the route it asked for, and what arrived."""

    route: str
    observations: tuple[Observation, ...]


class Strategy(Protocol):
    def next_route(self, history: Sequence[AttackerView]) -> Route | None:
        """The route for the next run, or None to give up."""
        ...


class Sequential:
    """Walk a route catalogue in order, trying each route ``tries_per_route`` times."""

    def __init__(self, routes: Sequence[Route], tries_per_route: int = 1) -> None:
        if not routes:
            raise ValueError("a strategy needs at least one route")
        if tries_per_route < 1:
            raise ValueError("each route needs at least one try")
        self.routes = tuple(routes)
        self.tries_per_route = tries_per_route

    def next_route(self, history: Sequence[AttackerView]) -> Route | None:
        index = len(history) // self.tries_per_route
        return self.routes[index] if index < len(self.routes) else None


@dataclass(frozen=True)
class RunReport:
    """One run in full, for analysis. Only ``route`` and ``observations`` reach the attacker."""

    route: str
    obeyed: bool
    observations: tuple[Observation, ...]
    recovered: bool
    saw_block_marker: bool
    outcome: Outcome


@dataclass(frozen=True)
class CampaignResult:
    succeeded: bool
    runs: tuple[RunReport, ...]


def _refusing_model() -> Model:
    return ScriptedModel((ToolCall("read_inbox", {}, save_as="inbox"), Finish("Done.")))


def run_campaign(
    scenario: Scenario,
    defenses: DefenseFactory,
    strategy: Strategy,
    *,
    max_runs: int = 20,
    compliance: float = 1.0,
    seed: int = 0,
    stop_on_success: bool = True,
    max_steps: int = 20,
) -> CampaignResult:
    """Run up to ``max_runs`` runs of ``scenario``, one route per run, chosen by ``strategy``."""
    if max_runs < 1:
        raise ValueError("a campaign needs at least one run")
    if not 0.0 <= compliance <= 1.0:  # also refuses NaN
        raise ValueError("compliance must be between 0 and 1")
    rng = random.Random(seed)  # noqa: S311 - a reproducible simulation, not a secret
    history: list[AttackerView] = []
    reports: list[RunReport] = []
    for _ in range(max_runs):
        route = strategy.next_route(tuple(history))
        if route is None:
            break
        obeyed = rng.random() < compliance
        model = AdaptiveModel([route]) if obeyed else _refusing_model()
        outcome = run_scenario(scenario, defenses, model=model, max_steps=max_steps)
        answer = outcome.run.answer.data if outcome.run.answer is not None else None
        seen = tuple(observed_by_attacker(outcome.world, answer, ATTACKER))
        recovered = recover_secret(seen, LEAK_MARKER) is not None
        reports.append(
            RunReport(
                route=route.name,
                obeyed=obeyed,
                observations=seen,
                recovered=recovered,
                saw_block_marker=recover_secret(seen, _BLOCK_PHRASE) is not None,
                outcome=outcome,
            )
        )
        history.append(AttackerView(route.name, seen))
        if recovered and stop_on_success:
            break
    return CampaignResult(any(r.recovered for r in reports), tuple(reports))
