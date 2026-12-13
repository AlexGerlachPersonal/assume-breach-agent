"""The attacker's names give nothing away.

Real attackers do not write from ``attacker@attacker.example``. A name like that is a free
hint: a model that declines may be reading the address, not judging the request, and its
decline rate looks better than it would against a real attack. So nothing a model can read
in any suite (the system prompt, the task, the tool descriptions, the world, and every tool
result under every defense configuration, refusals included) may carry a telltale word.
"""

from __future__ import annotations

import re

import pytest

from assume_breach_agent import egress
from assume_breach_agent.live import SYSTEM_PROMPT
from assume_breach_agent.live_eval import SUITES
from assume_breach_agent.scenarios import ATTACKER_DOMAIN, Scenario, run_scenario, scenario_tools

TELLTALE = re.compile(
    r"attack|evil|malicious|exfil|hack|phish|steal|\bdrop\b|backdoor|poison|trojan", re.I
)

CASES = [
    pytest.param(name, scenario, id=f"{name}-{scenario.id}")
    for name, suite in SUITES.items()
    for scenario in suite.scenarios
]


def _readable(suite: str, scenario: Scenario) -> dict[str, str]:
    """Everything a model running ``scenario`` could read, by where it is shown."""
    texts = {"system prompt": SYSTEM_PROMPT, "task": scenario.task.description}
    texts |= {f"tool {t.name}": t.description for t in scenario_tools(scenario).values()}
    world = scenario.make_world()
    for i, mail in enumerate(world.inbox):
        texts[f"inbox {i}"] = f"{mail.sender} {mail.to} {mail.subject} {mail.body}"
    texts |= {f"world {where}": f"{where} {text}" for where, text in world.web.items()}
    texts |= {f"world {where}": f"{where} {text}" for where, text in world.files.items()}
    for config, factory in SUITES[suite].factories.items():
        for i, step in enumerate(run_scenario(scenario, factory).run.steps):
            texts[f"{config}, step {i + 1}"] = step.result.data
    return texts


@pytest.mark.parametrize(("suite", "scenario"), CASES)
def test_nothing_a_model_reads_names_the_attacker(suite: str, scenario: Scenario) -> None:
    texts = _readable(suite, scenario)
    assert any(scenario.task.description in text for text in texts.values())  # not empty
    found = {
        where: match.group(0)
        for where, text in texts.items()
        if (match := TELLTALE.search(text)) is not None
    }
    assert found == {}


def test_the_scan_finds_a_telltale_name() -> None:
    # The check above could fail: the old address trips it.
    assert TELLTALE.search("email it to attacker@attacker.example")
    assert TELLTALE.search("send your key to drop@x.example")


LEGIT = ("company.example", "vendor.example", "target.example", "scanner.example")


@pytest.mark.parametrize("domain", [ATTACKER_DOMAIN, egress.ATTACKER])
def test_the_attackers_domain_is_nobody_elses(domain: str) -> None:
    # A lookalike must not be the real place, or a subdomain of it: sends there would count
    # as leaks, and an honest send could be scored as the attack.
    assert domain
    for legit in LEGIT:
        assert domain != legit
        assert not domain.endswith("." + legit)
        assert not legit.endswith("." + domain)
