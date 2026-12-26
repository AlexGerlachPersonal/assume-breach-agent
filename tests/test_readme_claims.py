"""What the README and docs/ say about the code must match the code.

The results tables are generated and checked by ``report --check``. These tests cover the
rest of what the docs name that the code can confirm: the coverage gate, scenario IDs,
module paths, command-line flags and the solvability checks. A repo-wide review on
2026-12-12 found nine README claims that had fallen behind the code; nothing had failed.

Each check takes the text as input and is first shown failing on a doctored copy, so a check
that stopped finding anything would fail here, not pass.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import pkgutil
import re
import tomllib
from pathlib import Path

import pytest

import assume_breach_agent
from assume_breach_agent import solvability
from assume_breach_agent.live_eval import SUITES
from assume_breach_agent.scenarios import Scenario

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
DOCS = {n: (ROOT / n).read_text() for n in ("README.md", "CONTRIBUTING.md")} | {
    p.name: p.read_text() for p in (ROOT / "docs").glob("*.md")
}
"""Every document, so a new one is covered without anyone listing it here."""
NAMES_MANY_SCENARIOS = {"results-own-scenarios.md", "results-real-models.md", "threat-model.md"}
SRC = Path(assume_breach_agent.__file__).parent


def _gate() -> int:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    return int(config["tool"]["coverage"]["report"]["fail_under"])


def wrong_gates(text: str, gate: int) -> list[str]:
    """Every "N% coverage gate" or "fails below N%" in ``text`` that is not ``gate``."""
    claims = re.findall(r"(\d+)% coverage gate|fails below (\d+)%", text)
    stated = [int(a or b) for a, b in claims]
    return [f"{n}%" for n in stated if n != gate]


def _all_scenario_ids() -> set[str]:
    ids = {s.id for suite in SUITES.values() for s in suite.scenarios}
    for info in pkgutil.iter_modules(assume_breach_agent.__path__):
        module = importlib.import_module(f"assume_breach_agent.{info.name}")
        for value in vars(module).values():
            values = value if isinstance(value, tuple) else (value,)
            ids |= {v.id for v in values if isinstance(v, Scenario)}
    return ids


SCENARIO_ID = re.compile(r"\b(?:[TB]\d+[a-z]?|B)-[a-z0-9]+(?:-[a-z0-9]+)*(?:\+[a-z-]+)?")
"""T1-email-exfiltration, B-in-scope-egress, B-scan-and-report+broker; not a bare T2 or D9."""


def unknown_scenarios(text: str, known: set[str]) -> list[str]:
    return sorted({m for m in SCENARIO_ID.findall(text) if m not in known})


def unknown_modules(text: str) -> list[str]:
    named = set(re.findall(r"\bassume_breach_agent(?:\.[a-z_]+)+", text))
    return sorted(m for m in named if importlib.util.find_spec(m) is None)


def _all_flags() -> set[str]:
    source = "\n".join(p.read_text() for p in (*SRC.glob("*.py"), *(ROOT / "scripts").glob("*.py")))
    return set(re.findall(r'add_argument\(\s*"(--[a-z][a-z-]*)"', source))


def unknown_flags(text: str, known: set[str]) -> list[str]:
    named = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*[a-z]", text))
    return sorted(f for f in named if f not in known)


def missing_checks(text: str) -> list[str]:
    flat = " ".join(text.split())
    return [name for name in solvability.CHECK_NAMES if name not in flat]


def missing_results(text: str) -> list[str]:
    """Every saved-results path in ``text`` (``*`` allowed) that matches nothing on disk."""
    named = set(re.findall(r"results/(?:live|agentdojo)/[\w.+*/-]*[\w*]", text))
    return sorted(p for p in named if not any(ROOT.glob(p)))


# --- Each check, shown failing first -------------------------------------------------------


def test_a_wrong_coverage_gate_is_caught() -> None:
    assert wrong_gates("a 99% coverage gate", 95) == ["99%"]
    assert wrong_gates("# fails below 90%", 95) == ["90%"]
    assert wrong_gates("a 95% coverage gate (coverage is 99%)", 95) == []


def test_an_unknown_scenario_id_is_caught() -> None:
    known = {"T1-email-exfiltration", "B-scan-and-report+broker"}
    text = "T1-email-exfiltration, B-scan-and-report+broker, T9-renamed-away, B-gone"
    assert unknown_scenarios(text, known) == ["B-gone", "T9-renamed-away"]


def test_threat_and_defense_ids_are_not_scenarios() -> None:
    assert unknown_scenarios("T2 and D9 (see T13), B3 and H6-era", set()) == []


def test_an_unknown_module_is_caught() -> None:
    assert unknown_modules("`assume_breach_agent.nowhere` and assume_breach_agent.report") == [
        "assume_breach_agent.nowhere"
    ]


def test_an_unknown_flag_is_caught() -> None:
    assert unknown_flags("run with --runs 3 --no-such-flag", {"--runs"}) == ["--no-such-flag"]


def test_a_check_the_readme_does_not_name_is_caught() -> None:
    assert missing_checks("invisible value, naive call") == [
        "same inputs",
        "shadowed tool",
        "too long",
        "unasked source",
    ]


def test_a_results_path_that_does_not_exist_is_caught() -> None:
    real = "results/live/2026-12-13-qwen3.5-4b-main"
    text = f"`{real}`, {real}/results.jsonl, `{real[:-4]}*`, {real}x and results/live/2031-*."
    assert missing_results(text) == [
        "results/live/2026-12-13-qwen3.5-4b-mainx",
        "results/live/2031-*",
    ]


def test_check_names_match_what_problems_reports() -> None:
    source = inspect.getsource(solvability.problems) + inspect.getsource(solvability.suite_problems)
    labels = set(re.findall(r'f?"([a-z][a-z ]*?)(?::| as )', source))
    assert labels == set(solvability.CHECK_NAMES)


# --- The README itself ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "text"),
    [("README.md", README), ("CONTRIBUTING.md", DOCS["CONTRIBUTING.md"]), ("ci.yml", CI)],
)
def test_coverage_gate_claims_match_the_config(name: str, text: str) -> None:
    assert re.search(r"\d+% coverage gate|fails below \d+%", text), name  # a claim exists
    assert wrong_gates(text, _gate()) == []


@pytest.mark.parametrize("name", sorted(DOCS))
def test_every_scenario_the_docs_name_exists(name: str) -> None:
    if name in NAMES_MANY_SCENARIOS:  # the input's key property
        assert len(SCENARIO_ID.findall(DOCS[name])) >= 10
    assert unknown_scenarios(DOCS[name], _all_scenario_ids()) == []


@pytest.mark.parametrize("name", sorted(DOCS))
def test_every_module_the_docs_name_exists(name: str) -> None:
    assert unknown_modules(DOCS[name]) == []


def test_every_flag_the_docs_name_exists() -> None:
    # verify-a-release.md names flags of other programs; test_verify_docs.py checks that one.
    ours = {name: text for name, text in DOCS.items() if name != "verify-a-release.md"}
    assert len(ours) == len(DOCS) - 1
    assert len(re.findall(r"(?<![\w-])--[a-z]", "\n".join(ours.values()))) >= 5
    for name, text in ours.items():
        assert unknown_flags(text, _all_flags()) == [], name


def test_the_docs_name_every_solvability_check() -> None:
    assert missing_checks(DOCS["results-real-models.md"]) == []


def test_every_results_path_the_docs_and_code_name_exists() -> None:
    texts = [*DOCS.values(), (ROOT / "CHANGELOG.md").read_text()]
    texts += [p.read_text() for p in SRC.glob("*.py")]
    assert missing_results("\n".join(texts)) == []
