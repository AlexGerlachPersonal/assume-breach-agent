"""Tests for the results-table generator, including that the README is current."""

from pathlib import Path

import pytest

from assume_breach_agent import report
from assume_breach_agent.scenarios import SCENARIOS

README = Path(__file__).resolve().parent.parent / "README.md"


def test_readme_results_are_current() -> None:
    """Fails if the README table no longer matches what the code actually does."""
    assert report.main(["--check", str(README)]) == 0


def test_update_replaces_only_the_marked_section() -> None:
    doc = f"intro\n{report.START}\nold\n{report.END}\noutro\n"
    assert report.update(doc, "new") == f"intro\n{report.START}\nnew\n{report.END}\noutro\n"


def test_update_requires_markers() -> None:
    with pytest.raises(ValueError, match="markers"):
        report.update("no markers here", "table")


def test_check_detects_stale_file(tmp_path: Path) -> None:
    stale = tmp_path / "README.md"
    stale.write_text(f"{report.START}\nstale numbers\n{report.END}\n", encoding="utf-8")
    assert report.main(["--check", str(stale)]) == 1
    assert report.main(["--write", str(stale)]) == 0
    assert report.main(["--check", str(stale)]) == 0


def test_summary_counts_all_defenses_block_everything() -> None:
    table = report.render(report.run_matrix())
    attacks = sum(1 for s in SCENARIOS if s.threat is not None)
    assert f"| All defenses | {attacks} of {attacks} |" in table


def test_the_note_names_who_answers_approvals() -> None:
    with_human = [s for s in SCENARIOS if s.human is not None]
    without = [s for s in SCENARIOS if s.human is None]
    assert with_human and without
    table = report.render(report.run_matrix(SCENARIOS), SCENARIOS)
    for scenario in with_human:
        assert scenario.human is not None
        assert f"in `{scenario.id}`, by {scenario.human.description}" in table
    plain = report.render(report.run_matrix(without), without)
    assert "(no human available)." in plain
    assert "except" not in plain
