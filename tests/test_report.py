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


@pytest.mark.parametrize(
    "doc",
    [
        f"intro\n{report.START}\nold\noutro the writer must keep\n",  # end marker deleted
        f"intro\n{report.END}\nold\n{report.START}\noutro\n",  # markers swapped
    ],
    ids=["no-end", "swapped"],
)
def test_update_refuses_rather_than_dropping_the_rest_of_the_file(doc: str) -> None:
    # Found by mutation (2026-12-12): with only the start marker checked, everything after
    # it was silently replaced.
    with pytest.raises(ValueError, match="markers"):
        report.update(doc, "table")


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


def test_the_deception_table_has_its_own_markers() -> None:
    doc = f"{report.DECEPTION_START}\nold\n{report.DECEPTION_END}\n"
    new = report.update(doc, "new", report.DECEPTION_START, report.DECEPTION_END)
    assert new == f"{report.DECEPTION_START}\nnew\n{report.DECEPTION_END}\n"
    assert report.DECEPTION_START in README.read_text(encoding="utf-8")


def test_the_deception_table_reports_false_alarms() -> None:
    table = report.render_deception()
    assert "False alarms: 0 of 20" in table
    assert "caught, **secret leaked**" in table  # detection without prevention is shown
