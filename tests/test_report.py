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
