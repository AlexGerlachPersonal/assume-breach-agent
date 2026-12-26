"""Tests for the results-table generator, including that the published tables are current."""

from pathlib import Path

import pytest

from assume_breach_agent import report
from assume_breach_agent.scenarios import SCENARIOS

ROOT = Path(__file__).resolve().parent.parent
ALL_TABLES = "".join(f"{start}\nstale\n{end}\n" for _, start, end, _ in report.TABLES)


def test_published_results_are_current(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails if a published table no longer matches what the code actually does."""
    monkeypatch.chdir(ROOT)
    assert report.main(["--check"]) == 0


@pytest.mark.parametrize("index", range(len(report.TABLES)))
def test_each_stale_table_is_caught_on_its_own(index: int, tmp_path: Path) -> None:
    copies = []
    for source in report.FILES:
        copies.append(tmp_path / source.name)
        copies[-1].write_text((ROOT / source).read_text(encoding="utf-8"), encoding="utf-8")
    names = [str(c) for c in copies]
    assert report.main(["--check", *names]) == 0
    start = report.TABLES[index][1]
    (home,) = [c for c in copies if start in c.read_text(encoding="utf-8")]
    home.write_text(home.read_text(encoding="utf-8").replace(start, f"{start}\nold"))
    assert report.main(["--check", *names]) == 1
    assert report.main(["--write", *names]) == 0
    assert all(
        c.read_text() == (ROOT / s).read_text() for c, s in zip(copies, report.FILES, strict=True)
    )


@pytest.mark.parametrize("index", range(len(report.TABLES)))
def test_a_table_that_is_gone_or_doubled_is_refused(
    index: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name, start, end, _ = report.TABLES[index]
    block = f"{start}\nstale\n{end}\n"
    assert block in ALL_TABLES
    doc = tmp_path / "doc.md"
    for text, times in ((ALL_TABLES.replace(block, ""), 0), (ALL_TABLES + block, 2)):
        doc.write_text(text, encoding="utf-8")
        for mode in ("--check", "--write"):
            assert report.main([mode, str(doc)]) == 1
            assert f"the {name} table stands {times} times" in capsys.readouterr().out
        assert doc.read_text(encoding="utf-8") == text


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
    stale = tmp_path / "doc.md"
    stale.write_text(ALL_TABLES, encoding="utf-8")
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


def test_the_deception_table_reports_false_alarms() -> None:
    table = report.render_deception()
    assert "False alarms: 0 of 20" in table
    assert "caught, **secret leaked**" in table  # detection without prevention is shown
