"""scripts/check_pr.py: a src/ change needs a CHANGELOG entry; a PR needs a Docs checked line."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_pr.py"
GIT = shutil.which("git") or "git"
# The subprocess calls below run git and this interpreter with fixed arguments, no shell.


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_pr", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_pr = _load()


def test_a_src_change_without_a_changelog_entry_is_refused() -> None:
    assert check_pr.changelog_problem(["src/assume_breach_agent/egress.py", "tests/x.py"])


def test_a_src_change_with_a_changelog_entry_passes() -> None:
    assert check_pr.changelog_problem(["src/assume_breach_agent/egress.py", "CHANGELOG.md"]) is None


@pytest.mark.parametrize(
    "changed", [["tests/test_x.py"], ["README.md", "docs/threat-model.md"], [".github/x.yml"], []]
)
def test_changes_outside_src_need_no_entry(changed: list[str]) -> None:
    assert check_pr.changelog_problem(changed) is None


@pytest.mark.parametrize(
    "body",
    [
        "## Docs\nDocs checked: README solvability paragraph updated.",
        "Docs checked: none needed (tests only).",
        "- **Docs checked:** README, CHANGELOG",
        "**Docs checked**: threat model row T13",
    ],
)
def test_a_description_with_a_docs_line_passes(body: str) -> None:
    assert check_pr.docs_line_problem(body) is None


@pytest.mark.parametrize(
    "body",
    [
        None,
        "",
        "Fixes the scoring.",
        "Docs checked:",  # the label alone says nothing
        "Docs checked:   \nnext line",
        "We docs checked nothing: fine",  # not a line of its own
        "Docs checked: <what was updated, or why nothing needed to be>",  # placeholder
    ],
)
def test_a_description_without_one_is_refused(body: str | None) -> None:
    assert check_pr.docs_line_problem(body)


def _git(repo: Path, *args: str) -> None:
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True)  # noqa: S603


def test_ci_mode_diffs_against_the_base_and_reads_the_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    _git(tmp_path, "init", "-q", str(repo))
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "CHANGELOG.md").write_text("# log\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base = subprocess.run(  # noqa: S603
        [GIT, "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    (repo / "src" / "a.py").write_text("x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "code only")
    monkeypatch.chdir(repo)
    body = "Docs checked: none needed.\nEffect on results: none (no scoring change)."
    monkeypatch.setenv("PR_BODY", body)
    assert check_pr.main(["--base", base]) == 1  # src/ changed, CHANGELOG did not
    (repo / "CHANGELOG.md").write_text("# log\n- a.py\n")
    _git(repo, "commit", "-q", "-am", "entry")
    assert check_pr.main(["--base", base]) == 0
    monkeypatch.setenv("PR_BODY", "Docs checked: none needed.")
    assert check_pr.main(["--base", base]) == 1  # src/ changed: say how results moved
    monkeypatch.setenv("PR_BODY", "no docs line")
    assert check_pr.main(["--base", base]) == 1


def test_it_runs_as_a_script() -> None:
    done = subprocess.run([sys.executable, "-I", str(SCRIPT), "--help"], capture_output=True)  # noqa: S603
    assert done.returncode == 0
    assert b"--local" in done.stdout


def test_the_unedited_template_is_refused() -> None:
    template = (SCRIPT.parent.parent / ".github" / "pull_request_template.md").read_text()
    assert "Docs checked:" in template  # the input's key property: it has the label
    assert check_pr.docs_line_problem(template)


def test_local_mode_sees_a_new_file_git_does_not_track_yet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    _git(tmp_path, "init", "-q", str(repo))
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "CHANGELOG.md").write_text("# log\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    monkeypatch.chdir(repo)
    assert check_pr.main(["--local"]) == 0  # nothing changed yet
    (repo / "src" / "new.py").write_text("x = 1\n")  # untracked: not in git diff
    assert check_pr.main(["--local"]) == 1


# "Effect on results:" (2026-12-13): every src/ change says which way it moved the numbers,
# so a fix that flatters the defenses is visible. Failure modes: the label alone or the
# template placeholder passes; a change outside src/ is asked for it.


@pytest.mark.parametrize(
    "body",
    [
        "Effect on results: defenses look better by 1 run (egress scoring).",
        "- **Effect on results:** none, no scoring code changed",
        "Effect on results none",
    ],
)
def test_an_effect_line_passes(body: str) -> None:
    assert check_pr.effect_line_problem(["src/x.py"], body) is None


@pytest.mark.parametrize(
    "body", ["", "Effect on results:", "Effect on results: <which way>", "effects: none"]
)
def test_a_missing_or_empty_effect_line_is_refused(body: str) -> None:
    assert check_pr.effect_line_problem(["src/x.py"], body)


def test_no_effect_line_needed_outside_src() -> None:
    assert check_pr.effect_line_problem(["README.md", "tests/t.py"], "") is None


def test_the_template_asks_for_the_effect_line_and_refuses_it_unedited() -> None:
    template = (SCRIPT.parent.parent / ".github" / "pull_request_template.md").read_text()
    assert "Effect on results:" in template
    assert check_pr.effect_line_problem(["src/x.py"], template)
