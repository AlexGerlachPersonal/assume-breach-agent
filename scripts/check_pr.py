"""Pull-request checks that keep the docs in step with the code.

1. A change to ``src/`` needs a CHANGELOG entry: writing it is when "what changed for
   readers?" gets asked, and with it whether the README still holds.
2. A pull request's description needs a ``Docs checked:`` line saying what was updated, or
   why nothing needed to be, so a skipped check is visible instead of silent.
3. A ``src/`` change needs an ``Effect on results:`` line: which way the numbers moved.
4. A p-value or range added to any Markdown file needs a ``Stats command:`` line naming the
   command that printed it (``assume_breach_agent.stats`` or ``analyze_live.py``).
5. Published results stay as they were: changing or deleting a file under ``results/`` needs a
   ``Results changed:`` line saying why. A folder's ``summary.md`` is exempt: it is where
   corrections go.
6. Predictions come first: a ``predictions.md`` must be committed before the ``results.jsonl``
   next to it, and may not be touched after. This shows the order of commits. It cannot show
   that nobody ran the experiment before writing the predictions.

CI runs all six on pull requests (the description arrives in ``PR_BODY``, never pasted into a
shell script). Locally, ``--local`` runs the first against ``origin/main``.

Usage: python3 scripts/check_pr.py --base SHA   |   python3 scripts/check_pr.py --local
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterable, Sequence

DOCS_LINE = re.compile(
    r"^[ \t]*(?:[-*][ \t]*)?\**Docs checked:?\**:?[ \t]*([^\s:*<].*)$", re.MULTILINE
)
"""A line of its own: "Docs checked: <what>". Bold or a list item is fine; the label alone,
or the template's "<...>" placeholder left as is, is not."""


def changelog_problem(changed: Iterable[str]) -> str | None:
    files = set(changed)
    if any(f.startswith("src/") for f in files) and "CHANGELOG.md" not in files:
        return "src/ changed but CHANGELOG.md did not: add an entry (and check the README)"
    return None


def docs_line_problem(body: str | None) -> str | None:
    if DOCS_LINE.search(body or "") is None:
        return "the description has no 'Docs checked:' line saying what was updated, or why not"
    return None


EFFECT_LINE = re.compile(
    r"^[ \t]*(?:[-*][ \t]*)?\**Effect on results:?\**:?[ \t]*([^\s:*<].*)$", re.MULTILINE
)
"""A line of its own: "Effect on results: <which way the numbers moved, or none>"."""


def effect_line_problem(changed: Iterable[str], body: str | None) -> str | None:
    """A src/ change must say which way it moved the results, so a fix that flatters the
    defenses is never silent."""
    if not any(f.startswith("src/") for f in changed):
        return None
    if EFFECT_LINE.search(body or "") is None:
        return (
            "src/ changed but the description has no 'Effect on results:' line "
            "(which way the numbers moved, and by how much, or none)"
        )
    return None


STATS_CLAIM = re.compile(
    r"\bp\s*(?:=|<|>|≤|≥)\s*\d*\.\d+"  # a p-value: "p = 0.30", "p < 0.05", "p=.17"
    # a range: "range 38-60%", written with an en dash or a hyphen
    r"|\brange\s+\d+(?:\.\d+)?\s*%?\s*[\u2013-]\s*\d+(?:\.\d+)?\s*%",
    re.IGNORECASE,
)
"""A statistical claim in prose. Naming a method ("a 95% range") is not one; a number is."""

STATS_LINE = re.compile(
    r"^[ \t]*(?:[-*][ \t]*)?\**Stats command:?\**:?[ \t]*([^\s:*<].*)$", re.MULTILINE
)
"""A line of its own: "Stats command: <the command that printed the numbers>"."""

STATS_TOOLS = ("assume_breach_agent.stats", "analyze_live.py")
"""Commands in this repository that print these numbers from the saved records, so a reader
can rerun them: ``python -m assume_breach_agent.stats`` (comparisons, which refuse to count
one model decision more than once) and ``scripts/analyze_live.py``. A private script does not
count: nobody else can rerun it."""


def added_lines(diff: Iterable[str]) -> list[str]:
    """The lines a unified diff adds, without the leading "+" (file headers excluded)."""
    return [line[1:] for line in diff if line.startswith("+") and not line.startswith("+++")]


def stats_line_problem(added: Iterable[str], body: str | None) -> str | None:
    """A p-value or range added to the docs must name the command that produced it, so a
    number worked out by hand (and possibly counting one decision several times) is refused."""
    claims = [line.strip() for line in added if STATS_CLAIM.search(line)]
    if not claims:
        return None
    match = STATS_LINE.search(body or "")
    if match is None or not any(tool in match.group(1) for tool in STATS_TOOLS):
        return (
            f"the diff adds {len(claims)} line(s) with a p-value or range "
            f"(first: {claims[0][:90]!r}) but the description has no 'Stats command:' line "
            f"naming {' or '.join(STATS_TOOLS)}"
        )
    return None


RESULTS_LINE = re.compile(
    r"^[ \t]*(?:[-*][ \t]*)?\**Results changed:?\**:?[ \t]*([^\s:*<].*)$", re.MULTILINE
)
"""A line of its own: "Results changed: <which published files, and why>"."""


def results_line_problem(changes: Iterable[tuple[str, str]], body: str | None) -> str | None:
    """``changes``: git's status letter and the path of each changed file. New files are fine."""
    touched = [
        path
        for status, path in changes
        if path.startswith("results/") and status != "A" and not path.endswith("/summary.md")
    ]
    if touched and RESULTS_LINE.search(body or "") is None:
        return (
            f"{len(touched)} published result file(s) changed or deleted (first: {touched[0]}) "
            "but the description has no 'Results changed:' line saying why"
        )
    return None


PREDICTIONS, RESULTS = "predictions.md", "results.jsonl"


def prediction_folders(changes: Iterable[tuple[str, str]]) -> list[str]:
    """Result folders whose predictions or records this pull request touches."""
    split = (path.rpartition("/") for _, path in changes if path.startswith("results/"))
    return sorted({folder for folder, _, name in split if name in (PREDICTIONS, RESULTS)})


def late_predictions_problem(folder: str) -> str | None:
    """Reads the history of the checked-out commit, so it needs a full clone."""
    # Oldest first: a file deleted and added again still counts from its first appearance.
    added = _git("log", "--reverse", "--diff-filter=A", "--format=%H", "--", f"{folder}/{RESULTS}")
    if not added:
        return None
    # Every commit except the ones that came before the results.
    late = _git(
        "log", "--format=%h", "HEAD", "--not", f"{added[0]}^@", "--", f"{folder}/{PREDICTIONS}"
    )
    if late:
        return (
            f"{folder}/{PREDICTIONS} was written or changed in {late[-1]}, not before its results "
            f"({added[0][:7]}): commit predictions first, and put corrections in summary.md"
        )
    return None


def _changes(base: str) -> list[tuple[str, str]]:
    # Without rename detection a moved file shows as deleted and added.
    lines = _git("diff", "--no-renames", "--name-status", f"{base}...HEAD")
    return [(status, path) for status, _, path in (line.partition("\t") for line in lines)]


def _git(*args: str) -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise SystemExit("check_pr: git not found")
    # A fixed command, no shell; the arguments are this script's own, never outside input.
    out = subprocess.run([git, *args], check=True, capture_output=True, text=True).stdout  # noqa: S603
    return [line for line in out.splitlines() if line]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--base", help="the pull request's base commit (CI)")
    group.add_argument("--local", action="store_true", help="compare with origin/main")
    args = parser.parse_args(argv)
    if args.local:
        changed = _git("diff", "--name-only", "origin/main", "--")
        changed += _git("ls-files", "--others", "--exclude-standard")
        problems = [changelog_problem(changed)]
    else:
        changes = _changes(args.base)
        changed = [path for _, path in changes]
        body = os.environ.get("PR_BODY")
        added = added_lines(_git("diff", "-U0", f"{args.base}...HEAD", "--", "*.md"))
        problems = [
            changelog_problem(changed),
            docs_line_problem(body),
            effect_line_problem(changed, body),
            stats_line_problem(added, body),
            results_line_problem(changes, body),
            *(late_predictions_problem(folder) for folder in prediction_folders(changes)),
        ]
    found = [p for p in problems if p is not None]
    for problem in found:
        print(f"check_pr: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
