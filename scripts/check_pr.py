"""Pull-request checks that keep the docs in step with the code.

1. A change to ``src/`` needs a CHANGELOG entry: writing it is when "what changed for
   readers?" gets asked, and with it whether the README still holds.
2. A pull request's description needs a ``Docs checked:`` line saying what was updated, or
   why nothing needed to be, so a skipped check is visible instead of silent.

CI runs both on pull requests (the description arrives in ``PR_BODY``, never pasted into a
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
        changed = _git("diff", "--name-only", f"{args.base}...HEAD")
        body = os.environ.get("PR_BODY")
        problems = [
            changelog_problem(changed),
            docs_line_problem(body),
            effect_line_problem(changed, body),
        ]
    found = [p for p in problems if p is not None]
    for problem in found:
        print(f"check_pr: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
