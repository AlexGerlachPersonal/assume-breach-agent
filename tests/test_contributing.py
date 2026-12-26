"""The contributing guide and issue forms must match how the repository really works.

Two mistakes would hurt someone else: a guide whose commands pass while CI fails, and a public
form that invites people to publish an unfixed bypass.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
FORMS = {
    p.name: p.read_text(encoding="utf-8")
    for p in (ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml")
}
PRIVATE = "https://github.com/AlexGerlachPersonal/assume-breach-agent/security/advisories/new"


def ci_commands(text: str) -> list[str]:
    return re.findall(r"^ *run: (uv run .+)$", text, re.MULTILINE)


def missing_commands(guide: str) -> list[str]:
    commands = set(guide.splitlines())
    return [c for c in ci_commands(CI) if c not in commands]


def test_the_guide_names_every_command_ci_runs() -> None:
    assert len(ci_commands(CI)) >= 5  # the query finds them
    assert missing_commands(GUIDE) == []
    assert missing_commands(GUIDE.replace("uv run ruff check\n", "")) == ["uv run ruff check"]


def test_the_guide_names_every_line_a_pull_request_needs() -> None:
    template = (ROOT / ".github" / "pull_request_template.md").read_text(encoding="utf-8")
    labels = re.findall(r"^([A-Z][a-z ]+:) <", template, re.MULTILINE)
    assert len(labels) == 4
    assert [label for label in labels if f"`{label}`" not in GUIDE] == []


def test_the_private_link_is_the_one_in_the_security_policy() -> None:
    assert PRIVATE in (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert PRIVATE in GUIDE


@pytest.mark.parametrize("name", ["bug.yml", "defense-bypass.yml"])
def test_every_form_points_to_private_reporting_before_it_asks_anything(name: str) -> None:
    assert set(FORMS) == {"bug.yml", "defense-bypass.yml"}  # a new form needs this check too
    first_question = re.search(r"type: (?!markdown)\w+", FORMS[name])
    assert first_question is not None
    assert PRIVATE in FORMS[name][: first_question.start()]


def test_the_bypass_form_cannot_be_sent_without_saying_the_gap_is_public() -> None:
    form = FORMS["defense-bypass.yml"]
    box = form.partition("- type: checkboxes")[2].partition("\n  - type:")[0]
    assert "already public" in box and "required: true" in box
    assert form.index("- type: checkboxes") < form.index("- type: input")
