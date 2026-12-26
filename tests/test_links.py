"""Links between this repository's own documents must lead somewhere.

GitHub shows a broken anchor as a normal link that silently lands at the top of the page, so
nobody notices when a heading is renamed or moves to another file. Only links inside the
repository are checked; nothing here uses the network.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FILES = sorted(
    [
        *ROOT.glob("*.md"),
        *(ROOT / "docs").glob("*.md"),
        *(ROOT / "results").rglob("*.md"),
        *(ROOT / "examples").rglob("*.md"),
    ]
)
LINK = re.compile(r"\]\(([^)\s]+)\)")
FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)


def anchors(text: str) -> set[str]:
    """The anchors GitHub gives a document's headings (a repeated heading gets -1, -2, ...)."""
    seen: Counter[str] = Counter()
    found = set()
    for title in re.findall(r"^#{1,6} +(.+?) *$", FENCE.sub("", text), re.MULTILINE):
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", plain.lower()).replace(" ", "-")
        found.add(f"{slug}-{seen[slug]}" if seen[slug] else slug)
        seen[slug] += 1
    return found


def broken_links(file: Path) -> list[str]:
    bad = []
    for link in LINK.findall(FENCE.sub("", file.read_text(encoding="utf-8"))):
        if re.match(r"[a-z]+:", link):  # https:, mailto:
            continue
        path, _, anchor = link.partition("#")
        target = (file.parent / path).resolve() if path else file
        if not target.exists() or (
            anchor and anchor not in anchors(target.read_text(encoding="utf-8"))
        ):
            bad.append(link)
    return bad


def test_anchors_are_the_ones_github_makes() -> None:
    text = '# A b\n## Qwen3.5-4B again, with both names\n### A b\n## Does "x" work: `y`?\n'
    assert anchors(text + "```bash\n# not a heading\n```\n") == {
        "a-b",
        "a-b-1",
        "qwen35-4b-again-with-both-names",
        "does-x-work-y",
    }


def test_broken_links_are_caught(tmp_path: Path) -> None:
    (tmp_path / "other.md").write_text("## Real heading\n")
    doc = tmp_path / "doc.md"
    doc.write_text(
        "## Here\n[a](#here) [b](#gone) [c](other.md) [d](missing.md) [e](other.md#real-heading) "
        "[f](other.md#renamed) [g](https://example.com/#x)\n```\n[h](in-a-code-block.md)\n```\n"
    )
    assert broken_links(doc) == ["#gone", "missing.md", "other.md#renamed"]


def test_there_are_links_to_check() -> None:
    links = [link for f in FILES for link in LINK.findall(f.read_text(encoding="utf-8"))]
    assert sum(link.startswith("#") or ".md#" in link for link in links) >= 5
    assert {"README.md", "threat-model.md", "summary.md"} <= {f.name for f in FILES}


@pytest.mark.parametrize("file", FILES, ids=lambda f: str(f.relative_to(ROOT)))
def test_every_internal_link_works(file: Path) -> None:
    assert broken_links(file) == []
