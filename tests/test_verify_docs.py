"""The release-verification commands in the docs must check what they claim to check.

A verify command with the wrong identity refuses every good release, and one with no identity
accepts too much. Neither shows up until someone follows the docs, so they are checked against
the release workflow here. Each check is first shown failing on doctored text.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/AlexGerlachPersonal/assume-breach-agent"
DOCS = {
    name: (ROOT / name).read_text(encoding="utf-8")
    for name in ("SECURITY.md", "docs/verify-a-release.md")
}
IDENTITY = re.compile(r'"(https://[^"\s]+@[^"\s]+)"')


def bad_identities(text: str) -> list[str]:
    """Signing identities that are not a workflow in this repository that can sign, on a tag."""
    bad = []
    for identity in IDENTITY.findall(text):
        workflow, _, ref = identity.partition("@")
        path = workflow.removeprefix(f"{REPO}/")
        file = ROOT / path
        signs = path != workflow and file.is_file() and "id-token: write" in file.read_text()
        if not signs or not re.fullmatch(r"refs/tags/v(\$VERSION|<version>)", ref):
            bad.append(identity)
    return bad


def verify_commands(text: str) -> list[str]:
    """Every ``sigstore ... verify github`` command in a bash block, continuation lines joined."""
    blocks = re.findall(r"```bash\n(.*?)```", text, re.DOTALL)
    lines = [line for block in blocks for line in block.replace("\\\n", " ").splitlines()]
    return [line for line in lines if re.search(r"\bsigstore\S* verify github\b", line)]


def without_identity(text: str) -> list[str]:
    return [c for c in verify_commands(text) if "--cert-identity" not in c]


def test_a_wrong_identity_is_caught() -> None:
    good = f"{REPO}/.github/workflows/release.yml@refs/tags/v$VERSION"
    wrong = [
        good.replace("AlexGerlachPersonal", "someone-else"),
        good.replace("release.yml", "renamed.yml"),
        good.replace("release.yml", "ci.yml"),  # exists, but cannot sign
        good.replace("refs/tags/v$VERSION", "refs/heads/main"),
    ]
    assert bad_identities("\n".join(f'"{i}"' for i in [good, *wrong])) == wrong


def test_a_command_with_no_identity_is_caught() -> None:
    weak = "uvx sigstore@4.6.0 verify github --repository a/b x.whl"
    text = f"```bash\n{weak}\nuvx sigstore verify github \\\n  --cert-identity i x.whl\n```\n"
    assert len(verify_commands(text)) == 2
    assert without_identity(text) == [weak]


@pytest.mark.parametrize("name", sorted(DOCS))
def test_the_docs_check_the_release_workflows_identity(name: str) -> None:
    assert IDENTITY.findall(DOCS[name])  # there is one to check
    assert bad_identities(DOCS[name]) == []


@pytest.mark.parametrize("name", sorted(DOCS))
def test_every_documented_command_names_an_identity(name: str) -> None:
    assert verify_commands(DOCS[name])  # there is one to check
    assert without_identity(DOCS[name]) == []
