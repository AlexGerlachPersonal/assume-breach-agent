import re
from pathlib import Path

import assume_breach_agent

ROOT = Path(__file__).parents[1]


def test_version_is_exposed() -> None:
    assert assume_breach_agent.__version__ == "0.5.0"


def test_every_place_names_the_same_release() -> None:
    version = assume_breach_agent.__version__
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    dated = re.findall(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d\d-\d\d$", changelog, re.M)
    assert dated[0] == version
    assert f"/compare/v{dated[1]}...v{version}\n" in changelog
    assert f"/compare/v{version}...HEAD\n" in changelog
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"The latest release is v{version};" in readme
    assert f'\nversion = "{version}"\n' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
