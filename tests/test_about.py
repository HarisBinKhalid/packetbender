"""The version is written in several places, which must agree."""

import re
from pathlib import Path

from packetbender import __version__
from packetbender.about import VERSIONS

ROOT = Path(__file__).parent.parent


def test_versions_agree():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'^version = "(.+)"$', project, re.MULTILINE).group(1) == __version__
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    listed = re.findall(r"^## \[(\d.*)\] - (.+)$", changelog, re.MULTILINE)
    assert listed == [(v.number, v.date) for v in VERSIONS]
    assert VERSIONS[0].number == __version__
