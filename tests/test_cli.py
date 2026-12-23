"""python -m sokanzu: the commands the manifests and the image use, and nothing else."""

import re
import tomllib
from pathlib import Path

import pytest

import sokanzu
from sokanzu import __main__ as cli

ROOT = Path(__file__).resolve().parents[1]


def test_version_prints_the_package_version(capsys):
    assert cli.main(["version"]) == 0
    assert capsys.readouterr().out.strip() == sokanzu.__version__


@pytest.mark.parametrize("argv", [[], ["bogus"], ["sync", "extra"], ["token", "only-one"]])
def test_anything_else_prints_the_usage(argv, capsys):
    assert cli.main(argv) == 2
    assert "usage: sokanzu <command>" in capsys.readouterr().err


def test_every_command_the_manifests_run_exists():
    manifests = "".join(p.read_text() for p in (ROOT / "deploy/kustomize/base").glob("*.yaml"))
    for command in ("sync", "reason", "fetch-dump"):
        assert f'args: ["{command}"]' in manifests
        assert re.search(rf"^\s*{command}\s", cli.__doc__, re.MULTILINE)


def test_the_image_pins_are_exact():
    pins = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    assert pins and all("==" in pin for pin in pins)
