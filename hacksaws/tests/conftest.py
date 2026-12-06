"""Shared sandbox for every test: no real home folder, AWS files, or AWS env."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _isolated_aws_environment(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Point HOME at a fresh folder and drop inherited AWS and Hacksaws state.

    Credential resolution falls back to ``~/.aws`` and boto3's default provider
    chain, so tests must never see the developer's real files or variables.
    Instance metadata is disabled so an unstubbed ambient chain cannot reach the
    network; tests that need other values set them explicitly.
    """
    home: Path = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("HACKSAWS_HOME", raising=False)
    for key in list(os.environ):
        if key.startswith("AWS_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
