"""End-to-end checks where credential output meets plan and list output."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from hacksaws import _cli
from hacksaws import _credential_source
from hacksaws import _iam_cli
from hacksaws import _iam_policy_cli as policy_cli
from hacksaws import _iam_role_cli as role_cli
from hacksaws import _state
from hacksaws.tests import test_iam_role_cli as role_tests
from hacksaws.tests.test_iam_managed_policies import ACCOUNT
from hacksaws.tests.test_iam_managed_policies import CHANGED
from hacksaws.tests.test_iam_managed_policies import StatefulIam
from hacksaws.tests.test_iam_managed_policies import make_service
from hacksaws.tests.test_role_plan_diffs import CHANGED_TRUST
from hacksaws.tests.test_role_plan_diffs import RecordingIam


@pytest.fixture(autouse=True)
def builtin_adapters() -> Iterator[None]:
    """Start from the bundled adapters even if another test left stubs behind."""
    _iam_cli.clear_adapters()
    yield
    _iam_cli.clear_adapters()


def _source() -> _credential_source.CredentialSource:
    return _credential_source.for_directory(
        "admin", Path.home() / ".aws", profile_source="AWS_PROFILE"
    )


@pytest.fixture
def policy_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    service = make_service(StatefulIam())
    monkeypatch.setattr(policy_cli, "_service", lambda _context: service)
    monkeypatch.setattr(policy_cli, "_durable_reconcile", lambda *_args: "journal-1")
    monkeypatch.setattr(policy_cli._state, "load_config", _state.default_config)
    context = SimpleNamespace(
        iam=Mock(),
        sts=Mock(),
        access_analyzer=Mock(),
        account_id=ACCOUNT,
        partition="aws",
        arn=f"arn:aws:iam::{ACCOUNT}:user/tester",
        credential_source=_source(),
    )
    monkeypatch.setattr(_iam_cli.IamCommandContext, "create", lambda _args: context)
    path = tmp_path / "AgentRead.json"
    path.write_text(json.dumps(CHANGED), encoding="utf-8")
    return path


@pytest.fixture
def trust_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    fake = role_tests.FakeService()
    monkeypatch.setattr(role_cli, "_service", lambda _context: fake)
    context = role_tests.context(iam=RecordingIam())
    context.credential_source = _source()
    monkeypatch.setattr(_iam_cli.IamCommandContext, "create", lambda _args: context)
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(CHANGED_TRUST), encoding="utf-8")
    return path


def _tty(monkeypatch: pytest.MonkeyPatch, *, value: bool) -> None:
    monkeypatch.setattr("sys.stdin", role_tests.Tty(value))


def _recorder(prompts: list[str]) -> Any:  # noqa: ANN401 - input() stand-in
    def respond(prompt: str) -> str:
        prompts.append(prompt)
        return "no"

    return respond


def test_policy_dry_run_text_keeps_credentials_with_styled_diff(
    policy_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _tty(monkeypatch, value=False)
    _cli.console_main(
        [
            "iam",
            "policy",
            "update",
            "AgentRead",
            str(policy_file),
            "--dry-run",
            "--local-validation-only",
        ]
    )
    out = capsys.readouterr().out
    assert out.count("Credentials:") == 1
    assert out.index("Credentials:") < out.index("Document diff:")


def test_role_dry_run_text_keeps_credentials_with_styled_diff(
    trust_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _tty(monkeypatch, value=False)
    _cli.console_main(
        ["iam", "role", "trust", "set", "Agent", str(trust_file), "--dry-run"]
    )
    out = capsys.readouterr().out
    assert out.count("Credentials:") == 1
    assert out.index("Credentials:") < out.index("Trust policy diff")


def test_policy_confirmation_required_text_shows_credentials(
    policy_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _tty(monkeypatch, value=False)
    result = _cli.console_main(
        [
            "iam",
            "policy",
            "update",
            "AgentRead",
            str(policy_file),
            "--local-validation-only",
        ]
    )
    assert result.code == "IAM_POLICY_CONFIRMATION_REQUIRED"
    assert capsys.readouterr().err.count("Credentials:") == 1


def test_policy_prompt_prints_credentials_once_before_plan(
    policy_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _tty(monkeypatch, value=True)
    prompts: list[str] = []
    monkeypatch.setattr("builtins.input", _recorder(prompts))
    result = _cli.console_main(
        [
            "iam",
            "policy",
            "update",
            "AgentRead",
            str(policy_file),
            "--local-validation-only",
        ]
    )
    out = capsys.readouterr().out
    assert result.code == "IAM_POLICY_CANCELLED"
    assert out.count("Credentials:") == 1
    assert out.index("Credentials:") < out.index("Document diff:")
    assert all("Credentials:" not in prompt for prompt in prompts)


def test_role_prompt_prints_credentials_once_before_plan(
    trust_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _tty(monkeypatch, value=True)
    prompts: list[str] = []
    monkeypatch.setattr(role_cli, "_input", _recorder(prompts))
    _cli.console_main(["iam", "role", "trust", "set", "Agent", str(trust_file)])
    out = capsys.readouterr().out
    assert out.count("Credentials:") == 1
    assert out.index("Credentials:") < out.index("Trust policy diff")
    assert prompts == ["Type 'yes' to apply this exact plan: "]


@pytest.mark.parametrize("command", [["policy", "list"], ["role", "list"]])
def test_list_output_combines_credentials_and_managed_hint(
    command: list[str],
    policy_file: Path,
    trust_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    del policy_file, trust_file
    _tty(monkeypatch, value=False)
    _cli.console_main(["iam", *command])
    out = capsys.readouterr().out
    assert out.count("Credentials:") == 1
    assert out.index("Credentials:") < out.index("Showing hacksaws-managed")
    _cli.console_main(["--json", "iam", *command])
    data = json.loads(capsys.readouterr().out)["data"]
    assert data["credentials"]["profile"] == "admin"
    assert data["managedOnly"] is True
