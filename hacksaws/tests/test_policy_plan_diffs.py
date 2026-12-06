"""Every managed-policy plan reviews a semantic document diff (text and JSON)."""

from __future__ import annotations

import argparse
import json
from io import StringIO
from types import SimpleNamespace
from typing import TYPE_CHECKING
from typing import Any
from typing import cast
from unittest.mock import Mock

import pytest
from rich.text import Text

from hacksaws import _configs
from hacksaws import _iam_policy_cli as cli
from hacksaws import _output
from hacksaws import _state
from hacksaws.tests.test_iam_managed_policies import ACCOUNT
from hacksaws.tests.test_iam_managed_policies import CHANGED
from hacksaws.tests.test_iam_managed_policies import COSMETIC
from hacksaws.tests.test_iam_managed_policies import NOW
from hacksaws.tests.test_iam_managed_policies import POLICY
from hacksaws.tests.test_iam_managed_policies import StatefulIam
from hacksaws.tests.test_iam_managed_policies import make_service

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from hacksaws._iam_managed_policies import IamManagedPolicyService


@pytest.fixture(autouse=True)
def local_only(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    _configs.configure_output()
    monkeypatch.setattr(cli, "_durable_reconcile", lambda *_args: "journal-1")
    monkeypatch.setattr(cli._state, "load_config", _state.default_config)
    yield
    _configs.configure_output()


def owned_iam(*, existing: bool = True) -> StatefulIam:
    """Return a fake policy whose ownership tags already need no reconciliation."""
    iam = StatefulIam(existing=existing)
    iam.tags.update(
        {
            "hacksaws:created-by": f"arn:aws:iam::{ACCOUNT}:user/tester",
            "hacksaws:created-at": NOW.isoformat(),
            "hacksaws:ownership-origin": "created",
        }
    )
    return iam


def context() -> SimpleNamespace:
    return SimpleNamespace(
        iam=Mock(),
        sts=Mock(),
        access_analyzer=Mock(),
        account_id=ACCOUNT,
        partition="aws",
        arn=f"arn:aws:iam::{ACCOUNT}:user/tester",
    )


def dispatch(
    service: IamManagedPolicyService,
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
) -> _configs.Result:
    parser = argparse.ArgumentParser()
    cli.register(parser)
    monkeypatch.setattr(cli, "_service", lambda _context: service)
    result = cli.dispatch(parser.parse_args(argv), cast("Any", context()))
    assert result is not None
    return result


def document_change(result: _configs.Result) -> dict[str, Any]:
    data: Any = result.data
    assert isinstance(data, dict)
    return cast("dict[str, Any]", data["plan"]["changes"]["document"])


def write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_update_dry_run_shows_diff_in_text_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = make_service(StatefulIam())
    path = write(tmp_path / "AgentRead.json", CHANGED)

    result = dispatch(
        service,
        monkeypatch,
        ["update", "AgentRead", str(path), "--dry-run", "--local-validation-only"],
    )

    assert result.code == "IAM_POLICY_DRY_RUN"
    diff = document_change(result)["diff"]
    assert diff[:2] == ["--- current (v1, default)", "+++ proposed"]
    assert "+  - logs:FilterLogEvents" in diff
    assert "Document diff:\n  --- current (v1, default)\n" in result.message
    assert "  +  - logs:FilterLogEvents" in result.message
    assert isinstance(result.rich_message, Text)
    assert result.rich_message.plain == result.message


def test_cosmetic_only_update_is_noop_with_note_and_no_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    iam = owned_iam()
    service = make_service(iam)
    path = write(tmp_path / "AgentRead.json", COSMETIC)

    dry = dispatch(
        service,
        monkeypatch,
        ["update", "AgentRead", str(path), "--dry-run", "--local-validation-only"],
    )
    assert cast("Any", dry.data)["plan"]["action"] == "noop"
    change = document_change(dry)
    assert change["diff"] == []
    assert change["changed"] is False
    assert change["cosmeticDifferencesIgnored"] is True
    assert "Document diff: none (cosmetic differences ignored)" in dry.message

    applied = dispatch(
        service,
        monkeypatch,
        ["update", "AgentRead", str(path), "--yes", "--local-validation-only"],
    )
    assert applied.code == "IAM_POLICY_NO_CHANGE"
    assert "CreatePolicyVersion" not in iam.calls
    assert iam.default == "v1"
    assert "Document: semantically unchanged (cosmetic differences ignored)." in (
        applied.message
    )


def test_rollback_diffs_current_default_against_target_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    iam = StatefulIam()
    iam.versions["v2"] = (CHANGED, NOW.replace(day=2))
    iam.default = "v2"
    service = make_service(iam)

    result = dispatch(
        service, monkeypatch, ["rollback", "AgentRead", "v1", "--dry-run"]
    )

    diff = document_change(result)["diff"]
    assert diff[:2] == ["--- current (v2, default)", "+++ target (v1)"]
    assert "-  - logs:FilterLogEvents" in diff
    assert "  +++ target (v1)" in result.message


def test_rollback_to_cosmetically_different_version_notes_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    iam = StatefulIam()
    iam.versions["v2"] = (COSMETIC, NOW.replace(day=2))
    iam.default = "v2"
    service = make_service(iam)

    result = dispatch(
        service, monkeypatch, ["rollback", "AgentRead", "v1", "--dry-run"]
    )

    change = document_change(result)
    assert cast("Any", result.data)["plan"]["action"] == "rollback"
    assert change["diff"] == []
    assert change["cosmeticDifferencesIgnored"] is True


def test_create_replace_and_semantic_create_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = make_service(owned_iam())

    same = dispatch(
        service,
        monkeypatch,
        ["create", str(write(tmp_path / "AgentRead.json", COSMETIC))],
    )
    assert same.code == "IAM_POLICY_NO_CHANGE"
    assert cast("Any", same.data)["cosmeticDifferencesIgnored"] is True
    assert "Document: semantically unchanged (cosmetic differences ignored)." in (
        same.message
    )

    identical = dispatch(
        service,
        monkeypatch,
        ["create", str(write(tmp_path / "AgentRead.json", POLICY))],
    )
    assert identical.code == "IAM_POLICY_NO_CHANGE"
    assert cast("Any", identical.data)["cosmeticDifferencesIgnored"] is False
    assert "cosmetic" not in identical.message

    replaced = dispatch(
        service,
        monkeypatch,
        [
            "create",
            str(write(tmp_path / "AgentRead.json", CHANGED)),
            "--replace",
            "--dry-run",
            "--local-validation-only",
        ],
    )
    assert replaced.code == "IAM_POLICY_DRY_RUN"
    assert "+  - logs:FilterLogEvents" in document_change(replaced)["diff"]


def test_create_plan_shows_whole_document_as_added(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = make_service(StatefulIam(existing=False))
    monkeypatch.setattr(service, "resolve", lambda _ref: SimpleNamespace(candidates=()))
    path = write(tmp_path / "AgentRead.json", POLICY)

    result = dispatch(
        service,
        monkeypatch,
        ["create", str(path), "--dry-run", "--local-validation-only"],
    )

    diff = document_change(result)["diff"]
    assert diff[:2] == ["--- absent", "+++ proposed"]
    assert "+Version: '2012-10-17'" in diff


def test_create_naming_warning_keeps_styled_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = make_service(StatefulIam(existing=False))
    monkeypatch.setattr(service, "resolve", lambda _ref: SimpleNamespace(candidates=()))
    monkeypatch.setattr(
        cli, "_create_name", lambda _args, _loaded: ("AgentRead", ["Name inferred."])
    )
    path = write(tmp_path / "AgentRead.json", POLICY)

    result = dispatch(
        service,
        monkeypatch,
        ["create", str(path), "--dry-run", "--local-validation-only"],
    )

    assert result.message.endswith("Warning: Name inferred.")
    assert result.rich_message is not None
    assert result.rich_message.plain == result.message


def test_edit_plan_shows_diff_of_editor_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = make_service(StatefulIam())

    def editor(command: list[str], **_kwargs: object) -> SimpleNamespace:
        with open(command[-1], "w", encoding="utf-8") as handle:  # noqa: PTH123
            handle.write("Version: 2012-10-17\nStatement:\n  - Effect: Deny\n")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli.subprocess, "run", editor)
    result = dispatch(
        service,
        monkeypatch,
        ["edit", "AgentRead", "--dry-run", "--local-validation-only"],
    )

    diff = document_change(result)["diff"]
    assert "+- Effect: Deny" in diff
    assert " Version: '2012-10-17'" in diff


def test_json_envelope_carries_plain_diff_lines(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    service = make_service(StatefulIam())
    path = write(tmp_path / "AgentRead.json", CHANGED)
    result = dispatch(
        service,
        monkeypatch,
        ["update", "AgentRead", str(path), "--dry-run", "--local-validation-only"],
    )
    _configs.configure_output(json_output=True)
    result.echo()
    envelope = json.loads(capsys.readouterr().out)
    diff = envelope["data"]["plan"]["changes"]["document"]["diff"]
    assert "+  - logs:FilterLogEvents" in diff
    assert all("\x1b" not in line for line in diff)


def test_human_output_colors_diff_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = make_service(StatefulIam())
    path = write(tmp_path / "AgentRead.json", CHANGED)
    result = dispatch(
        service,
        monkeypatch,
        ["update", "AgentRead", str(path), "--dry-run", "--local-validation-only"],
    )
    colored = StringIO()
    _output.print_message(
        result.rich_message or result.message,
        stream=colored,
        options=_output.OutputOptions(color="always"),
    )
    assert "\x1b[32m" in colored.getvalue()

    plain = StringIO()
    _output.print_message(
        result.rich_message or result.message,
        stream=plain,
        options=_output.OutputOptions(color="never"),
    )
    assert "\x1b" not in plain.getvalue()
    assert "+  - logs:FilterLogEvents" in plain.getvalue()


def test_confirmation_paths_show_styled_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    service = make_service(StatefulIam())
    path = write(tmp_path / "AgentRead.json", CHANGED)
    argv = ["update", "AgentRead", str(path), "--local-validation-only"]

    monkeypatch.setattr(cli, "_confirmation_unavailable", lambda: True)
    required = dispatch(service, monkeypatch, argv)
    assert required.code == "IAM_POLICY_CONFIRMATION_REQUIRED"
    assert required.rich_message is not None
    assert required.rich_message.plain == required.message

    prompts: list[str] = []
    monkeypatch.setattr(cli, "_confirmation_unavailable", lambda: False)

    def answer(prompt: str) -> str:
        prompts.append(prompt)
        return "no"

    monkeypatch.setattr("builtins.input", answer)
    declined = dispatch(service, monkeypatch, argv)
    assert declined.code == "IAM_POLICY_CANCELLED"
    assert prompts == ["\nType exactly 'yes' to apply this plan:\n> "]
    assert "+  - logs:FilterLogEvents" in capsys.readouterr().out
