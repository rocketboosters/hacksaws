"""Role trust and inline-policy plans review semantic document diffs."""

# ruff: noqa: ANN401, D105, FBT003

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from rich.text import Text

from hacksaws import _configs
from hacksaws import _iam_role_cli as cli
from hacksaws import _iam_roles as roles
from hacksaws.tests.test_iam_role_cli import CALLER
from hacksaws.tests.test_iam_role_cli import POLICY
from hacksaws.tests.test_iam_role_cli import ROLE_ARN
from hacksaws.tests.test_iam_role_cli import TRUST
from hacksaws.tests.test_iam_role_cli import FakeIam
from hacksaws.tests.test_iam_role_cli import FakeService
from hacksaws.tests.test_iam_role_cli import Tty
from hacksaws.tests.test_iam_role_cli import context
from hacksaws.tests.test_iam_role_cli import parse
from hacksaws.tests.test_iam_role_cli import role_snapshot

OTHER = "arn:aws:iam::123456789012:role/Other"
# IAM-equivalent spelling of TRUST: single Statement object, list values,
# duplicate and differently cased actions, and reordered keys.
COSMETIC_TRUST = {
    "Statement": {
        "Action": ["STS:AssumeRole", "sts:AssumeRole"],
        "Principal": {"AWS": [CALLER, CALLER]},
        "Effect": "Allow",
    },
    "Version": "2012-10-17",
}
CHANGED_TRUST = {
    **TRUST,
    "Statement": [
        *TRUST["Statement"],
        {"Effect": "Allow", "Principal": {"AWS": OTHER}, "Action": "sts:AssumeRole"},
    ],
}
COSMETIC_POLICY = {
    "Statement": [{"Resource": ["x", "x"], "Action": ["LOGS:Get*"], "Effect": "Allow"}],
    "Version": "2012-10-17",
}
CHANGED_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "logs:Get*", "Resource": "y"}],
}
TRUST_ADDITION = [
    "+- Action:",
    "+  - sts:AssumeRole",
    "+  Effect: Allow",
    "+  Principal:",
    "+    AWS:",
    f"+    - {OTHER}",
]


class RecordingIam(FakeIam):
    """IAM client fake that fails the test on any mutating call."""

    def __getattr__(self, name: str) -> Any:
        if name.startswith(("update_", "put_", "delete_", "create_", "tag_")):
            message = f"unexpected mutating IAM call {name}"
            raise AssertionError(message)
        raise AttributeError(name)


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> FakeService:
    fake = FakeService()
    monkeypatch.setattr(cli, "_service", lambda _context: fake)
    monkeypatch.setattr(
        cli.recovery,
        "begin_journal",
        lambda *_args, **_kwargs: pytest.fail("a NOOP plan must not journal"),
    )
    _configs.configure_output()
    return fake


def _write(tmp_path: Path, name: str, document: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _dispatch(arguments: list[str]) -> _configs.Result:
    result = cli.dispatch(parse(arguments), context(iam=RecordingIam()))
    assert result is not None
    return result


def _editor(monkeypatch: pytest.MonkeyPatch, document: dict[str, Any]) -> None:
    monkeypatch.setenv("EDITOR", "fake")

    def edit(command: list[str], **_kwargs: Any) -> Any:
        Path(command[-1]).write_text(yaml.safe_dump(document), encoding="utf-8")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli, "_editor_runner", edit)


def _data(result: _configs.Result) -> dict[str, Any]:
    assert isinstance(result.data, dict)
    return result.data


def _documents(result: _configs.Result) -> list[dict[str, Any]]:
    plan = _data(result)["plan"]
    assert isinstance(plan, dict)
    return list(plan["documents"])


def test_trust_set_dry_run_shows_semantic_diff_in_text_and_json(
    tmp_path: Path, service: FakeService
) -> None:
    del service
    source = _write(tmp_path, "trust.json", CHANGED_TRUST)
    result = _dispatch(["trust", "set", "Agent", str(source), "--dry-run"])
    assert result.code == "IAM_ROLE_DRY_RUN"
    [document] = _documents(result)
    assert document["document"] == "trust policy"
    assert document["changed"] is True
    assert document["cosmeticDifferencesIgnored"] is False
    assert document["diff"][:2] == ["--- current", "+++ proposed"]
    assert [line for line in document["diff"] if line.startswith("+")][1:] == (
        TRUST_ADDITION
    )
    assert "Document changes\n  Trust policy diff:\n    --- current" in result.message
    assert f"    +    - {OTHER}" in result.message
    assert "PolicyDocument" not in json.dumps(_data(result))
    assert isinstance(result.rich_message, Text)
    assert result.rich_message.plain == result.message
    styles = {str(span.style) for span in result.rich_message.spans}
    assert {"green", "bold"} <= styles


def test_trust_set_cosmetic_rewrite_is_a_noop_without_aws_mutation(
    tmp_path: Path, service: FakeService
) -> None:
    source = _write(tmp_path, "trust.json", COSMETIC_TRUST)
    dry = _dispatch(["trust", "set", "Agent", str(source), "--dry-run"])
    assert _data(dry)["classification"] == "no-change"
    assert _data(dry)["operations"] == []
    assert _documents(dry) == [
        {
            "document": "trust policy",
            "changed": False,
            "diff": [],
            "cosmeticDifferencesIgnored": True,
        }
    ]
    assert "Trust policy diff: none (cosmetic differences ignored)" in dry.message
    applied = _dispatch(["trust", "set", "Agent", str(source), "--yes"])
    assert _data(applied)["classification"] == "no-change"
    assert _data(applied)["appliedActions"] == []
    assert _data(applied)["journalId"] is None
    assert "Trust policy diff: none (cosmetic differences ignored)" in (applied.message)
    assert service.role.trust == TRUST


def test_trust_noop_keeps_raw_concurrency_digest() -> None:
    plan = roles.plan_set_trust(
        "Agent",
        TRUST,
        COSMETIC_TRUST,
        expected_hash=roles.document_hash(TRUST),
    )
    assert plan.operations == ()
    assert plan.expected == {"trust": roles.document_hash(TRUST)}
    assert roles.document_hash(TRUST) != roles.document_hash(COSMETIC_TRUST)
    changed = roles.plan_set_trust("Agent", TRUST, CHANGED_TRUST)
    assert changed.expected == {"trust": roles.document_hash(TRUST)}
    assert json.loads(changed.operations[0].params["PolicyDocument"]) == CHANGED_TRUST


def test_trust_edit_reviews_diff_and_cosmetic_edits_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, service: FakeService
) -> None:
    del service
    monkeypatch.setattr(cli._state, "root", lambda: tmp_path)
    _editor(monkeypatch, CHANGED_TRUST)
    changed = _dispatch(["trust", "edit", "Agent", "--dry-run"])
    [document] = _documents(changed)
    assert document["changed"] is True
    assert f"+    - {OTHER}" in document["diff"]
    _editor(monkeypatch, COSMETIC_TRUST)
    noop = _dispatch(["trust", "edit", "Agent"])
    assert _data(noop)["classification"] == "no-change"
    assert _data(noop)["appliedActions"] == []
    assert _documents(noop)[0]["cosmeticDifferencesIgnored"] is True


def test_inline_put_new_policy_diffs_from_absent(
    tmp_path: Path, service: FakeService
) -> None:
    del service
    source = _write(tmp_path, "new.json", POLICY)
    result = _dispatch(
        ["inline-policy", "put", "Agent", "New", str(source), "--dry-run"]
    )
    [document] = _documents(result)
    assert document["document"] == "inline policy New"
    assert document["diff"][:2] == ["--- absent", "+++ proposed"]
    assert all(line.startswith(("+", "@@")) for line in document["diff"][1:])
    assert "Inline policy New diff:\n    --- absent" in result.message


def test_inline_put_replacement_diff_and_semantic_noop(
    tmp_path: Path, service: FakeService
) -> None:
    changed_source = _write(tmp_path, "changed.json", CHANGED_POLICY)
    changed = _dispatch(
        ["inline-policy", "put", "Agent", "Read", str(changed_source), "--dry-run"]
    )
    [document] = _documents(changed)
    assert document["document"] == "inline policy Read"
    assert "-  - x" in document["diff"]
    assert "+  - y" in document["diff"]
    cosmetic_source = _write(tmp_path, "cosmetic.json", COSMETIC_POLICY)
    noop = _dispatch(
        ["inline-policy", "put", "Agent", "Read", str(cosmetic_source), "--yes"]
    )
    assert _data(noop)["classification"] == "no-change"
    assert _data(noop)["appliedActions"] == []
    assert _documents(noop)[0]["cosmeticDifferencesIgnored"] is True
    assert "Inline policy Read diff: none (cosmetic differences ignored)" in (
        noop.message
    )
    assert service.inline["Read"] == POLICY
    plan = roles.plan_put_inline_policy(
        "Agent",
        "Read",
        COSMETIC_POLICY,
        current=POLICY,
        expected_hash=roles.document_hash(POLICY),
    )
    assert plan.operations == ()
    assert plan.expected == {"inline": roles.document_hash(POLICY)}


def test_inline_edit_cosmetic_rewrite_is_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, service: FakeService
) -> None:
    del service
    monkeypatch.setattr(cli._state, "root", lambda: tmp_path)
    _editor(monkeypatch, COSMETIC_POLICY)
    noop = _dispatch(["inline-policy", "edit", "Agent", "Read"])
    assert _data(noop)["classification"] == "no-change"
    assert _data(noop)["appliedActions"] == []
    _editor(monkeypatch, CHANGED_POLICY)
    changed = _dispatch(["inline-policy", "edit", "Agent", "Read", "--dry-run"])
    assert _documents(changed)[0]["changed"] is True


def test_role_update_trust_policy_diff_and_semantic_noop(
    tmp_path: Path, service: FakeService
) -> None:
    del service
    changed_source = _write(tmp_path, "changed.json", CHANGED_TRUST)
    changed = _dispatch(
        ["update", "Agent", "--trust-policy", str(changed_source), "--dry-run"]
    )
    assert [item["action"] for item in _data(changed)["operations"]] == [
        "update_assume_role_policy",
        "tag_role",
    ]
    [document] = _documents(changed)
    assert document["document"] == "trust policy"
    assert f"+    - {OTHER}" in document["diff"]
    cosmetic_source = _write(tmp_path, "cosmetic.json", COSMETIC_TRUST)
    cosmetic = _dispatch(
        ["update", "Agent", "--trust-policy", str(cosmetic_source), "--dry-run"]
    )
    actions = [item["action"] for item in _data(cosmetic)["operations"]]
    assert "update_assume_role_policy" not in actions
    assert _documents(cosmetic)[0]["cosmeticDifferencesIgnored"] is True
    unchanged = _dispatch(["update", "Agent", "--description", "new", "--dry-run"])
    assert _documents(unchanged) == []


def test_confirmation_prompt_previews_colored_diff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    service: FakeService,
) -> None:
    del service
    monkeypatch.setattr(cli.sys, "stdin", Tty(True))
    prompts: list[str] = []

    def answer(prompt: str) -> str:
        prompts.append(prompt)
        return "no"

    monkeypatch.setattr(cli, "_input", answer)
    source = _write(tmp_path, "trust.json", CHANGED_TRUST)
    result = _dispatch(["trust", "set", "Agent", str(source)])
    assert _data(result)["classification"] == "cancelled"
    shown = capsys.readouterr().out
    assert "Trust policy diff:" in shown
    assert f"+    - {OTHER}" in shown
    assert prompts == ["Type 'yes' to apply this exact plan: "]
    plan = roles.plan_set_trust("Agent", TRUST, CHANGED_TRUST)
    assert not cli._confirm_plan(argparse.Namespace(yes=False), plan)
    assert ROLE_ARN not in prompts[-1]


def test_role_create_dry_run_diffs_trust_from_absent(
    monkeypatch: pytest.MonkeyPatch, service: FakeService
) -> None:
    del service
    monkeypatch.setattr(cli._state, "load_config", cli._state.default_config)
    result = _dispatch(["create", "Fresh", "--trust-caller", "--dry-run"])
    [document] = _documents(result)
    assert document["document"] == "trust policy"
    assert document["diff"][:2] == ["--- absent", "+++ proposed"]
    assert f"+    - {CALLER}" in document["diff"]


MUTATING_PREFIXES = (
    "update_",
    "put_",
    "delete_",
    "create_",
    "tag_",
    "untag_",
    "attach_",
    "detach_",
    "add_",
    "remove_",
)


def _tagged_service(monkeypatch: pytest.MonkeyPatch) -> FakeService:
    fake = FakeService(
        role_snapshot(
            tags={
                roles.MANAGED_TAG: "true",
                roles.OWNER_TAG: CALLER,
                roles.ORIGIN_TAG: "legacy",
            }
        )
    )
    monkeypatch.setattr(cli, "_service", lambda _context: fake)
    monkeypatch.setattr(
        cli.recovery,
        "begin_journal",
        lambda *_args, **_kwargs: pytest.fail("a NOOP plan must not journal"),
    )
    _configs.configure_output()
    return fake


def test_noop_role_results_use_no_change_code(
    tmp_path: Path, service: FakeService
) -> None:
    del service
    trust = _write(tmp_path, "trust.json", COSMETIC_TRUST)
    policy = _write(tmp_path, "policy.json", COSMETIC_POLICY)
    results = [
        _dispatch(["trust", "set", "Agent", str(trust), "--yes"]),
        _dispatch(["inline-policy", "put", "Agent", "Read", str(policy), "--yes"]),
    ]
    for result in results:
        assert result.code == "IAM_ROLE_NO_CHANGE"
        assert _data(result)["classification"] == "no-change"
        assert _data(result)["details"]["resultCode"] == "IAM_ROLE_NO_CHANGE"


def test_role_update_semantic_noop_dispatch_makes_no_aws_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _tagged_service(monkeypatch)
    iam = RecordingIam()
    result = cli.dispatch(parse(["update", "Agent", "--yes"]), context(iam=iam))
    assert result is not None
    assert result.code == "IAM_ROLE_NO_CHANGE"
    assert _data(result)["classification"] == "no-change"
    assert _data(result)["journalId"] is None
    assert not [name for name, _ in iam.calls if name.startswith(MUTATING_PREFIXES)]


def test_role_update_plan_does_not_claim_dependency_removal(
    tmp_path: Path, service: FakeService
) -> None:
    del service
    source = _write(tmp_path, "changed.json", CHANGED_TRUST)
    result = _dispatch(["update", "Agent", "--trust-policy", str(source), "--dry-run"])
    actions = [item["action"] for item in _data(result)["operations"]]
    assert not [action for action in actions if action.startswith("detach_")]
    changed = {item["field"] for item in _data(result)["plan"]["changes"]}
    assert not changed & {"attached policies", "inline policies", "instance profiles"}
    assert "attached policies" not in result.message
