"""Commands on an active managed session use the files recorded in that session.

A session record with no stored paths means the standard ``FOLDER/credentials``
and ``FOLDER/config`` layout. While such a session (or one that recorded a split
layout) is active, re-login, logout, ``profile region``, and status operate on
the recorded files even when ``AWS_CONFIG_FILE``/``AWS_SHARED_CREDENTIALS_FILE``
now resolve elsewhere, and they warn that the new layout is ignored. Also covers
logout naming a target's destination, the ambiguous lone six-digit MFA
positional, and saved targets rejecting folder flags on every write command.
Every test runs inside the sandboxed HOME and AWS environment from
``conftest.py``.
"""

from __future__ import annotations

import json
import stat
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

from hacksaws import _cli
from hacksaws import _configs
from hacksaws import _credential_source
from hacksaws import _sessions
from hacksaws import _state

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/AgentSession"


def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HACKSAWS_HOME", str(tmp_path / "state"))
    data = _state.default_config()
    data["accounts"]["Prod"] = {"id": ACCOUNT, "partition": "aws"}
    data["targets"]["Saved"] = {
        "source_account": "Prod",
        "source_profile": "from-target",
        "source_directory": str(tmp_path / "target-aws"),
    }
    data["targets"]["Out"] = {
        "source_account": "Prod",
        "source_profile": "src",
        "source_location": "default",
        "destination_location": "agent",
        "destination_profile": "agent",
    }
    _state.save_config(data)


def _ini(path: Path, sections: dict[str, dict[str, str]]) -> None:
    parser = _sessions._read_ini(path)
    parser.read_dict(sections)
    _sessions._write_ini(path, parser)


def _profile_files(
    credentials: Path, config: Path, profile: str, *, region: str, key: str
) -> None:
    _ini(
        credentials,
        {
            profile: {"aws_access_key_id": key, "aws_secret_access_key": "secret"},
            "unrelated": {"aws_access_key_id": "OTHER", "aws_secret_access_key": "x"},
        },
    )
    _ini(
        config,
        {
            f"profile {profile}": {
                "region": region,
                "mfa_serial": f"arn:aws:iam::{ACCOUNT}:mfa/{profile}",
            },
            "profile unrelated": {"region": "ap-south-1"},
        },
    )


def _snapshot(paths: list[Path]) -> dict[Path, bytes]:
    for path in paths:
        path.chmod(0o600)
    return {path: path.read_bytes() for path in paths}


def _assert_unchanged(before: dict[Path, bytes]) -> None:
    for path, content in before.items():
        assert path.read_bytes() == content, path
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path


def _mfa_patches() -> tuple[Any, Any]:
    session = MagicMock(region_name="us-west-2")
    frozen = session.get_credentials.return_value.get_frozen_credentials.return_value
    frozen.access_key = "ASIAMFA"
    frozen.secret_key = "mfa-" + "secret"
    frozen.token = "mfa-" + "token"
    return (
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:iam::{ACCOUNT}:user/test"),
        ),
        patch("hacksaws._sessions._mfa_session", return_value=session),
    )


def _mfa_login(*arguments: str) -> _configs.Result:
    identity, mfa = _mfa_patches()
    with identity, mfa:
        result = _cli.console_main(["mfa", "login", *arguments])
    assert result.exit_code == 0, result.message
    return result


def _ignored(variable_or_path: str, uses: str, profile: str = "dev") -> str:
    return (
        f"{variable_or_path} is ignored for profile {profile!r} because its active "
        f"session uses {uses}; run `hacksaws logout {profile}` first to switch files."
    )


# --- finding 1: no cross-file overwrite ---------------------------------------


def test_standard_session_relogin_with_new_config_env_never_crosses_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``mfa login dev`` then ``AWS_CONFIG_FILE=/other/config mfa login dev``."""
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    other = tmp_path / "other" / "config"
    _profile_files(
        aws / "credentials", aws / "config", "dev", region="us-west-2", key="AKIAHOME"
    )
    _ini(other, {"profile dev": {"region": "eu-west-1", "output": "json"}})
    before = _snapshot([aws / "credentials", aws / "config", other])
    key = f"{aws.absolute()}::dev"

    _mfa_login("dev", "123456")
    assert "credentials_file" not in _state.load_sessions()[key]
    capsys.readouterr()

    monkeypatch.setenv("AWS_CONFIG_FILE", str(other))
    relogin = _mfa_login("dev", "123456", "--json")
    envelope = json.loads(capsys.readouterr().out)
    credentials = envelope["data"]["credentials"]
    assert credentials["config_file"] == str(aws / "config")
    assert credentials["config_file_source"] == "session"
    assert credentials["credentials_file"] == str(aws / "credentials")
    warning = _ignored(f"AWS_CONFIG_FILE={other}", "~/.aws/config")
    assert envelope["data"]["warnings"] == [warning]
    assert isinstance(relogin.data, dict)
    assert relogin.data["warnings"] == [warning]
    session = _state.load_sessions()[key]
    assert "config_file" not in session
    assert session["section_backup"]["config"]["path"] == str(aws / "config")
    assert other.read_bytes() == before[other]

    logout = _cli.console_main(["logout", "dev"])
    assert logout.code == "LOGOUT", logout.message
    err = capsys.readouterr().err
    assert err.startswith(
        "Restoring original credentials for profile 'dev' (from command argument)\n"
        "  in ~/.aws/credentials (from active session)\n"
        "  and ~/.aws/config (from active session)\n"
        f"Warning: {warning}\n"
    )
    assert key not in _state.load_sessions()
    _assert_unchanged(before)


def test_split_session_relogin_without_env_never_crosses_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``AWS_CONFIG_FILE=/other/config mfa login dev`` then plain ``mfa login dev``."""
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    other = tmp_path / "other" / "config"
    _profile_files(
        aws / "credentials", other, "dev", region="eu-west-1", key="AKIAHOME"
    )
    _ini(aws / "config", {"profile dev": {"region": "us-east-1", "output": "text"}})
    before = _snapshot([aws / "credentials", aws / "config", other])
    key = f"{aws.absolute()}::dev"

    monkeypatch.setenv("AWS_CONFIG_FILE", str(other))
    _mfa_login("dev", "123456")
    assert _state.load_sessions()[key]["config_file"] == str(other)
    capsys.readouterr()

    monkeypatch.delenv("AWS_CONFIG_FILE")
    _mfa_login("dev", "123456")
    err = capsys.readouterr().err
    warning = _ignored("~/.aws/config (default)", str(other))
    assert err.startswith(
        "Writing MFA session for profile 'dev' (from command argument)\n"
        "  into ~/.aws/credentials (from active session)\n"
        f"  and {other} (from active session)\n"
        f"Warning: {warning}\n"
    )
    session = _state.load_sessions()[key]
    assert session["config_file"] == str(other)
    assert session["credentials_file"] == str(aws / "credentials")
    assert (aws / "config").read_bytes() == before[aws / "config"]

    logout = _cli.console_main(["logout", "dev", "--json"])
    assert logout.code == "LOGOUT", logout.message
    assert isinstance(logout.data, dict)
    assert logout.data["credentials"]["config_file"] == str(other)
    assert logout.data["warnings"] == [warning]
    assert key not in _state.load_sessions()
    _assert_unchanged(before)


# --- findings 2 and 3 under a changed environment -----------------------------


def _standard_session_with_other_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path, dict[Path, bytes]]:
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    other = tmp_path / "other" / "config"
    _profile_files(
        aws / "credentials", aws / "config", "dev", region="us-west-2", key="AKIAHOME"
    )
    _ini(other, {"profile dev": {"region": "eu-west-1"}})
    before = _snapshot([aws / "credentials", aws / "config", other])
    _mfa_login("dev", "123456")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(other))
    return aws, other, before


def test_logout_reports_restored_session_files_not_new_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    aws, other, before = _standard_session_with_other_config(tmp_path, monkeypatch)
    monkeypatch.setenv("AWS_PROFILE", "dev")
    capsys.readouterr()
    result = _cli.console_main(["logout", "--json"])
    assert result.code == "LOGOUT", result.message
    envelope = json.loads(capsys.readouterr().out)
    credentials = envelope["data"]["credentials"]
    assert credentials["config_file"] == str(aws / "config")
    assert credentials["config_file_source"] == "session"
    assert str(other) not in json.dumps(credentials)
    assert envelope["data"]["warnings"] == [
        _ignored(f"AWS_CONFIG_FILE={other}", "~/.aws/config")
    ]
    assert envelope["data"]["profile"] == "dev"
    _assert_unchanged(before)


def test_profile_region_commands_use_session_config_under_changed_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    aws, other, before = _standard_session_with_other_config(tmp_path, monkeypatch)
    warning = _ignored(f"AWS_CONFIG_FILE={other}", "~/.aws/config")
    capsys.readouterr()

    shown = _cli.console_main(["profile", "region", "get", "--profile", "dev"])
    assert shown.exit_code == 0, shown.message
    assert shown.message.splitlines() == [
        "Reading region for profile 'dev' (from --profile)",
        "  from ~/.aws/config (from active session)",
        f"Warning: {warning}",
        "default:dev uses us-west-2.",
    ]

    changed = _cli.console_main(
        ["profile", "region", "set", "eu-central-1", "--profile", "dev", "--json"]
    )
    assert changed.code == "PROFILE_REGION_SET", changed.message
    assert isinstance(changed.data, dict)
    assert changed.data["credentials"]["config_file"] == str(aws / "config")
    assert changed.data["warnings"][0] == warning
    assert _sessions._read_ini(aws / "config")["profile dev"]["region"] == (
        "eu-central-1"
    )
    assert other.read_bytes() == before[other]

    capsys.readouterr()
    cleared = _cli.console_main(["profile", "region", "clear", "--profile", "dev"])
    assert cleared.code == "PROFILE_REGION_CLEAR", cleared.message
    assert f"Warning: {warning}" in cleared.message.splitlines()
    assert capsys.readouterr().err.startswith(
        "Clearing region for profile 'dev' (from --profile)\n"
        "  into ~/.aws/config (from active session)\n"
    )
    assert "region" not in _sessions._read_ini(aws / "config")["profile dev"]
    unchanged = _cli.console_main(["profile", "region", "clear", "--profile", "dev"])
    assert f"Warning: {warning}" in unchanged.message.splitlines()

    logout = _cli.console_main(["logout", "dev"])
    assert logout.code == "LOGOUT", logout.message
    assert other.read_bytes() == before[other]
    assert "region" not in _sessions._read_ini(aws / "config")["profile dev"]


def test_status_reads_each_session_record_files_regardless_of_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    other = tmp_path / "other" / "config"
    _profile_files(
        aws / "credentials", other, "split", region="eu-west-1", key="AKIASPLIT"
    )
    _profile_files(
        aws / "credentials",
        aws / "config",
        "plain",
        region="us-west-2",
        key="AKIAPLAIN",
    )
    _ini(aws / "config", {"profile split": {"region": "us-east-1"}})
    monkeypatch.setenv("AWS_CONFIG_FILE", str(other))
    _mfa_login("split", "123456")
    monkeypatch.delenv("AWS_CONFIG_FILE")
    _mfa_login("plain", "123456")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "elsewhere" / "config"))

    report = _sessions.status_report()
    regions = {item["profile"]: item["profile_region"] for item in report["sessions"]}
    assert regions == {"plain": "us-west-2", "split": "eu-west-1"}
    assert {item["state"] for item in report["sessions"]} == {"active"}

    verified: list[tuple[Path, Path, str]] = []

    def open_session(**kwargs: Path | str | None) -> object:
        verified.append(
            (
                Path(str(kwargs["config_file"])),
                Path(str(kwargs["credentials_file"])),
                str(kwargs["profile_name"]),
            )
        )
        return object()

    with (
        patch(
            "hacksaws._sessions._credential_source.open_session",
            side_effect=open_session,
        ),
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:iam::{ACCOUNT}:user/test"),
        ),
    ):
        checked = _sessions.status_report(verify=True)
    assert {item["verification"]["status"] for item in checked["sessions"]} == {
        "verified"
    }
    assert sorted(verified, key=lambda item: item[2]) == [
        (aws / "config", aws / "credentials", "plain"),
        (other, aws / "credentials", "split"),
    ]


def test_browser_relogin_writes_active_session_files_under_changed_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    aws, other, before = _standard_session_with_other_config(tmp_path, monkeypatch)
    calls: list[tuple[Path, Path, str]] = []

    def login(config: Path, credentials: Path, profile: str, **_: object) -> None:
        calls.append((config, credentials, profile))
        raise _configs.OperationalError("browser declined")  # noqa: TRY003

    namespace = _cli._create_parser().parse_args(
        ["web", "login", "dev", "--region", "us-west-2"]
    )
    _cli._validate_login(namespace)
    capsys.readouterr()
    with (
        patch("hacksaws._sessions._require_browser_runtime"),
        patch("hacksaws._sessions._aws_login", side_effect=login),
        pytest.raises(_configs.OperationalError, match="browser declined"),
    ):
        _sessions.browser_login(_configs.Context(namespace))
    assert calls == [(aws / "config", aws / "credentials", "dev")]
    err = capsys.readouterr().err
    assert "  and ~/.aws/config (from active session)\n" in err
    assert f"Warning: {_ignored(f'AWS_CONFIG_FILE={other}', '~/.aws/config')}" in err
    assert other.read_bytes() == before[other]
    assert (aws / "config").read_bytes() == before[aws / "config"]


def _assume_patches() -> tuple[Any, Any, Any]:
    session = MagicMock(region_name="us-west-2")
    session.client.return_value.get_role.return_value = {
        "Role": {"MaxSessionDuration": 3600}
    }
    final = (
        {
            "AccessKeyId": "ASIAROLE",
            "SecretAccessKey": "role-secret",
            "SessionToken": "role-token",
        },
        {
            "target_account": ACCOUNT,
            "role": ROLE,
            "boundary": None,
            "policy": None,
            "policy_provenance": None,
            "expires_at": (datetime.now(UTC) + timedelta(minutes=30)).isoformat(),
        },
    )
    return (
        patch("hacksaws._sessions.boto3.Session", return_value=session),
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:sts::{ACCOUNT}:assumed-role/A/x"),
        ),
        patch("hacksaws._sessions._assume", return_value=final),
    )


def test_assume_uses_active_source_session_files_and_warns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    aws = (Path.home() / ".aws").absolute()
    other = tmp_path / "other" / "config"
    _profile_files(
        aws / "credentials",
        aws / "config",
        "admin",
        region="us-west-2",
        key="AKIAADMIN",
    )
    _ini(other, {"profile admin": {"region": "eu-west-1"}})
    before = _snapshot([other])
    _state.save_sessions({f"{aws}::admin": _legacy_record(aws, "admin")})
    monkeypatch.setenv("AWS_CONFIG_FILE", str(other))
    warning = _ignored(f"AWS_CONFIG_FILE={other}", "~/.aws/config", "admin")
    session, identity, assume = _assume_patches()
    with session, identity, assume:
        result = _cli.console_main(
            ["assume", "admin", "--to-profile", "agent", "--role", ROLE, "--yes"]
        )
    assert result.code == "ASSUME_ROLE", result.message
    assert capsys.readouterr().err.startswith(
        "Writing assumed-role credentials for profile 'agent' (from --to-profile)\n"
        "  into ~/.aws/credentials (default)\n"
        "  and ~/.aws/config (from active session)\n"
        "  using source profile 'admin' (from command argument) in "
        "~/.aws/credentials (from active session)\n"
        f"Warning: {warning}\n"
    )
    assert isinstance(result.data, dict)
    assert result.data["preview"]["warnings"] == [warning]
    credentials = _sessions._read_ini(aws / "credentials")
    assert credentials["agent"]["aws_access_key_id"] == "ASIAROLE"
    assert credentials["admin"]["aws_access_key_id"] == "AKIAADMIN"
    assert _sessions._read_ini(aws / "config")["profile agent"]["region"] == (
        "us-west-2"
    )
    _assert_unchanged(before)
    agent = _state.load_sessions()[f"{aws}::agent"]
    assert "config_file" not in agent


def test_one_command_never_mixes_standard_and_split_layouts_for_a_folder(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "aws"
    with _sessions._layout_scope():
        _sessions._register_files(folder / "credentials", folder / "config")
        assert _sessions._layout_metadata(folder) == {}
        with pytest.raises(_configs.OperationalError, match="cannot use both"):
            _sessions._register_files(folder / "credentials", tmp_path / "config")


# --- 0.4.3-era session records ------------------------------------------------


def _legacy_record(aws: Path, profile: str) -> dict[str, Any]:
    """Return a session record shaped exactly as 0.4.3 wrote it (no paths)."""
    credentials, config = aws / "credentials", aws / "config"
    original = {
        "credentials": _sessions._section_values(
            _sessions._read_ini(credentials), profile
        ),
        "config": _sessions._section_values(
            _sessions._read_ini(config), f"profile {profile}"
        ),
    }
    _sessions._save_credentials(
        credentials,
        profile,
        {
            "AccessKeyId": "ASIAOLD",
            "SecretAccessKey": "old-secret",
            "SessionToken": "old-token",
        },
    )
    return {
        "source_account": ACCOUNT,
        "source_partition": "aws",
        "source_profile": profile,
        "source_destination": str(aws),
        "target_account": ACCOUNT,
        "target": None,
        "role": None,
        "boundary": None,
        "policy": None,
        "policy_provenance": None,
        "expires_at": (datetime.now(UTC) + timedelta(hours=2)).isoformat(),
        "destination": str(aws),
        "profile": profile,
        "auth_method": "mfa",
        "started_at": _state.iso_now(),
        "backup": [],
        "section_backup": {
            kind: {
                "path": str(path),
                "section": section,
                "original": {"exists": True, "values": original[kind]},
                "installed": _sessions._section_state(path, section),
            }
            for kind, path, section in (
                ("credentials", credentials, profile),
                ("config", config, f"profile {profile}"),
            )
        },
        "ecr": [],
        "ecr_engine": None,
    }


def test_pre_layout_session_records_keep_working_for_status_region_and_logout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    aws = (Path.home() / ".aws").absolute()
    other = tmp_path / "other" / "config"
    _profile_files(
        aws / "credentials", aws / "config", "dev", region="us-west-2", key="AKIAHOME"
    )
    _ini(other, {"profile dev": {"region": "eu-west-1"}})
    before = _snapshot([aws / "credentials", aws / "config", other])
    key = f"{aws}::dev"
    _state.save_sessions({key: _legacy_record(aws, "dev")})
    monkeypatch.setenv("AWS_CONFIG_FILE", str(other))

    report = _sessions.status_report()
    assert [(item["profile"], item["state"]) for item in report["sessions"]] == [
        ("dev", "active")
    ]
    assert report["sessions"][0]["profile_region"] == "us-west-2"

    shown = _cli.console_main(
        ["profile", "region", "get", "--profile", "dev", "--json"]
    )
    assert isinstance(shown.data, dict)
    assert shown.data["region"] == "us-west-2"
    assert shown.data["managed"] is True
    assert shown.data["credentials"]["config_file"] == str(aws / "config")

    unchanged = _cli.console_main(
        ["profile", "region", "set", "us-west-2", "--profile", "dev", "--json"]
    )
    assert unchanged.code == "PROFILE_REGION_SET", unchanged.message
    assert isinstance(unchanged.data, dict)
    assert unchanged.data["changed"] is False

    capsys.readouterr()
    logout = _cli.console_main(["logout", "dev"])
    assert logout.code == "LOGOUT", logout.message
    assert "and ~/.aws/config (from active session)" in capsys.readouterr().err
    assert key not in _state.load_sessions()
    _assert_unchanged(before)


def test_recorded_files_distinguish_standard_split_residue_and_invalid_records(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "aws"
    assert _sessions._recorded_files(None, folder) is None
    assert _sessions._recorded_files({"auth_method": "ecr-only"}, folder) is None
    assert _sessions._recorded_files({"auth_method": "mfa"}, folder) == (
        folder / "credentials",
        folder / "config",
    )
    split = {"credentials_file": str(folder / "c"), "config_file": str(tmp_path / "x")}
    assert _sessions._recorded_files(split, folder) == (folder / "c", tmp_path / "x")
    with pytest.raises(_configs.OperationalError, match="invalid file layout"):
        _sessions._recorded_files({"config_file": str(tmp_path / "x")}, folder)
    endpoint = _credential_source.for_directory("dev", folder)
    bound, warnings = _sessions._bind_to_session(endpoint, {"auth_method": "mfa"})
    assert (bound.credentials_file, bound.config_file) == (
        folder / "credentials",
        folder / "config",
    )
    assert bound.config_file_source == "session"
    assert warnings == ()
    unbound, none = _sessions._bind_to_session(endpoint, {"auth_method": "ecr-only"})
    assert unbound == endpoint
    assert none == ()
    # Records without a destination (or non-records) register nothing.
    _sessions._register_session_files({"auth_method": "mfa"})
    _sessions._register_session_files(None)


def test_layout_warning_names_location_and_target_logout_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    west = Path.home() / ".aws-west"
    endpoint = _credential_source.for_directory(
        "dev",
        west,
        directory_source="--name",
        credentials_file=west / "creds.ini",
    )
    endpoint = _credential_source.CredentialSource(
        **{**endpoint.__dict__, "location": "west"}
    )
    _, warnings = _sessions._bind_to_session(endpoint, {"auth_method": "mfa"})
    assert warnings == (
        (
            "~/.aws-west/creds.ini (from --name) is ignored for profile 'dev' "
            "because its active session uses ~/.aws-west/credentials; run "
            "`hacksaws logout dev -n west` first to switch files."
        ),
    )
    targeted = _credential_source.CredentialSource(
        **{
            **endpoint.__dict__,
            "profile_source": "target",
            "target": "Out",
            "credentials_file_source": "target",
        }
    )
    _, warnings = _sessions._bind_to_session(targeted, {"auth_method": "mfa"})
    assert warnings[0].endswith("run `hacksaws logout +Out` first to switch files.")


# --- finding 4: logout names the restored destination -------------------------


def test_target_logout_names_destination_profile_for_managed_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    agent = Path.home() / ".aws-agent"
    _profile_files(
        agent / "credentials",
        agent / "config",
        "agent",
        region="us-west-2",
        key="AKIAAGENT",
    )
    _state.save_sessions(
        {f"{agent.absolute()}::agent": _legacy_record(agent.absolute(), "agent")}
    )
    result = _cli.console_main(["logout", "+Out"])
    assert result.code == "LOGOUT", result.message
    assert result.message == "Logged out of profile agent"
    assert "src" not in capsys.readouterr().err
    assert _sessions._read_ini(agent / "credentials")["agent"]["aws_access_key_id"] == (
        "AKIAAGENT"
    )

    again = _cli.console_main(["logout", "+Out", "--json"])
    assert again.code == "LOGOUT_NO_STATE"
    assert isinstance(again.data, dict)
    assert again.data["profile"] == "agent"
    assert again.data["credentials"]["credentials_file"] == str(
        agent.absolute() / "credentials"
    )


def test_target_logout_restores_legacy_backup_of_destination_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    agent = Path.home() / ".aws-agent"
    _ini(agent / "credentials", {"agent": {"aws_access_key_id": "TEMP"}})
    _ini(agent / "agent.store.credentials", {"agent": {"aws_access_key_id": "STATIC"}})
    _ini(aws / "credentials", {"src": {"aws_access_key_id": "SRC-TEMP"}})
    _ini(aws / "src.store.credentials", {"src": {"aws_access_key_id": "SRC-STATIC"}})

    result = _cli.console_main(["logout", "+Out", "--json"])
    assert result.code == "MFA_LOGOUT", result.message
    assert isinstance(result.data, dict)
    assert result.data["profile"] == "agent"
    assert result.data["credentials"]["profile"] == "agent"
    assert _sessions._read_ini(agent / "credentials")["agent"]["aws_access_key_id"] == (
        "STATIC"
    )
    assert not (agent / "agent.store.credentials").exists()
    assert (aws / "src.store.credentials").exists()
    assert _sessions._read_ini(aws / "credentials")["src"]["aws_access_key_id"] == (
        "SRC-TEMP"
    )


# --- finding 5: ambiguous lone six-digit positional ---------------------------


@pytest.mark.parametrize("where", ["credentials", "config"])
def test_lone_code_that_names_an_existing_profile_is_ambiguous(
    where: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    if where == "credentials":
        _ini(Path.home() / ".aws" / "credentials", {"123456": {"x": "y"}})
    else:
        config = tmp_path / "env" / "config"
        _ini(config, {"profile 123456": {"region": "us-east-1"}})
        monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    result = _cli.console_main(["mfa", "login", "123456", "--json"])
    assert result.code == "ARGUMENT_ERROR"
    assert result.exit_code == _configs.EXIT_USAGE
    assert "'123456' is both a six-digit MFA code and a profile" in result.message
    assert "PROFILE CODE" in result.message


def test_lone_code_without_matching_profile_stays_the_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    _ini(Path.home() / ".aws" / "credentials", {"654321": {"x": "y"}})
    malformed = tmp_path / "malformed" / "config"
    malformed.parent.mkdir()
    malformed.write_text("not an ini file\n", encoding="utf-8")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(malformed))
    namespace = _cli._create_parser().parse_args(["mfa", "login", "123456"])
    _cli._assign_mfa_positionals(namespace)
    assert (namespace.profile, namespace.mfa_code) == (None, "123456")
    explicit = _cli._create_parser().parse_args(["mfa", "login", "123456", "654321"])
    _cli._assign_mfa_positionals(explicit)
    assert (explicit.profile, explicit.mfa_code) == ("123456", "654321")
    # An unreadable selector leaves the error to normal validation.
    broken = _cli._create_parser().parse_args(["mfa", "login", "123456", "-n", "a/b"])
    _cli._assign_mfa_positionals(broken)
    assert broken.mfa_code == "123456"


# --- R4: saved targets reject folder flags everywhere -------------------------


@pytest.mark.parametrize(
    ("arguments", "option"),
    [
        (["mfa", "login", "--target", "Saved", "-n", "west", "123456"], "--name"),
        (["mfa", "login", "+Saved", "123456", "-d", "{dir}"], "--directory"),
        (["web", "login", "--target", "Saved", "--name", "west"], "--name"),
        (["pk", "login", "+Saved", "--directory", "{dir}"], "--directory"),
        (["logout", "--target", "Saved", "-d", "{dir}"], "--directory"),
        (["logout", "+Saved", "-n", "west"], "--name"),
        (["mfa", "logout", "+Saved", "--name", "west"], "--name"),
        (["web", "logout", "--target", "Saved", "--directory", "{dir}"], "--directory"),
        (["assume", "+Saved", "-n", "west", "--yes"], "--name"),
        (["profile", "region", "get", "--target", "Saved", "--location", "w"], None),
        (
            [
                "profile",
                "region",
                "set",
                "us-east-1",
                "--target",
                "Saved",
                "-d",
                "{dir}",
            ],
            "--directory",
        ),
        (["profile", "region", "clear", "--target", "Saved", "--location", "w"], None),
    ],
)
def test_saved_target_rejects_folder_flags_on_every_write_command(
    arguments: list[str],
    option: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    argv = [str(tmp_path / "dir") if item == "{dir}" else item for item in arguments]
    with patch("hacksaws._sessions._require_browser_runtime"):
        result = _cli.console_main([*argv, "--json"])
    assert result.code == "ARGUMENT_ERROR", result.message
    assert result.exit_code == _configs.EXIT_USAGE
    assert result.message.endswith(
        "--target supplies its own credential source and cannot be combined with "
        f"{option or '--location'}."
    )
    assert _state.load_sessions() == {}
