"""Write commands refuse a config section another active session already manages.

Managed sessions are keyed by credentials folder and profile, so a login under a
different ``AWS_SHARED_CREDENTIALS_FILE`` folder could otherwise take over the
same ``[profile NAME]`` section of a shared config file. mfa, pk/web, assume,
and ``profile region set/clear`` now refuse that before any file is touched and
name the logout that frees the section. Every test runs inside the sandboxed
HOME and AWS environment from ``conftest.py``.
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
    _state.save_config(_state.default_config())


def _ini(path: Path, sections: dict[str, dict[str, str]]) -> None:
    parser = _sessions._read_ini(path)
    parser.read_dict(sections)
    _sessions._write_ini(path, parser)


def _credentials(path: Path, *profiles: str) -> None:
    _ini(
        path,
        {
            profile: {
                "aws_access_key_id": f"AKIA{profile.upper()}",
                "aws_secret_access_key": "secret",
            }
            for profile in profiles
        },
    )


def _config(path: Path, *profiles: str) -> None:
    _ini(
        path,
        {
            f"profile {profile}": {
                "region": "us-west-2",
                "mfa_serial": f"arn:aws:iam::{ACCOUNT}:mfa/{profile}",
            }
            for profile in profiles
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


MFA_CALLS: list[int] = []


def _mfa(*arguments: str) -> _configs.Result:
    """Run ``mfa login`` with stubbed AWS; record how often STS was reached."""
    session = MagicMock(region_name="us-west-2")
    frozen = session.get_credentials.return_value.get_frozen_credentials.return_value
    frozen.access_key = "ASIAMFA"
    frozen.secret_key = "mfa-" + "secret"
    frozen.token = "mfa-" + "token"
    with (
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:iam::{ACCOUNT}:user/test"),
        ),
        patch("hacksaws._sessions._mfa_session", return_value=session) as started,
    ):
        result = _cli.console_main(["mfa", "login", *arguments])
    MFA_CALLS.append(started.call_count)
    return result


def _region(path: Path, profile: str) -> str | None:
    return _sessions._read_ini(path)[f"profile {profile}"].get("region")


def _overlap(profile: str = "dev", hint: str = "hacksaws logout dev") -> str:
    return (
        f"Profile {profile!r} in ~/.aws/config is already managed by an active "
        "session using ~/.aws/credentials; run "
        f"`{hint}` (with the environment/flags of that session) first."
    )


@pytest.fixture
def layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path, dict[Path, bytes]]:
    """Create standard ~/.aws files plus a second credentials folder ``/o``."""
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    other = tmp_path / "o"
    _credentials(aws / "credentials", "dev", "admin", "qa")
    _config(aws / "config", "dev", "admin", "qa")
    _credentials(other / "credentials", "dev", "admin", "qa")
    before = _snapshot([aws / "credentials", aws / "config", other / "credentials"])
    return aws, other, before


def test_second_credentials_folder_cannot_take_over_a_managed_config_section(
    layout: tuple[Path, Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The reviewer repro: a session under /o must not rewrite [profile dev]."""
    aws, other, before = layout
    first = _mfa("dev", "123456", "--region", "eu-central-1")
    assert first.exit_code == 0, first.message
    assert _region(aws / "config", "dev") == "eu-central-1"
    key = f"{aws.absolute()}::dev"
    assert set(_state.load_sessions()) == {key}
    managed = _snapshot([aws / "credentials", aws / "config", other / "credentials"])
    capsys.readouterr()

    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other / "credentials"))
    second = _mfa("dev", "123456", "--region", "ap-northeast-1")
    assert second.exit_code != 0
    assert second.message == f"Error: {_overlap()}"
    assert MFA_CALLS[-1] == 0
    _assert_unchanged(managed)
    assert set(_state.load_sessions()) == {key}
    assert "Writing MFA session" not in capsys.readouterr().err

    refused = _mfa("dev", "123456", "--region", "ap-northeast-1", "--json")
    assert refused.exit_code != 0
    assert (
        json.loads(capsys.readouterr().err)["error"]["message"]
        == f"Error: {_overlap()}"
    )
    _assert_unchanged(managed)

    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    logout = _cli.console_main(["logout", "dev"])
    assert logout.code == "LOGOUT", logout.message
    assert _state.load_sessions() == {}
    _assert_unchanged(before)

    # With the first session gone, the /o login is free to manage the section.
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other / "credentials"))
    freed = _mfa("dev", "123456", "--region", "ap-northeast-1")
    assert freed.exit_code == 0, freed.message
    assert set(_state.load_sessions()) == {f"{other.absolute()}::dev"}
    assert _cli.console_main(["logout", "dev"]).code == "LOGOUT"
    _assert_unchanged(before)


def test_same_session_relogin_still_refreshes_in_place(
    layout: tuple[Path, Path, dict[Path, bytes]],
) -> None:
    aws, _, before = layout
    assert _mfa("dev", "123456", "--region", "eu-central-1").exit_code == 0
    again = _mfa("dev", "123456", "--region", "ap-northeast-1")
    assert again.exit_code == 0, again.message
    assert _region(aws / "config", "dev") == "ap-northeast-1"
    assert set(_state.load_sessions()) == {f"{aws.absolute()}::dev"}
    assert _cli.console_main(["logout", "dev"]).code == "LOGOUT"
    _assert_unchanged(before)


def test_other_profile_in_the_same_config_file_is_not_blocked(
    layout: tuple[Path, Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aws, other, before = layout
    assert _mfa("dev", "123456", "--region", "eu-central-1").exit_code == 0
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other / "credentials"))
    qa = _mfa("qa", "123456", "--region", "ap-northeast-1")
    assert qa.exit_code == 0, qa.message
    assert _region(aws / "config", "qa") == "ap-northeast-1"
    assert set(_state.load_sessions()) == {
        f"{aws.absolute()}::dev",
        f"{other.absolute()}::qa",
    }
    assert _cli.console_main(["logout", "qa"]).code == "LOGOUT"
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    assert _cli.console_main(["logout", "dev"]).code == "LOGOUT"
    _assert_unchanged(before)


def test_profile_region_set_and_clear_refuse_another_sessions_section(
    layout: tuple[Path, Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aws, other, before = layout
    assert _mfa("dev", "123456", "--region", "eu-central-1").exit_code == 0
    managed = _snapshot([aws / "credentials", aws / "config", other / "credentials"])
    sessions = _state.sessions_path().read_bytes()
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other / "credentials"))
    for command in (["set", "us-east-1"], ["clear"]):
        result = _cli.console_main(["profile", "region", *command, "--profile", "dev"])
        assert result.exit_code != 0, command
        assert result.message == f"Error: {_overlap()}", command
        _assert_unchanged(managed)
        assert _state.sessions_path().read_bytes() == sessions
    # Reading is not a write and still works.
    shown = _cli.console_main(["profile", "region", "get", "--profile", "dev"])
    assert shown.exit_code == 0, shown.message
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    assert _cli.console_main(["logout", "dev"]).code == "LOGOUT"
    _assert_unchanged(before)


def test_assume_to_profile_refuses_another_sessions_section(
    layout: tuple[Path, Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aws, other, before = layout
    assert _mfa("dev", "123456", "--region", "eu-central-1").exit_code == 0
    managed = _snapshot([aws / "credentials", aws / "config", other / "credentials"])
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other / "credentials"))
    session = MagicMock(region_name="us-west-2")
    session.client.return_value.get_role.return_value = {
        "Role": {"MaxSessionDuration": 3600}
    }
    expires = (datetime.now(UTC) + timedelta(minutes=30)).isoformat()
    assumed = MagicMock(
        return_value=(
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
                "expires_at": expires,
            },
        )
    )
    with (
        patch("hacksaws._sessions.boto3.Session", return_value=session),
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:sts::{ACCOUNT}:assumed-role/A/x"),
        ),
        patch("hacksaws._sessions._assume", assumed),
    ):
        result = _cli.console_main(
            [
                "assume",
                "admin",
                "--to-profile",
                "dev",
                "--role",
                ROLE,
                "--keep-source",
                "--replace",
                "--yes",
            ]
        )
    assert result.exit_code != 0
    assert result.message == f"Error: {_overlap()}"
    assumed.assert_not_called()
    _assert_unchanged(managed)
    assert set(_state.load_sessions()) == {f"{aws.absolute()}::dev"}
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    assert _cli.console_main(["logout", "dev"]).code == "LOGOUT"
    _assert_unchanged(before)


def test_browser_login_refuses_another_sessions_section(
    layout: tuple[Path, Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aws, other, _ = layout
    assert _mfa("dev", "123456", "--region", "eu-central-1").exit_code == 0
    managed = _snapshot([aws / "credentials", aws / "config", other / "credentials"])
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other / "credentials"))
    namespace = _cli._create_parser().parse_args(
        ["web", "login", "dev", "--region", "us-west-2"]
    )
    _cli._validate_login(namespace)
    login = MagicMock()
    with (
        patch("hacksaws._sessions._require_browser_runtime"),
        patch("hacksaws._sessions._aws_login", login),
        pytest.raises(_configs.OperationalError) as raised,
    ):
        _sessions.browser_login(_configs.Context(namespace))
    assert str(raised.value) == _overlap()
    login.assert_not_called()
    _assert_unchanged(managed)


def _record(**values: object) -> dict[str, Any]:
    return {
        "auth_method": "mfa",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        **values,
    }


def test_overlap_hint_names_the_owning_sessions_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    aws = (Path.home() / ".aws").absolute()
    west = (Path.home() / ".aws-west").absolute()
    custom = (tmp_path / "custom aws").absolute()
    endpoint = _credential_source.for_directory("dev", aws)
    split = {"config_file": str(aws / "config")}

    def refused(sessions: dict[str, Any]) -> str:
        with pytest.raises(_configs.OperationalError) as raised:
            _sessions._refuse_overlapping_session(endpoint, sessions)
        return str(raised.value)

    location = refused(
        {
            f"{west}::dev": _record(
                destination=str(west),
                profile="dev",
                credentials_file=str(west / "credentials"),
                **split,
            )
        }
    )
    assert location.endswith(
        "using ~/.aws-west/credentials; run `hacksaws logout dev -n west` "
        "(with the environment/flags of that session) first."
    )
    # A record without destination/profile fields is read from its key.
    folder = refused(
        {
            f"{custom}::dev": _record(
                credentials_file=str(custom / "credentials"), **split
            )
        }
    )
    assert f"run `hacksaws logout dev -d '{custom}'`" in folder

    ignored = {
        # Its own key: a normal re-login.
        f"{aws}::dev": _record(destination=str(aws), profile="dev"),
        # Residue left after logout has already restored its sections.
        f"{west}::dev": _record(
            destination=str(west),
            profile="dev",
            auth_method="logout-residue",
            credentials_file=str(west / "credentials"),
            **split,
        ),
        # Another profile's section in the same config file.
        f"{west}::qa": _record(
            destination=str(west),
            profile="qa",
            credentials_file=str(west / "credentials"),
            **split,
        ),
        # The same section name in a different config file.
        f"{custom}::dev": _record(destination=str(custom), profile="dev"),
        # An invalid layout is reported by that session's own commands.
        f"{custom}::broken": _record(destination=str(custom), profile="dev", **split),
        "not-a-record": "ignored",
    }
    _sessions._refuse_overlapping_session(endpoint, ignored)


def test_overlap_compares_real_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    endpoint = _credential_source.for_directory("dev", alias)
    sessions = {f"{real}::dev": _record(destination=str(real), profile="dev")}
    with pytest.raises(_configs.OperationalError, match="already managed"):
        _sessions._refuse_overlapping_session(endpoint, sessions)
