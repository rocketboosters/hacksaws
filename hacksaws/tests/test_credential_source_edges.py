"""Credential-source edge cases: stale profiles, hybrid selectors, split targets.

Covers clean errors for a profile that no longer exists, rejection of a saved
target combined with folder flags, saved targets that keep a split
config/credentials layout, and ``profile list`` honoring the resolved files.
Every test runs inside the sandboxed HOME and AWS environment from
``conftest.py``; no test contacts AWS.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING
from typing import Any
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.exceptions import ConfigParseError
from botocore.exceptions import ProfileNotFound

from hacksaws import _cli
from hacksaws import _configs
from hacksaws import _credential_source
from hacksaws import _iam_cli
from hacksaws import _session_save
from hacksaws import _sessions
from hacksaws import _state

if TYPE_CHECKING:
    from collections.abc import Callable

ACCOUNT = "123456789012"


def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setenv("HACKSAWS_HOME", str(tmp_path / "state"))
    data = _state.default_config()
    data["accounts"]["Prod"] = {"id": ACCOUNT, "partition": "aws"}
    data["targets"]["Saved"] = {
        "source_account": "Prod",
        "source_profile": "from-target",
        "source_location": "east",
    }
    _state.save_config(data)
    return data


def _ini(path: Path, sections: dict[str, dict[str, str]]) -> None:
    parser = _sessions._read_ini(path)
    parser.read_dict(sections)
    _sessions._write_ini(path, parser)


# --- stale profile selections -----------------------------------------------


def test_session_turns_missing_profile_into_operational_error() -> None:
    source = _credential_source.resolve(
        SimpleNamespace(), environ={"AWS_PROFILE": "nope"}
    )

    def missing(**_: object) -> None:
        raise ProfileNotFound(profile="nope")

    with pytest.raises(_configs.OperationalError) as caught:
        _credential_source.session(source, session_factory=missing)
    message = str(caught.value)
    assert "AWS profile 'nope' (from AWS_PROFILE) was not found" in message
    assert "~/.aws/config or ~/.aws/credentials" in message
    assert isinstance(caught.value.__cause__, ProfileNotFound)


def test_open_session_reports_unreadable_config_and_passes_kwargs(
    tmp_path: Path,
) -> None:
    config = tmp_path / "config"
    credentials = tmp_path / "credentials"

    def broken(**_: object) -> None:
        raise ConfigParseError(path=str(config))

    with pytest.raises(_configs.OperationalError, match="the default chain"):
        _credential_source.open_session(
            config_file=config, credentials_file=credentials, session_factory=broken
        )
    with pytest.raises(_configs.OperationalError, match="profile 'work'"):
        _credential_source.open_session(
            config_file=config,
            credentials_file=credentials,
            session_factory=broken,
            profile_name="work",
        )
    factory = MagicMock()
    _credential_source.open_session(
        config_file=config,
        credentials_file=credentials,
        session_factory=factory,
        profile_name="work",
        region_name=None,
    )
    factory.assert_called_once_with(profile_name="work", region_name=None)


def test_stale_aws_profile_account_add_is_a_clean_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AWS_PROFILE=nope hacksaws account add demo 123456789012."""
    _home(tmp_path, monkeypatch)
    monkeypatch.setenv("AWS_PROFILE", "nope")
    result = _cli.console_main(["account", "add", "demo", ACCOUNT])
    assert result.exit_code != 0
    assert "AWS profile 'nope' (from AWS_PROFILE) was not found" in result.message
    assert "~/.aws/config" in result.message
    assert "Traceback" not in capsys.readouterr().err
    assert "demo" not in _state.load_config()["accounts"]


def test_stale_aws_profile_remote_config_check_is_a_clean_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AWS_PROFILE=nope hacksaws config check --remote (and config fix)."""
    _home(tmp_path, monkeypatch)
    monkeypatch.setenv("AWS_PROFILE", "nope")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "work" / "config"))
    result = _cli.console_main(["config", "check", "--remote", "--json"])
    assert result.exit_code != 0
    [error] = json.loads(result.message)["errors"]
    assert "AWS profile 'nope' (from AWS_PROFILE) was not found" in error
    assert str(tmp_path / "work" / "config") in error
    fixed = _cli.console_main(["config", "fix", "--remote", "--yes"])
    assert fixed.exit_code != 0
    assert "Traceback" not in capsys.readouterr().err


def test_status_verify_reports_a_deleted_managed_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Session builders outside the resolver also translate ProfileNotFound."""
    _home(tmp_path, monkeypatch)
    item = {
        "destination": str(Path.home() / ".aws"),
        "profile": "gone",
        "source_account": ACCOUNT,
        "source_partition": "aws",
        "state": "active",
        "expires_at": "2999-01-01T00:00:00Z",
        "auth_method": "mfa",
    }
    with patch(
        "hacksaws._sessions.boto3.Session", side_effect=ProfileNotFound(profile="gone")
    ):
        result = _sessions._verify_status(item)
    assert result["status"] == "error"
    assert "AWS profile 'gone' was not found" in result["message"]


# --- --target with folder flags ----------------------------------------------


def test_resolve_rejects_target_combined_with_folder_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _home(tmp_path, monkeypatch)
    for flags, named in (
        ({"location": "west"}, "--location"),
        ({"directory": str(tmp_path)}, "--directory"),
    ):
        with pytest.raises(_credential_source.SelectorConflictError) as caught:
            _credential_source.resolve(
                SimpleNamespace(target="+Saved", **flags), environ={}, config=data
            )
        assert named in str(caught.value)
        assert caught.value.exit_code == _configs.EXIT_USAGE
        assert caught.value.code == "ARGUMENT_ERROR"


@pytest.mark.parametrize(
    "arguments",
    [
        ["account", "add", "demo", ACCOUNT, "--target", "Saved", "-d/tmp/x"],
        [
            "account",
            "add",
            "demo",
            ACCOUNT,
            "--no-verify",
            "--partition",
            "aws",
            "--target",
            "Saved",
            "--location=west",
        ],
        ["config", "check", "--remote", "--target", "Saved", "--directory", "/x"],
    ],
)
def test_cli_rejects_target_with_folder_flags_before_any_aws_work(
    arguments: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    with patch("hacksaws._credential_source.boto3.Session") as factory:
        result = _cli.console_main(arguments)
    assert result.code == "ARGUMENT_ERROR"
    assert result.exit_code == _configs.EXIT_USAGE
    assert "--target supplies its own credential source" in result.message
    factory.assert_not_called()
    assert "demo" not in _state.load_config()["accounts"]


def test_selector_scan_reads_attached_short_values_and_stops_at_separator() -> None:
    with pytest.raises(_configs.OperationalError, match="cannot be combined with -d"):
        _iam_cli.validate_selector_arguments(["account", "--target", "t", "-d/x"])
    _iam_cli.validate_selector_arguments(
        ["account", "--target", "t", "--", "--location", "west"]
    )


@pytest.mark.parametrize("check", [_sessions.check_config, _sessions.fix_config])
def test_config_check_and_fix_propagate_selector_conflicts(
    check: Callable[[argparse.Namespace], object],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A conflict is an argument error, not 'remote resources unverifiable'."""
    _home(tmp_path, monkeypatch)
    args = argparse.Namespace(
        target="Saved",
        location="west",
        directory=None,
        profile=None,
        account=None,
        remote=True,
        probe=False,
        yes=True,
        json=False,
    )
    with pytest.raises(_credential_source.SelectorConflictError):
        check(args)


def test_write_commands_keep_target_preset_without_hybrid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Write commands with --target reject folder flags: the target owns the folder."""
    data = _home(tmp_path, monkeypatch)
    with pytest.raises(
        _credential_source.SelectorConflictError, match="--location, --directory"
    ):
        _credential_source.resolve_write(
            SimpleNamespace(target="+Saved", location="west", directory=str(tmp_path)),
            environ={},
            config=data,
        )
    source = _credential_source.resolve_write(
        SimpleNamespace(target="+Saved"), environ={}, config=data
    )
    assert source.profile == "from-target"
    assert source.config_file == Path.home().absolute() / ".aws-east" / "config"
    assert source.credentials_file_source == "target"


# --- saved targets with split folders ----------------------------------------


def _split_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path]:
    credentials = tmp_path / "creds-folder" / "credentials"
    config = tmp_path / "config-folder" / "config"
    monkeypatch.setenv("AWS_PROFILE", "work")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    _ini(
        credentials,
        {
            "work": {
                "aws_access_key_id": "AKIAORIGINAL",
                "aws_secret_access_key": "original-secret",
            }
        },
    )
    _ini(
        config,
        {
            "profile work": {
                "region": "us-west-2",
                "mfa_serial": f"arn:aws:iam::{ACCOUNT}:mfa/work",
            }
        },
    )
    return credentials, config


def _mfa_login(arguments: list[str]) -> _configs.Result:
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
        patch("hacksaws._sessions._mfa_session", return_value=session),
    ):
        return _cli.console_main(arguments)


def test_save_and_from_session_round_trip_split_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--save and target add --from-session keep the config file's real path."""
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch)
    result = _mfa_login(
        [
            "mfa",
            "login",
            "123456",
            "--save-name",
            "Split",
            "--save-source-account",
            "Prod",
        ]
    )
    assert result.exit_code == 0, result.message
    saved = _state.load_config()["targets"]["Split"]
    assert saved["source_directory"] == str(credentials.parent)
    assert saved["source_config_file"] == str(config)
    assert "source_credentials_file" not in saved
    assert not any(key.startswith("destination") for key in saved)

    for key in ("AWS_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
        monkeypatch.delenv(key)
    source = _credential_source.resolve(SimpleNamespace(target="+Split"))
    assert (source.profile, source.profile_source) == ("work", "target")
    assert source.config_file == config
    assert source.credentials_file == credentials
    assert source.config_file_source == "target"
    write = _credential_source.resolve_write(SimpleNamespace(target="+Split"))
    assert (write.config_file, write.credentials_file) == (config, credentials)
    explained = _sessions.explain_target("Split")
    assert explained["source"]["config_file"] == str(config)
    assert explained["destination"]["config_file"] == str(config)

    rebuilt = _cli.console_main(
        [
            "target",
            "add",
            "Rebuilt",
            "--from-session",
            "work",
            "--directory",
            str(credentials.parent),
        ]
    )
    assert rebuilt.exit_code == 0, rebuilt.message
    again = _state.load_config()["targets"]["Rebuilt"]
    assert again["source_config_file"] == str(config)
    assert again["source_directory"] == saved["source_directory"]


def test_split_destination_and_renamed_credentials_are_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    folder = tmp_path / "src"
    destination = tmp_path / "dst"
    endpoint = _session_save._endpoint(
        folder,
        "work",
        prefix="source",
        files=(folder / "creds.ini", tmp_path / "elsewhere" / "config"),
    )
    assert endpoint == {
        "source_profile": "work",
        "source_directory": str(folder),
        "source_credentials_file": str(folder / "creds.ini"),
        "source_config_file": str(tmp_path / "elsewhere" / "config"),
    }
    assert (
        _session_save._plan_files(
            destination, (destination / "credentials", destination / "config")
        )
        is None
    )
    session = {
        "destination": str(destination),
        "profile": "out",
        "credentials_file": str(destination / "credentials"),
        "config_file": str(tmp_path / "dst-config"),
        "source_destination": str(folder),
        "source_profile": "work",
        "source_credentials_file": str(folder / "credentials"),
        "source_config_file": str(tmp_path / "src-config"),
        "region": "us-east-1",
    }
    plan = _session_save.recovery_plan(argparse.Namespace(), session, name="Pair")
    assert plan.source_files == (folder / "credentials", tmp_path / "src-config")
    assert plan.destination_files == (
        destination / "credentials",
        tmp_path / "dst-config",
    )

    # A session recorded before source layouts existed reuses its own layout
    # when the source folder is the destination folder.
    legacy = {
        key: value for key, value in session.items() if not key.startswith("source_")
    }
    same = _session_save.recovery_plan(argparse.Namespace(), legacy, name="Same")
    assert same.source_files == same.destination_files == plan.destination_files

    data = _state.load_config()
    data["targets"]["Renamed"] = {
        "source_account": "Prod",
        "source_profile": "work",
        "source_directory": str(folder),
        "source_credentials_file": str(folder / "creds.ini"),
    }
    data["targets"]["Pair"] = {
        "source_account": "Prod",
        "source_profile": "work",
        "source_directory": str(folder),
        "source_config_file": str(tmp_path / "src-config"),
        "destination_profile": "out",
        "destination_directory": str(destination),
        "destination_config_file": str(tmp_path / "dst-config"),
    }
    _state.save_config(data)
    endpoints = _sessions._resolve_endpoints(
        SimpleNamespace(target="+Pair", profile=None, directory=None)
    )
    assert endpoints.source.config_file == tmp_path / "src-config"
    assert endpoints.destination.config_file == tmp_path / "dst-config"
    assert endpoints.destination.credentials_file == destination / "credentials"
    renamed = _credential_source.resolve(SimpleNamespace(target="+Renamed"))
    assert renamed.credentials_file == folder / "creds.ini"
    assert renamed.config_file == folder / "config"


def test_legacy_target_without_file_fields_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _home(tmp_path, monkeypatch)
    _state._validate_config(data)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "env-config"))
    source = _credential_source.resolve(SimpleNamespace(target="+Saved"))
    east = Path.home().absolute() / ".aws-east"
    assert source.config_file == east / "config"
    assert source.credentials_file == east / "credentials"
    assert source.config_file_source == "target"
    assert "config_file" not in _sessions.explain_target("Saved")["source"]


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"source_config_file": "relative/config"}, "absolute path"),
        ({"source_credentials_file": "/elsewhere/credentials"}, "inside its source"),
        (
            {"destination_config_file": "/abs/config"},
            "requires a destination location",
        ),
    ],
)
def test_target_file_fields_are_validated(
    fields: dict[str, str],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = _home(tmp_path, monkeypatch)
    data["targets"]["Saved"].update(fields)
    with pytest.raises(_configs.OperationalError, match=message):
        _state._validate_config(data)


def test_target_update_drops_files_of_a_replaced_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _home(tmp_path, monkeypatch)
    data["targets"]["Saved"].update(
        source_config_file=str(tmp_path / "config"),
        destination_profile="out",
        destination_location="dest",
        destination_config_file=str(tmp_path / "dest-config"),
    )
    _state.save_config(data)
    result = _cli.console_main(
        ["target", "update", "Saved", "--source-location", "north", "--to", "x:out"]
    )
    assert result.exit_code == 0, result.message
    saved = _state.load_config()["targets"]["Saved"]
    assert "source_config_file" not in saved
    assert "destination_config_file" not in saved
    assert saved["source_location"] == "north"


# --- profile list ------------------------------------------------------------


def test_profile_list_reads_the_resolved_config_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    config = tmp_path / "work" / "config"
    _ini(config, {"profile elsewhere": {"region": "eu-west-1"}})
    _ini(Path.home() / ".aws" / "credentials", {"keys": {"aws_access_key_id": "x"}})
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    report = _sessions.profile_inventory()
    by_name = {item["profile"]: item for item in report["profiles"]}
    assert by_name["elsewhere"]["region"] == "eu-west-1"
    assert by_name["elsewhere"]["config_file"] == str(config)
    assert by_name["elsewhere"]["directory"] == str(Path.home().absolute() / ".aws")
    assert "credentials_file" not in by_name["elsewhere"]
    assert by_name["keys"]["config_file"] == str(config)


def test_profile_list_follows_credentials_file_and_session_layouts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    credentials = tmp_path / "team" / "creds.ini"
    _ini(credentials, {"teamkeys": {"aws_access_key_id": "x"}})
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    recorded_folder = tmp_path / "managed"
    recorded_config = tmp_path / "managed-config" / "config"
    _ini(recorded_config, {"profile recorded": {"region": "us-east-2"}})
    _state.save_sessions(
        {
            f"{recorded_folder}::recorded": {
                "destination": str(recorded_folder),
                "profile": "recorded",
                "credentials_file": str(recorded_folder / "credentials"),
                "config_file": str(recorded_config),
            }
        }
    )
    with patch("hacksaws._sessions.status", return_value=[]):
        report = _sessions.profile_inventory()
    by_name = {item["profile"]: item for item in report["profiles"]}
    assert by_name["teamkeys"]["directory"] == str(credentials.parent)
    assert by_name["teamkeys"]["credentials_file"] == str(credentials)
    assert by_name["recorded"]["region"] == "us-east-2"
    assert by_name["recorded"]["config_file"] == str(recorded_config)
