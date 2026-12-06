"""Login and write commands resolve AWS files through the shared resolver.

Covers ``mfa``, ``pk``/``web``, ``assume``, ``logout``, and ``profile region``:
flag > saved target > environment > labelled ``default`` fallback, split
config/credentials folders, destination announcements, session-key
compatibility, MFA CODE-only parsing, legacy logout environment restoration, and
credentials shown above IAM confirmation prompts. Every test runs inside the
sandboxed HOME and AWS environment from ``conftest.py``.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from rich.text import Text

from hacksaws import _cli
from hacksaws import _configs
from hacksaws import _credential_source
from hacksaws import _iam_cli
from hacksaws import _iam_policy_cli
from hacksaws import _iam_role_cli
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
    _state.save_config(data)


def _ini(path: Path, sections: dict[str, dict[str, str]]) -> None:
    parser = _sessions._read_ini(path)
    parser.read_dict(sections)
    _sessions._write_ini(path, parser)


def _split_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str = "work"
) -> tuple[Path, Path]:
    """Point AWS_PROFILE and the two AWS files at different folders."""
    credentials = tmp_path / "creds-folder" / "credentials"
    config = tmp_path / "config-folder" / "config"
    monkeypatch.setenv("AWS_PROFILE", profile)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    return credentials, config


def _write_mfa_source(credentials: Path, config: Path, profile: str = "work") -> None:
    _ini(
        credentials,
        {
            profile: {
                "aws_access_key_id": "AKIAORIGINAL",
                "aws_secret_access_key": "original-secret",
            }
        },
    )
    section = "default" if profile == "default" else f"profile {profile}"
    _ini(
        config,
        {
            section: {
                "region": "us-west-2",
                "mfa_serial": f"arn:aws:iam::{ACCOUNT}:mfa/{profile}",
            }
        },
    )


def _mfa_session() -> MagicMock:
    session = MagicMock(region_name="us-west-2")
    frozen = session.get_credentials.return_value.get_frozen_credentials.return_value
    frozen.access_key = "ASIAMFA"
    frozen.secret_key = "mfa-" + "secret"
    frozen.token = "mfa-" + "token"
    return session


def _mfa_patches() -> tuple[Any, Any]:
    return (
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:iam::{ACCOUNT}:user/test"),
        ),
        patch("hacksaws._sessions._mfa_session", return_value=_mfa_session()),
    )


# --- resolver ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("layer", "expected", "source"),
    [
        ("argument", "from-argument", "argument"),
        ("target", "from-target", "target"),
        ("AWS_PROFILE", "from-profile-env", "AWS_PROFILE"),
        ("AWS_DEFAULT_PROFILE", "from-default-env", "AWS_DEFAULT_PROFILE"),
        ("fallback", "default", "fallback"),
    ],
)
def test_write_resolution_precedence_never_selects_ambient_mode(
    layer: str,
    expected: str,
    source: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    layers = ("argument", "target", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "fallback")
    enabled = set(layers[layers.index(layer) :])
    environ: dict[str, str] = {}
    if "AWS_PROFILE" in enabled:
        environ["AWS_PROFILE"] = "from-profile-env"
    if "AWS_DEFAULT_PROFILE" in enabled:
        environ["AWS_DEFAULT_PROFILE"] = "from-default-env"
    args = SimpleNamespace(
        profile="from-argument" if "argument" in enabled else None,
        target="+Saved" if "target" in enabled and layer != "argument" else None,
    )
    resolved = _credential_source.resolve_write(args, environ=environ)
    assert resolved.profile == expected
    assert resolved.profile_source == source
    assert resolved.selected
    assert resolved.mode == "profile"


def test_write_resolution_files_target_preset_and_name_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    environ = {
        "AWS_PROFILE": "env",
        "AWS_CONFIG_FILE": str(tmp_path / "a" / "config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "b" / "creds.ini"),
    }
    from_env = _credential_source.resolve_write(SimpleNamespace(), environ=environ)
    assert from_env.config_file == tmp_path / "a" / "config"
    assert from_env.config_file_source == "AWS_CONFIG_FILE"
    assert from_env.credentials_file == tmp_path / "b" / "creds.ini"
    assert from_env.credentials_file_source == "AWS_SHARED_CREDENTIALS_FILE"

    flagged = _credential_source.resolve_write(
        SimpleNamespace(directory=str(tmp_path / "flag")), environ=environ
    )
    assert flagged.credentials_file == tmp_path / "flag" / "credentials"
    assert flagged.config_file_source == "--directory"

    named = _credential_source.resolve_write(
        SimpleNamespace(aws_account_name="west", directory=str(tmp_path / "x")),
        environ=environ,
    )
    assert named.credentials_file == Path.home() / ".aws-west" / "credentials"
    assert named.credentials_file_source == "--name"

    # A saved target is a secure preset: a profile flag never mixes in, and
    # folder flags beside it are rejected rather than silently ignored.
    with pytest.raises(_credential_source.SelectorConflictError, match="--directory"):
        _credential_source.resolve_write(
            SimpleNamespace(target="+Saved", directory=str(tmp_path / "flag")),
            environ=environ,
        )
    preset = _credential_source.resolve_write(
        SimpleNamespace(target="+Saved", profile="flag"), environ=environ
    )
    assert preset.profile == "from-target"
    assert preset.credentials_file == tmp_path / "target-aws" / "credentials"
    assert preset.credentials_file_source == "target"

    region_flag = _credential_source.resolve_write(
        SimpleNamespace(profile="ops"), environ=environ, profile_flag="--profile"
    )
    assert region_flag.profile_source == "--profile"


def test_write_lines_name_destination_files_sources_and_differing_source(
    tmp_path: Path,
) -> None:
    home = Path.home()
    destination = _credential_source.CredentialSource(
        profile="work",
        profile_source="AWS_PROFILE",
        config_file=home / ".aws" / "config",
        config_file_source="default",
        credentials_file=home / "work" / "aws" / "credentials",
        credentials_file_source="AWS_SHARED_CREDENTIALS_FILE",
    )
    assert _credential_source.write_lines("Writing session", destination) == (
        "Writing session for profile 'work' (from AWS_PROFILE)",
        "  into ~/work/aws/credentials (from AWS_SHARED_CREDENTIALS_FILE)",
        "  and ~/.aws/config (default)",
    )
    fallback = _credential_source.for_directory(
        "default", tmp_path, profile_source="fallback"
    )
    lines = _credential_source.write_lines(
        "Writing region", fallback, files=("config",), source=destination
    )
    assert lines[0] == "Writing region for profile 'default' (fallback)"
    assert lines[1] == f"  into {tmp_path / 'config'} (from --directory)"
    assert lines[2] == (
        "  using source profile 'work' (from AWS_PROFILE) in "
        "~/work/aws/credentials (from AWS_SHARED_CREDENTIALS_FILE)"
    )
    assert len(_credential_source.write_lines("x", destination, source=destination))
    recorded = _credential_source.CredentialSource.from_dict(
        {**destination.as_dict(), "config_file_source": "session"}
    )
    assert recorded.credentials_file == destination.credentials_file
    assert "(from active session)" in _credential_source.write_lines("x", recorded)[2]


# --- endpoints per command ----------------------------------------------------


def _parse(arguments: list[str], *, validate: bool = True) -> argparse.Namespace:
    namespace = _cli._create_parser().parse_args(arguments)
    login = getattr(namespace, "action", None) in {"login", "in"}
    if namespace.access_type == "logout" or getattr(namespace, "action", None) in {
        "logout",
        "out",
    }:
        _cli._normalize_logout_selector(namespace)
    elif namespace.access_type == "mfa" and login:
        _cli._assign_mfa_positionals(namespace)
    if validate and login:
        _cli._validate_login(namespace)
    elif validate and namespace.access_type == "assume":
        _cli._validate_assume(namespace)
    return namespace


@pytest.mark.parametrize(
    "command",
    [
        ["mfa", "login"],
        ["web", "login"],
        ["pk", "login"],
        ["logout"],
        ["mfa", "logout"],
        ["assume", "--role", ROLE, "--self"],
    ],
)
def test_login_commands_share_flag_target_environment_fallback_precedence(
    command: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    code = ["123456"] if command[0] == "mfa" and command[1] == "login" else []
    fallback = _sessions._resolve_endpoints(_parse([*command, *code])).source
    assert (fallback.profile, fallback.profile_source) == ("default", "fallback")
    assert fallback.credentials_file == Path.home() / ".aws" / "credentials"

    credentials, config = _split_environment(tmp_path, monkeypatch, "env-profile")
    from_env = _sessions._resolve_endpoints(_parse([*command, *code])).source
    assert (from_env.profile, from_env.profile_source) == (
        "env-profile",
        "AWS_PROFILE",
    )
    assert from_env.credentials_file == credentials
    assert from_env.config_file == config

    insert = 2 if command[0] in {"mfa", "web", "pk"} else 1
    targeted = [*command[:insert], "--target", "Saved", *command[insert:], *code]
    # Saved targets reject assume's role/destination overrides; only resolution
    # matters here, so assume skips grammar validation.
    from_target = _sessions._resolve_endpoints(
        _parse(targeted, validate=command[0] != "assume")
    ).source
    assert from_target.profile == "from-target"
    assert from_target.profile_source == "target"
    assert from_target.credentials_file == tmp_path / "target-aws" / "credentials"

    explicit = [*command[:insert], "flagged", *command[insert:], *code, "-n", "flag"]
    from_flag = _sessions._resolve_endpoints(_parse(explicit)).source
    assert (from_flag.profile, from_flag.profile_source) == ("flagged", "argument")
    assert from_flag.credentials_file == Path.home() / ".aws-flag" / "credentials"
    assert from_flag.config_file_source == "--name"
    if command[0] != "assume":
        folder = [*explicit[:-2], "--directory", str(tmp_path / "flag")]
        from_folder = _sessions._resolve_endpoints(_parse(folder)).source
        assert from_folder.credentials_file == tmp_path / "flag" / "credentials"
        assert from_folder.config_file_source == "--directory"


def test_endpoints_destinations_and_registered_split_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch)
    to_directory = _sessions._resolve_endpoints(
        _parse(
            [
                "mfa",
                "login",
                "123456",
                "--to-directory",
                str(tmp_path / "dest"),
                "--to-profile",
                "out",
            ]
        )
    )
    assert to_directory.destination.profile_source == "--to-profile"
    assert to_directory.destination.config_file_source == "--to-directory"
    assert to_directory.descriptor()["sourceCredentials"]["profile"] == "work"
    with patch(
        "hacksaws._state.aws_directory",
        side_effect=lambda value: tmp_path / (value or "default-aws"),
    ):
        located = _sessions._resolve_endpoints(
            _parse(["mfa", "login", "123456", "--to", "backup:out"])
        )
    assert located.destination.credentials_file == tmp_path / "backup" / "credentials"
    assert located.destination.profile_source == "--to"
    with pytest.raises(_configs.OperationalError, match="LOCATION:PROFILE"):
        _sessions._resolve_endpoints(SimpleNamespace(to="missing-colon"))

    with _sessions._layout_scope():
        endpoints = _sessions._endpoints(_parse(["mfa", "login", "123456"]))
        assert endpoints.descriptor() == {"credentials": endpoints.source.as_dict()}
        folder = credentials.parent
        assert _sessions._credentials_file(folder) == credentials
        assert _sessions._config_file(folder) == config
        assert _sessions._aws_file(folder, "config") == config
        assert _sessions._layout_metadata(folder) == {
            "credentials_file": str(credentials),
            "config_file": str(config),
        }
        with pytest.raises(_configs.OperationalError, match="cannot use both"):
            _sessions._register_files(folder / "credentials", folder / "config")
    assert _sessions._config_file(credentials.parent) == credentials.parent / "config"
    with pytest.raises(RuntimeError, match="active command scope"):
        _sessions._register_files(credentials, config)


def test_target_destination_endpoints_follow_saved_preset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    data = _state.load_config()
    data["targets"]["Out"] = {
        "source_account": "Prod",
        "source_profile": "src",
        "source_location": "default",
        "destination_location": "agent",
        "destination_profile": "agent",
    }
    data["targets"]["Same"] = {
        "source_account": "Prod",
        "source_profile": "src",
        "source_directory": str(tmp_path / "same"),
        "destination_directory": str(tmp_path / "same"),
        "destination_profile": "copy",
    }
    data["targets"]["SelfOnly"] = {
        "source_account": "Prod",
        "source_profile": "src",
        "source_directory": str(tmp_path / "same"),
        "destination_directory": str(tmp_path / "same"),
    }
    _state.save_config(data)
    out = _sessions._resolve_endpoints(SimpleNamespace(target="+Out"))
    assert out.destination.credentials_file == (
        Path.home() / ".aws-agent" / "credentials"
    )
    assert (out.destination.profile, out.destination.profile_source) == (
        "agent",
        "target",
    )
    same = _sessions._resolve_endpoints(SimpleNamespace(target="+Same"))
    assert same.destination.profile == "copy"
    assert same.destination.credentials_file == same.source.credentials_file
    only = _sessions._resolve_endpoints(SimpleNamespace(target="+SelfOnly"))
    assert only.destination.profile == "src"
    assert only.destination.profile_source == "target"


# --- mfa ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["123456"], (None, "123456", None)),
        (["work", "123456"], ("work", "123456", None)),
        (["123456", "654321"], ("123456", "654321", None)),
        (["+Saved", "123456"], (None, "123456", "+Saved")),
        (["--target", "Saved", "123456"], (None, "123456", "+Saved")),
        (["work"], ("work", None, None)),
        (["+Saved"], (None, None, "+Saved")),
        (["123456", "--mfa-code-stdin"], ("123456", None, None)),
    ],
)
def test_mfa_positionals_accept_code_only_and_existing_forms(
    arguments: list[str],
    expected: tuple[str | None, str | None, str | None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    namespace = _parse(["mfa", "login", *arguments])
    assert (namespace.profile, namespace.mfa_code, namespace.target) == expected


@pytest.mark.parametrize("value", ["12345", "1234567", "0"])
def test_mfa_lone_digit_value_that_is_not_a_code_is_rejected_clearly(
    value: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    result = _cli.console_main(["mfa", "login", value])
    assert result.code == "ARGUMENT_ERROR"
    assert result.exit_code == _configs.EXIT_USAGE
    assert "neither a six-digit MFA code nor an unambiguous profile" in result.message
    assert f"PROFILE CODE to use a profile named {value!r}" in result.message
    assert "usage:" in capsys.readouterr().err


def test_mfa_without_code_names_the_code_and_environment_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    monkeypatch.setenv("AWS_PROFILE", "work")
    result = _cli.console_main(["mfa", "login", "--json"])
    assert result.code == "ARGUMENT_ERROR"
    assert "the following arguments are required: CODE" in result.message
    assert "AWS_PROFILE" in result.message


def test_mfa_login_code_only_writes_split_environment_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AWS_PROFILE=work hacksaws mfa login 123456 with split AWS folders."""
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch)
    _write_mfa_source(credentials, config)
    before = dict(os.environ)
    identity, mfa = _mfa_patches()
    with identity, mfa:
        result = _cli.console_main(["mfa", "login", "123456"])
    assert result.exit_code == 0, result.message
    assert result.code == "MFA_LOGIN"
    assert dict(os.environ) == before
    err = capsys.readouterr().err
    assert err.startswith(
        "Writing MFA session for profile 'work' (from AWS_PROFILE)\n"
        f"  into {credentials} (from AWS_SHARED_CREDENTIALS_FILE)\n"
        f"  and {config} (from AWS_CONFIG_FILE)\n"
    )
    assert _sessions._read_ini(credentials)["work"]["aws_access_key_id"] == "ASIAMFA"
    assert _sessions._read_ini(config)["profile work"]["region"] == "us-west-2"
    assert not (credentials.parent / "config").exists()
    assert not (config.parent / "credentials").exists()

    key = f"{credentials.parent}::work"
    session = _state.load_sessions()[key]
    assert session["credentials_file"] == str(credentials)
    assert session["config_file"] == str(config)
    assert session["section_backup"]["config"]["path"] == str(config)
    assert isinstance(result.data, dict)
    assert result.data["credentials"]["profile_source"] == "AWS_PROFILE"
    assert result.data["credentials"]["config_file"] == str(config)
    assert "sourceCredentials" not in result.data

    status = _sessions.status_report()
    assert status["sessions"][0]["config_file"] == str(config)

    # Logout under the same environment restores both split files exactly.
    logout = _cli.console_main(["logout", "--json"])
    assert logout.code == "LOGOUT"
    assert isinstance(logout.data, dict)
    assert logout.data["credentials"]["credentials_file"] == str(credentials)
    restored = _sessions._read_ini(credentials)["work"]
    assert restored["aws_access_key_id"] == "AKIAORIGINAL"
    assert key not in _state.load_sessions()
    assert dict(os.environ) == before


def test_mfa_login_json_reports_destination_and_differing_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch)
    _write_mfa_source(credentials, config)
    destination = tmp_path / "dest"
    identity, mfa = _mfa_patches()
    with identity, mfa:
        result = _cli.console_main(
            [
                "mfa",
                "login",
                "123456",
                "--to-directory",
                str(destination),
                "--to-profile",
                "out",
                "--json",
            ]
        )
    assert result.exit_code == 0, result.message
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["data"]["credentials"]["profile"] == "out"
    assert envelope["data"]["credentials"]["profile_source"] == "--to-profile"
    assert envelope["data"]["sourceCredentials"]["profile_source"] == "AWS_PROFILE"
    assert "secret" not in json.dumps(envelope["data"]["credentials"])
    assert f"{destination.absolute()}::out" in _state.load_sessions()


def test_mfa_interactive_prompt_announces_destination_first(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    _configs.configure_output()
    monkeypatch.setenv("AWS_PROFILE", "work")
    args = _parse(["mfa", "login"])
    seen: list[str] = []

    def prompt(_text: str) -> str:
        seen.append(capsys.readouterr().err)
        return ""

    with (
        patch("hacksaws._cli.sys.stdin.isatty", return_value=True),
        patch("hacksaws._cli.getpass.getpass", side_effect=prompt),
        pytest.raises(_configs.OperationalError, match="cannot be empty"),
    ):
        _cli._run_mfa(_configs.Context(args))
    assert seen[0].startswith(
        "Writing MFA session for profile 'work' (from AWS_PROFILE)\n"
        "  into ~/.aws/credentials (default)\n"
    )
    # Announced once per invocation, even if the login path asks again.
    _sessions._announce(args, ("again",))
    assert capsys.readouterr().err == ""


def test_default_aws_folder_keeps_historical_session_key_and_logout_finds_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    _write_mfa_source(aws / "credentials", aws / "config", "dev")
    identity, mfa = _mfa_patches()
    with identity, mfa:
        result = _cli.console_main(["mfa", "login", "dev", "123456"])
    assert result.exit_code == 0, result.message
    assert "(from command argument)" in capsys.readouterr().err
    key = f"{aws.absolute()}::dev"
    session = _state.load_sessions()[key]
    assert "credentials_file" not in session
    assert "config_file" not in session

    monkeypatch.setenv("AWS_PROFILE", "dev")
    logout = _cli.console_main(["logout"])
    assert logout.code == "LOGOUT"
    assert key not in _state.load_sessions()
    err = capsys.readouterr().err
    assert err.startswith(
        "Restoring original credentials for profile 'dev' (from AWS_PROFILE)\n"
        "  in ~/.aws/credentials (from active session)\n"
        "  and ~/.aws/config (from active session)\n"
    )


def test_fallback_default_profile_is_labelled_for_mfa(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    _write_mfa_source(aws / "credentials", aws / "config", "default")
    identity, mfa = _mfa_patches()
    with identity, mfa:
        result = _cli.console_main(["mfa", "login", "123456", "--json"])
    assert result.exit_code == 0, result.message
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["data"]["credentials"]["profile"] == "default"
    assert envelope["data"]["credentials"]["profile_source"] == "fallback"


# --- browser ------------------------------------------------------------------


def test_browser_login_announces_and_logs_into_split_environment_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch)
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "https://attacker.invalid")
    calls: list[tuple[Path, Path, str]] = []

    declined = "browser declined"

    def login(
        config_path: Path, credentials_path: Path, profile: str, **_: object
    ) -> None:
        calls.append((config_path, credentials_path, profile))
        raise _configs.OperationalError(declined)

    before = dict(os.environ)
    with (
        patch("hacksaws._sessions._require_browser_runtime"),
        patch("hacksaws._sessions._aws_login", side_effect=login),
        pytest.raises(_configs.OperationalError, match="browser declined"),
    ):
        _sessions.browser_login(
            _configs.Context(_parse(["web", "login", "--region", "us-east-1"]))
        )
    assert calls == [(config, credentials, "work")]
    assert capsys.readouterr().err.startswith(
        "Writing browser login for profile 'work' (from AWS_PROFILE)\n"
        f"  into {credentials} (from AWS_SHARED_CREDENTIALS_FILE)\n"
    )
    assert dict(os.environ) == before

    clean = _sessions._clean_env(config, credentials, tmp_path / "cache")
    assert "AWS_ENDPOINT_URL_STS" not in clean
    assert "AWS_PROFILE" not in clean
    assert clean["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
    with _sessions._aws_environment(config, credentials, tmp_path / "cache"):
        assert "AWS_ENDPOINT_URL_STS" not in os.environ
        assert os.environ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
    assert dict(os.environ) == before


# --- assume -------------------------------------------------------------------


def _managed_source(credentials: Path, config: Path, profile: str) -> None:
    _ini(
        credentials,
        {profile: {"aws_access_key_id": "ORIGINAL", "aws_secret_access_key": "s"}},
    )
    section = "default" if profile == "default" else f"profile {profile}"
    _ini(config, {section: {"region": "us-west-2"}})
    with _sessions._layout_scope():
        folder = _sessions._register_files(credentials, config)
        journal = _sessions._begin([credentials, config, _state.sessions_path()])
        _sessions._save_credentials(
            credentials,
            profile,
            {
                "AccessKeyId": "AUTHENTICATED",
                "SecretAccessKey": "authenticated-secret",
                "SessionToken": "authenticated-token",
            },
        )
        _sessions._record(
            folder,
            profile,
            {
                "source_account": ACCOUNT,
                "target_account": ACCOUNT,
                "role": None,
                "boundary": None,
                "policy": None,
                "policy_provenance": None,
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            },
            journal,
            method="mfa",
        )
        _sessions._commit()


def _final() -> tuple[dict[str, Any], dict[str, Any]]:
    return (
        {
            "AccessKeyId": "BOUNDARY",
            "SecretAccessKey": "boundary-secret",
            "SessionToken": "boundary-token",
        },
        {
            "target_account": ACCOUNT,
            "role": ROLE,
            "boundary": None,
            "policy": None,
            "policy_provenance": None,
            "expires_at": (datetime.now(UTC) + timedelta(minutes=15)).isoformat(),
        },
    )


def _assume_patches() -> tuple[Any, Any, Any]:
    session = MagicMock(region_name="us-west-2")
    session.client.return_value.get_role.return_value = {
        "Role": {"MaxSessionDuration": 3600}
    }
    return (
        patch("hacksaws._sessions.boto3.Session", return_value=session),
        patch(
            "hacksaws._sessions._identity",
            return_value=(ACCOUNT, "aws", f"arn:aws:sts::{ACCOUNT}:assumed-role/A/x"),
        ),
        patch("hacksaws._sessions._assume", return_value=_final()),
    )


def test_assume_falls_back_to_environment_source_with_split_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch, "admin")
    _managed_source(credentials, config, "admin")
    args = _parse(["assume", "--to-profile", "agent", "--role", ROLE, "--yes"])
    assert args.profile is None
    session, identity, assume = _assume_patches()
    with session, identity, assume:
        result = _cli._run_assume(_configs.Context(args))
    assert result.code == "ASSUME_ROLE", result.message
    assert capsys.readouterr().err.startswith(
        "Writing assumed-role credentials for profile 'agent' (from --to-profile)\n"
        f"  into {credentials} (from AWS_SHARED_CREDENTIALS_FILE)\n"
        f"  and {config} (from AWS_CONFIG_FILE)\n"
        "  using source profile 'admin' (from AWS_PROFILE) in "
        f"{credentials} (from active session)\n"
    )
    assert _sessions._read_ini(credentials)["agent"]["aws_access_key_id"] == "BOUNDARY"
    assert _sessions._read_ini(config)["profile agent"]["region"] == "us-west-2"
    assert _sessions._read_ini(credentials)["admin"]["aws_access_key_id"] == "ORIGINAL"
    sessions = _state.load_sessions()
    agent = sessions[f"{credentials.parent}::agent"]
    assert agent["config_file"] == str(config)
    assert f"{credentials.parent}::admin" not in sessions
    assert isinstance(result.data, dict)
    preview = result.data["preview"]
    assert preview["sourceCredentials"]["profile_source"] == "AWS_PROFILE"
    assert preview["credentials"]["profile"] == "agent"


def test_assume_prompt_shows_destination_before_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    aws = Path.home() / ".aws"
    _managed_source(aws / "credentials", aws / "config", "default")
    args = _parse(["assume", "--to-profile", "agent", "--role", ROLE])
    prompts: list[str] = []

    def answer(text: str) -> str:
        prompts.append(text)
        return "no"

    session, identity, assume = _assume_patches()
    with (
        session,
        identity,
        assume,
        patch("hacksaws._cli.sys.stdin.isatty", return_value=True),
        patch("builtins.input", side_effect=answer),
    ):
        result = _cli._run_assume(_configs.Context(args))
    assert result.code == "ASSUME_CANCELLED"
    prompt = prompts[0]
    assert prompt.startswith(
        "Writing assumed-role credentials for profile 'agent' (from --to-profile)\n"
    )
    assert "using source profile 'default' (fallback)" in prompt
    assert prompt.index("Writing assumed-role") < prompt.index("Type exactly 'yes'")
    assert "sourceCredentials" not in prompt
    assert _sessions.assume_destination_lines(object()) == ()  # type: ignore[arg-type]


def test_assume_crash_recovery_reregisters_split_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch, "admin")
    _managed_source(credentials, config, "admin")
    args = _parse(["assume", "--to-profile", "agent", "--role", ROLE, "--yes"])
    session, identity, assume = _assume_patches()
    with session, identity, assume:
        plan = _sessions.prepare_assume_role(_configs.Context(args))
    with _sessions._layout_scope():
        _sessions._register_files(credentials, config)
        final_credentials, metadata = _final()
        journal = _sessions._build_assume_journal(
            plan._data, args, final_credentials, metadata
        )
        _sessions._write_assume_journal(journal)
        _sessions._save_credentials(credentials, "agent", final_credentials)
        _sessions._install_assume_destination(journal)
        journal["phase"] = "destination-installed"
        _sessions._write_assume_journal(journal)
    assert journal["layouts"] == [[str(credentials), str(config)]]
    # A later process without the environment rolls forward into the split files.
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    monkeypatch.delenv("AWS_CONFIG_FILE")
    _sessions.recover_journal()
    assert not _sessions._journal_path().exists()
    assert _sessions._read_ini(credentials)["admin"]["aws_access_key_id"] == (
        "ORIGINAL"
    )
    assert _sessions._read_ini(config)["profile agent"]["region"] == "us-west-2"
    assert not (credentials.parent / "config").exists()
    agent = _state.load_sessions()[f"{credentials.parent}::agent"]
    assert agent["config_file"] == str(config)


# --- logout -------------------------------------------------------------------


def test_legacy_logout_restores_process_environment_exactly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch, "dev")
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://example.invalid")
    _ini(
        credentials,
        {"dev": {"aws_access_key_id": "TEMP", "aws_secret_access_key": "t"}},
    )
    _ini(config, {"profile dev": {"region": "us-west-2"}})
    _ini(
        credentials.parent / "dev.store.credentials",
        {"dev": {"aws_access_key_id": "STATIC", "aws_secret_access_key": "s"}},
    )
    before = dict(os.environ)
    result = _cli.console_main(["logout"])
    assert result.code == "MFA_LOGOUT"
    assert dict(os.environ) == before
    assert _sessions._read_ini(credentials)["dev"]["aws_access_key_id"] == "STATIC"
    assert not (credentials.parent / "dev.store.credentials").exists()
    assert isinstance(result.data, dict)
    assert result.data["credentials"]["profile_source"] == "AWS_PROFILE"
    assert capsys.readouterr().err.startswith(
        "Restoring original credentials for profile 'dev' (from AWS_PROFILE)\n"
        f"  in {credentials} (from AWS_SHARED_CREDENTIALS_FILE)\n"
    )

    nothing = _cli.console_main(["logout"])
    assert nothing.code == "LOGOUT_NO_STATE"
    assert nothing.message.startswith(
        "No Hacksaws-managed login state found for profile 'dev' (from AWS_PROFILE)"
    )
    assert dict(os.environ) == before


def test_logout_target_ignores_environment_and_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _home(tmp_path, monkeypatch)
    monkeypatch.setenv("AWS_PROFILE", "env")
    result = _cli.console_main(["logout", "+Saved", "--json"])
    assert result.code == "LOGOUT_NO_STATE"
    assert isinstance(result.data, dict)
    assert result.data["profile"] == "from-target"
    assert result.data["credentials"]["credentials_file"] == str(
        tmp_path / "target-aws" / "credentials"
    )


def test_stale_selector_warning_names_effective_selector_with_shell_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "aws"
    folder.mkdir()
    monkeypatch.setenv("AWS_PROFILE", "dev")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "other")
    warnings = _sessions.stale_profile_environment_warnings(folder, "dev")
    assert len(warnings) == 1
    assert warnings[0].startswith("AWS_PROFILE still selects removed profile 'dev'")
    assert "`unset AWS_PROFILE`" in warnings[0]
    assert "`$env:AWS_PROFILE = $null`" in warnings[0]
    assert _sessions.stale_profile_environment_warnings(folder, "other") == ()


# --- profile region -----------------------------------------------------------


def test_profile_region_honors_environment_then_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    credentials, config = _split_environment(tmp_path, monkeypatch, "debug")
    changed = _cli.console_main(["profile", "region", "set", "usw2"])
    assert changed.code == "PROFILE_REGION_SET", changed.message
    assert _sessions._read_ini(config)["profile debug"]["region"] == "us-west-2"
    assert not (credentials.parent / "config").exists()
    err = capsys.readouterr().err
    assert err.startswith(
        "Writing region for profile 'debug' (from AWS_PROFILE)\n"
        f"  into {config} (from AWS_CONFIG_FILE)\n"
    )
    assert f"{config}:debug" in changed.message

    shown = _cli.console_main(["profile", "region", "get"])
    assert shown.message.splitlines() == [
        "Reading region for profile 'debug' (from AWS_PROFILE)",
        f"  from {config} (from AWS_CONFIG_FILE)",
        f"{config}:debug uses us-west-2.",
    ]
    as_json = _cli.console_main(["profile", "region", "get", "--json"])
    assert isinstance(as_json.data, dict)
    assert as_json.data["credentials"]["config_file_source"] == "AWS_CONFIG_FILE"

    flagged = _cli.console_main(
        ["profile", "region", "get", "--profile", "other", "--json"]
    )
    assert isinstance(flagged.data, dict)
    assert flagged.data["profile"] == "other"
    assert flagged.data["credentials"]["profile_source"] == "--profile"
    folder = tmp_path / "flag"
    directory = _cli.console_main(
        ["profile", "region", "set", "us-east-1", "--directory", str(folder)]
    )
    assert directory.exit_code == 0, directory.message
    assert _sessions._read_ini(folder / "config")["profile debug"]["region"] == (
        "us-east-1"
    )

    capsys.readouterr()
    cleared = _cli.console_main(["profile", "region", "clear"])
    assert cleared.code == "PROFILE_REGION_CLEAR"
    assert capsys.readouterr().err.startswith(
        "Clearing region for profile 'debug' (from AWS_PROFILE)"
    )
    assert _sessions.profile_region_lines({}, "Reading region") == ()

    monkeypatch.delenv("AWS_PROFILE")
    fallback = _cli.console_main(["profile", "region", "get", "--json"])
    assert isinstance(fallback.data, dict)
    assert fallback.data["credentials"]["profile_source"] == "fallback"


# --- IAM confirmations --------------------------------------------------------


def _source() -> _credential_source.CredentialSource:
    return _credential_source.for_directory(
        "admin", Path.home() / ".aws", profile_source="AWS_PROFILE"
    )


def test_policy_and_role_prompts_show_credentials_before_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _configs.configure_output()
    prompts: list[str] = []
    role_prompts: list[str] = []

    def answer(collected: list[str]) -> Any:  # noqa: ANN401 - input() stand-in
        def respond(text: str) -> str:
            collected.append(text)
            return "yes"

        return respond

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", answer(prompts))
    args = argparse.Namespace(yes=False, json=False)
    with _credential_source.confirming(_source()):
        assert _iam_policy_cli._confirm(args, "Set 1 tag(s)?")
        _iam_policy_cli._confirm_exact(args, "Delete?", "name")
    assert _credential_source.confirmation_header() == ""
    for prompt in prompts:
        assert prompt.startswith("Credentials: profile 'admin' (from AWS_PROFILE)\n")
        assert prompt.index("Credentials:") < prompt.index("Type exactly")

    monkeypatch.setattr(_iam_role_cli, "_input", answer(role_prompts))
    monkeypatch.setattr(_iam_role_cli, "_role_plan_view", lambda _plan: "VIEW")
    monkeypatch.setattr(
        _iam_role_cli._mutation_view, "change_rich", lambda _view: Text("PLAN")
    )
    plan = SimpleNamespace(operations=[object()], kind="role-update", resources=[])
    capsys.readouterr()
    with _credential_source.confirming(_source()):
        assert _iam_role_cli._confirm_plan(args, plan)  # type: ignore[arg-type]
        assert _iam_role_cli._confirm_exact("Detach", "yes", yes=False)
    printed = capsys.readouterr().out
    # The plan prompt prints credentials, then the styled plan, then asks.
    assert printed.startswith("Credentials: profile 'admin'")
    assert printed.index("Credentials:") < printed.index("PLAN")
    assert role_prompts[0].startswith("Type 'yes'")
    assert role_prompts[1].startswith("Credentials: profile 'admin'")


def test_iam_dispatch_binds_credentials_for_adapter_confirmations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers: list[str] = []

    class PromptingAdapter:
        name = "policy"

        def register(self, _parser: argparse.ArgumentParser) -> None:
            pass

        def dispatch(
            self, _args: argparse.Namespace, _context: object
        ) -> _configs.Result | None:
            headers.append(_credential_source.confirmation_header())
            return _configs.Result("DONE", "done")

    _iam_cli.clear_adapters()
    _iam_cli.register_adapter(PromptingAdapter())
    monkeypatch.setattr(
        _iam_cli.IamCommandContext,
        "create",
        lambda _args: SimpleNamespace(credential_source=_source()),
    )
    result = _iam_cli.dispatch(
        argparse.Namespace(iam_action="policy", policy_action="create")
    )
    _iam_cli.clear_adapters()
    assert result.code == "DONE"
    assert headers[0].startswith("Credentials: profile 'admin' (from AWS_PROFILE)")
    assert headers[0].endswith("\n\n")
    assert _credential_source.confirmation_header() == ""
