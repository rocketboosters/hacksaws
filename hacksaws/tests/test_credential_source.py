"""Contract tests for the shared boto3-compatible credential-source resolver.

Every test runs inside the autouse sandbox from ``conftest.py``: HOME is a fresh
temporary folder, inherited ``AWS_*`` variables are removed, and instance
metadata is disabled. Real botocore providers are only ever fed fake keys from
temporary files or variables; STS and IAM calls are stubbed.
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

import boto3
import pytest

from hacksaws import _cli
from hacksaws import _configs
from hacksaws import _credential_source
from hacksaws import _ecr
from hacksaws import _iam_cleanup
from hacksaws import _iam_cli
from hacksaws import _policies
from hacksaws import _sessions
from hacksaws import _state

ACCOUNT = "123456789012"
REAL_SESSION = boto3.Session


class _Client:
    def __init__(self, owner: _ExplicitSession) -> None:
        self.owner = owner

    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/test"}


class _ExplicitSession:
    """Stand-in for the frozen-key session so no request leaves the process."""

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.region_name = str(kwargs.get("region_name") or "us-east-1")
        self.endpoints = {
            name: REAL_SESSION(
                aws_access_key_id="x",
                aws_secret_access_key="y",  # noqa: S106
                region_name=self.region_name,
            )
            .client(name)
            .meta.endpoint_url
            for name in ("sts", "iam")
        }

    def client(self, _name: str) -> _Client:
        return _Client(self)


class _Factory:
    """Real boto3 for credential resolution; stubs once keys are frozen."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.explicit: list[_ExplicitSession] = []

    def __call__(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        if "aws_access_key_id" in kwargs:
            session = _ExplicitSession(**kwargs)
            self.explicit.append(session)
            return session
        return REAL_SESSION(**kwargs)  # type: ignore[arg-type]


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _keys(profile: str, access: str) -> str:
    return (
        f"[{profile}]\naws_access_key_id = {access}\n"
        f"aws_secret_access_key = {access.lower()}-secret\n"
    )


def _state_with_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    **target: str,
) -> dict[str, Any]:
    """Save a valid account config; return an in-memory copy with target Ops.

    Saved targets always carry a profile and folder, so per-field fallthrough
    from partial targets is exercised through ``resolve(config=...)`` only.
    """
    monkeypatch.setenv("HACKSAWS_HOME", str(tmp_path / "state"))
    data = _state.default_config()
    data["accounts"]["Prod"] = {"id": ACCOUNT, "partition": "aws"}
    _state.save_config(data)
    data["targets"]["Ops"] = {"source_account": "Prod", **target}
    return data


def _args(**values: object) -> argparse.Namespace:
    base: dict[str, object] = {
        "profile": None,
        "location": None,
        "directory": None,
        "target": None,
        "account": None,
        "region": None,
    }
    base.update(values)
    return argparse.Namespace(**base)


# --------------------------------------------------------------------------
# Precedence matrix: each field x each source.
# --------------------------------------------------------------------------

_PROFILE_LAYERS = ("--profile", "target", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "none")


@pytest.mark.parametrize("winner", _PROFILE_LAYERS)
def test_profile_precedence_matrix(
    winner: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each layer wins once every higher-precedence layer is removed."""
    rank = _PROFILE_LAYERS.index(winner)
    config = _state_with_target(
        tmp_path,
        monkeypatch,
        **({"source_profile": "from-target"} if rank <= 1 else {}),
    )
    environ = {}
    if rank <= 2:
        environ["AWS_PROFILE"] = "from-profile-env"
    if rank <= 3:
        environ["AWS_DEFAULT_PROFILE"] = "from-default-env"
    args = _args(
        profile="from-flag" if rank == 0 else None,
        target="+Ops",
    )
    source = _credential_source.resolve(args, environ=environ, config=config)
    expected = {
        "--profile": "from-flag",
        "target": "from-target",
        "AWS_PROFILE": "from-profile-env",
        "AWS_DEFAULT_PROFILE": "from-default-env",
        "none": None,
    }[winner]
    assert source.profile == expected
    assert source.profile_source == winner
    assert source.selected is (expected is not None)
    assert source.mode == ("ambient" if expected is None else "profile")
    assert source.target == "Ops"


_FOLDER_LAYERS = (
    "--directory",
    "--location",
    "target-directory",
    "target-location",
    "environment",
    "default",
)


@pytest.mark.parametrize("winner", _FOLDER_LAYERS)
def test_config_and_credentials_file_precedence_matrix(
    winner: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Folder flags > target folder > per-file environment > ~/.aws defaults.

    Folder flags never mix with a saved target (that would pair the target's
    profile with another folder), so their rows resolve without the target.
    """
    rank = _FOLDER_LAYERS.index(winner)
    home = Path.home()
    target: dict[str, str] = {}
    if rank <= 2:
        target["source_directory"] = str(tmp_path / "target-dir")
    elif rank == 3:
        target["source_location"] = "tgt"
    config = _state_with_target(tmp_path, monkeypatch, **target)
    environ = (
        {
            "AWS_CONFIG_FILE": str(tmp_path / "env-config" / "config"),
            "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "env-creds" / "credentials"),
        }
        if rank <= 4
        else {}
    )
    args = _args(
        directory=str(tmp_path / "flag-dir") if rank == 0 else None,
        location="west" if rank == 1 else None,
        target=None if rank <= 1 else "+Ops",
    )
    source = _credential_source.resolve(args, environ=environ, config=config)
    expected_config, expected_credentials, config_label, credentials_label = {
        "--directory": (
            tmp_path / "flag-dir" / "config",
            tmp_path / "flag-dir" / "credentials",
            "--directory",
            "--directory",
        ),
        "--location": (
            home / ".aws-west" / "config",
            home / ".aws-west" / "credentials",
            "--location",
            "--location",
        ),
        "target-directory": (
            tmp_path / "target-dir" / "config",
            tmp_path / "target-dir" / "credentials",
            "target",
            "target",
        ),
        "target-location": (
            home / ".aws-tgt" / "config",
            home / ".aws-tgt" / "credentials",
            "target",
            "target",
        ),
        "environment": (
            tmp_path / "env-config" / "config",
            tmp_path / "env-creds" / "credentials",
            "AWS_CONFIG_FILE",
            "AWS_SHARED_CREDENTIALS_FILE",
        ),
        "default": (
            home / ".aws" / "config",
            home / ".aws" / "credentials",
            "default",
            "default",
        ),
    }[winner]
    assert source.config_file == expected_config.absolute()
    assert source.credentials_file == expected_credentials.absolute()
    assert source.config_file_source == config_label
    assert source.credentials_file_source == credentials_label
    assert source.location == {"--location": "west", "target-location": "tgt"}.get(
        winner
    )


def test_config_and_credentials_environment_paths_are_independent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = Path.home()
    only_config = _credential_source.resolve(
        _args(), environ={"AWS_CONFIG_FILE": "~/work/aws/config"}
    )
    assert only_config.config_file == home / "work" / "aws" / "config"
    assert only_config.config_file_source == "AWS_CONFIG_FILE"
    assert only_config.credentials_file == home / ".aws" / "credentials"
    assert only_config.credentials_file_source == "default"

    only_credentials = _credential_source.resolve(
        _args(profile="."),
        environ={"AWS_SHARED_CREDENTIALS_FILE": "~/vault/credentials"},
    )
    assert only_credentials.profile == "default"
    assert only_credentials.config_file == home / ".aws" / "config"
    assert only_credentials.credentials_file == home / "vault" / "credentials"
    assert only_credentials.credentials_file_source == "AWS_SHARED_CREDENTIALS_FILE"

    # Explicit folder flags override both environment paths at once.
    monkeypatch.setenv("AWS_CONFIG_FILE", "/elsewhere/config")
    flagged = _credential_source.resolve(_args(location="default"))
    assert flagged.config_file == home / ".aws" / "config"
    assert flagged.config_file_source == "--location"


@pytest.mark.parametrize("blank", ["", "   ", "\t"])
def test_blank_environment_values_are_unset(blank: str) -> None:
    environ = {
        "AWS_PROFILE": blank,
        "AWS_DEFAULT_PROFILE": "fallback",
        "AWS_CONFIG_FILE": blank,
        "AWS_SHARED_CREDENTIALS_FILE": blank,
    }
    source = _credential_source.resolve(_args(profile=blank), environ=environ)
    assert source.profile == "fallback"
    assert source.profile_source == "AWS_DEFAULT_PROFILE"
    assert source.config_file_source == "default"
    assert source.credentials_file_source == "default"

    environ["AWS_DEFAULT_PROFILE"] = blank
    ambient = _credential_source.resolve(_args(), environ=environ)
    assert ambient.profile is None
    assert ambient.profile_source == "none"


def test_unknown_target_is_an_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _state_with_target(tmp_path, monkeypatch, source_profile="x")
    with pytest.raises(_configs.OperationalError, match="does not exist"):
        _credential_source.resolve(_args(target="+Missing"), config=config)


# --------------------------------------------------------------------------
# Descriptor rendering.
# --------------------------------------------------------------------------


def test_descriptor_text_and_json_are_secret_free() -> None:
    home = Path.home()
    source = (
        _credential_source.resolve(
            _args(),
            environ={
                "AWS_PROFILE": "admin",
                "AWS_CONFIG_FILE": "~/work/aws/config",
                "AWS_SHARED_CREDENTIALS_FILE": "~/work/aws/credentials",
            },
        )
        .with_provider("shared-credentials-file")
        .with_region("us-west-2", "aws-region-env")
    )
    assert source.text_lines() == (
        "Credentials: profile 'admin' (from AWS_PROFILE)",
        "  config:      ~/work/aws/config (from AWS_CONFIG_FILE)",
        "  credentials: ~/work/aws/credentials (from AWS_SHARED_CREDENTIALS_FILE)",
        "  region:      us-west-2 (from AWS_REGION)",
    )
    assert source.as_dict() == {
        "profile": "admin",
        "profile_source": "AWS_PROFILE",
        "config_file": str(home / "work" / "aws" / "config"),
        "config_file_source": "AWS_CONFIG_FILE",
        "credentials_file": str(home / "work" / "aws" / "credentials"),
        "credentials_file_source": "AWS_SHARED_CREDENTIALS_FILE",
        "target": None,
        "provider": "shared-credentials-file",
        "region": "us-west-2",
        "region_source": "AWS_REGION",
    }

    ambient = _credential_source.for_directory(None, Path("/srv/aws")).with_provider(
        "env"
    )
    assert ambient.text_lines()[0] == "Credentials: environment keys (provider: env)"
    assert (
        ambient.text_lines()[1] == "  config:      /srv/aws/config (from --directory)"
    )
    unknown = _credential_source.for_directory(
        None, home / ".aws", directory_source="default"
    )
    assert unknown.text_lines() == (
        "Credentials: default provider chain (provider: unknown)",
        "  config:      ~/.aws/config (default)",
        "  credentials: ~/.aws/credentials (default)",
    )


@pytest.mark.parametrize(
    ("source", "region_source", "rendered"),
    [
        ("target", "target", "(from target 'Ops')"),
        ("source-profile", "profile", "(from profile config)"),
        ("account", "account", "(from account preference)"),
        ("global", "hacksaws-config", "(from hacksaws config)"),
        ("explicit", "--region", "(from --region)"),
        ("prompt", "prompt", "(from prompt)"),
    ],
)
def test_region_source_labels(source: str, region_source: str, rendered: str) -> None:
    descriptor = _credential_source.for_directory(
        "ops", Path("/srv/aws"), profile_source="target", target="Ops"
    ).with_region("eu-west-1", source)
    assert descriptor.region_source == region_source
    assert descriptor.text_lines()[-1] == f"  region:      eu-west-1 {rendered}"
    assert (
        descriptor.text_lines()[0] == "Credentials: profile 'ops' (from target 'Ops')"
    )
    target_less = _credential_source.CredentialSource(
        profile="x",
        profile_source="target",
        config_file=Path("/c"),
        config_file_source="target",
        credentials_file=Path("/k"),
        credentials_file_source="target",
    )
    assert target_less.text_lines()[1] == "  config:      /c (from target)"


def test_with_credentials_attaches_descriptor_without_secrets() -> None:
    source = _credential_source.for_directory("deploy", Path("/srv/aws")).with_provider(
        "shared-credentials-file"
    )
    context = SimpleNamespace(credential_source=source)
    with_data = _iam_cli.with_credentials(
        _configs.Result("X", "PLAN — CREATE", data={"plan": {"risk": "low"}}), context
    )
    assert with_data.message.startswith(
        "Credentials: profile 'deploy' (from --profile)"
    )
    assert with_data.message.endswith("\n\nPLAN — CREATE")
    assert with_data.data == {
        "plan": {"risk": "low"},
        "credentials": source.as_dict(),
    }
    without_data = _iam_cli.with_credentials(_configs.Result("X", "done"), context)
    assert without_data.data == {"message": "done", "credentials": source.as_dict()}
    empty = _iam_cli.with_credentials(_configs.Result("X", ""), context)
    assert empty.message == ""
    listed = _iam_cli.with_credentials(_configs.Result("X", "m", data=[1]), context)
    assert listed.data == [1]
    untouched = _configs.Result("X", "plain")
    assert _iam_cli.with_credentials(untouched, SimpleNamespace()) is untouched
    assert _iam_cli._credentials_prompt_header(SimpleNamespace()) == ""
    assert _iam_cli._credentials_prompt_header(context).endswith("\n\n")


# --------------------------------------------------------------------------
# Environment binding and restoration.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("selected", [True, False])
def test_environment_binding_strips_endpoints_and_restores_exactly(
    selected: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ENVACCESS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.setenv("AWS_PROFILE", "ambient")
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://attacker.invalid")
    monkeypatch.setenv("AWS_ENDPOINT_URL_SECRETS_MANAGER", "https://attacker.invalid")
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", " ")
    monkeypatch.delenv("AWS_EC2_METADATA_DISABLED", raising=False)
    before = dict(os.environ)
    source = _credential_source.for_directory(
        "deploy" if selected else None, tmp_path / "aws"
    )

    def observe() -> None:
        assert os.environ["AWS_CONFIG_FILE"] == str(tmp_path / "aws" / "config")
        assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == str(
            tmp_path / "aws" / "credentials"
        )
        assert os.environ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
        assert not any(key.startswith("AWS_ENDPOINT_URL") for key in os.environ)
        for key in ("AWS_PROFILE", "AWS_REGION", "AWS_MAX_ATTEMPTS"):
            assert key not in os.environ
        if selected:
            assert "AWS_ACCESS_KEY_ID" not in os.environ
            assert os.environ["AWS_EC2_METADATA_DISABLED"] == "true"
        else:
            assert os.environ["AWS_ACCESS_KEY_ID"] == "ENVACCESS"
            assert "AWS_EC2_METADATA_DISABLED" not in os.environ
        raise RuntimeError

    with pytest.raises(RuntimeError), _credential_source.environment(source):
        observe()
    assert dict(os.environ) == before


def test_session_helpers_pass_profile_only_when_selected() -> None:
    calls: list[dict[str, Any]] = []

    def factory(**kwargs: object) -> dict[str, Any]:
        calls.append(kwargs)
        return kwargs

    selected = _credential_source.for_directory("deploy", Path("/srv/aws"))
    ambient = _credential_source.for_directory(" ", Path("/srv/aws"))
    assert ambient.profile_source == "none"
    assert ambient.profile_name == "default"
    _credential_source.session(
        selected, region_name="us-west-2", session_factory=factory
    )
    with _credential_source.bound_session(ambient, session_factory=factory):
        pass
    assert calls == [{"profile_name": "deploy", "region_name": "us-west-2"}, {}]
    assert _credential_source.session_provider(object()) is None
    assert (
        _credential_source.session_provider(
            SimpleNamespace(get_credentials=lambda: SimpleNamespace(method="sso"))
        )
        == "sso"
    )
    assert _credential_source.credential_provider(SimpleNamespace(method="")) is None
    assert "default provider chain" in (
        _credential_source.missing_credentials_message(ambient)
    )


# --------------------------------------------------------------------------
# IamCommandContext end to end with real botocore providers and fake keys.
# --------------------------------------------------------------------------


def test_ambient_chain_uses_environment_keys_and_reports_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ENVACCESS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "https://attacker.invalid")
    before = dict(os.environ)
    factory = _Factory()

    context = _iam_cli.IamCommandContext.create(_args(), session_factory=factory)

    assert factory.calls[0] == {"region_name": "us-west-2"}
    explicit = factory.explicit[0]
    assert explicit.kwargs["aws_access_key_id"] == "ENVACCESS"
    assert all("attacker" not in url for url in explicit.endpoints.values())
    source = context.credential_source
    assert source.mode == "ambient"
    assert source.provider == "env"
    assert source.region == "us-west-2"
    assert source.region_source == "AWS_REGION"
    assert source.text_lines()[0] == "Credentials: environment keys (provider: env)"
    assert dict(os.environ) == before
    rendered = json.dumps(source.as_dict()) + source.text()
    assert "ENVACCESS" not in rendered
    assert "env-secret" not in rendered


def test_ambient_chain_reads_default_profile_from_split_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    config = _write(tmp_path / "cfg" / "config", "[default]\nregion = eu-central-1\n")
    credentials = _write(tmp_path / "keys" / "credentials", _keys("default", "FILEKEY"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    factory = _Factory()

    context = _iam_cli.IamCommandContext.create(_args(), session_factory=factory)

    assert factory.calls[0] == {}
    assert factory.explicit[0].kwargs["aws_access_key_id"] == "FILEKEY"
    assert factory.explicit[0].kwargs["region_name"] == "eu-central-1"
    source = context.credential_source
    assert source.provider == "shared-credentials-file"
    assert source.region_source == "profile"
    assert context.config_path == config
    assert context.credentials_path == credentials
    assert source.config_file_source == "AWS_CONFIG_FILE"
    assert source.credentials_file_source == "AWS_SHARED_CREDENTIALS_FILE"


def test_ambient_chain_without_credentials_fails_clearly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    _write(Path.home() / ".aws" / "config", "[default]\nregion = us-east-1\n")
    with pytest.raises(_configs.OperationalError, match="default provider chain"):
        _iam_cli.IamCommandContext.create(_args(), session_factory=_Factory())


@pytest.mark.parametrize("selector", ["AWS_PROFILE", "AWS_DEFAULT_PROFILE", "flag"])
def test_selected_profile_is_never_overridden_by_environment_keys(
    selector: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deliberate deviation from botocore: env keys never beat a chosen profile."""
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    config = _write(
        tmp_path / "split-config" / "config", "[profile admin]\nregion = us-west-2\n"
    )
    credentials = _write(
        tmp_path / "split-credentials" / "credentials", _keys("admin", "ADMINKEY")
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ENVACCESS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "env-token")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://attacker.invalid")
    if selector != "flag":
        monkeypatch.setenv(selector, "admin")
    before = dict(os.environ)
    factory = _Factory()

    context = _iam_cli.IamCommandContext.create(
        _args(profile="admin" if selector == "flag" else None),
        session_factory=factory,
    )

    explicit = factory.explicit[0]
    assert explicit.kwargs["aws_access_key_id"] == "ADMINKEY"
    assert explicit.kwargs["aws_session_token"] is None
    assert explicit.kwargs["region_name"] == "us-west-2"
    assert all("attacker" not in url for url in explicit.endpoints.values())
    source = context.credential_source
    assert source.profile == "admin"
    assert source.profile_source == ("--profile" if selector == "flag" else selector)
    assert source.provider == "shared-credentials-file"
    assert source.config_file.parent != source.credentials_file.parent
    assert dict(os.environ) == before


def test_selected_profile_never_falls_back_to_ambient_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    _write(Path.home() / ".aws" / "config", "[profile empty]\nregion = us-east-1\n")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ENVACCESS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.setenv("AWS_PROFILE", "empty")
    with pytest.raises(_configs.OperationalError, match="'empty' has no credentials"):
        _iam_cli.IamCommandContext.create(_args(), session_factory=_Factory())


def test_iam_list_json_and_text_show_credentials_descriptor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    work = tmp_path / "work"
    _write(work / "config", "[profile admin]\nregion = us-east-1\n")
    _write(work / "credentials", _keys("admin", "ADMINKEY"))
    monkeypatch.setenv("AWS_PROFILE", "admin")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(work / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(work / "credentials"))
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    monkeypatch.setattr(boto3, "Session", _Factory())

    class Service:
        def __init__(self, _context: object) -> None:
            pass

        def inventory_summary(
            self, _query: object, *, progress: object = None
        ) -> _iam_cleanup.InventorySummary:
            del progress
            return _iam_cleanup.InventorySummary(
                ACCOUNT, "aws", f"arn:aws:iam::{ACCOUNT}:user/test", ()
            )

    monkeypatch.setattr(_iam_cli._iam_cleanup, "CleanupService", Service)

    result = _cli.console_main(["--json", "iam", "list", "--no-progress"])
    assert result.exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["data"]["credentials"] == {
        "profile": "admin",
        "profile_source": "AWS_PROFILE",
        "config_file": str(work / "config"),
        "config_file_source": "AWS_CONFIG_FILE",
        "credentials_file": str(work / "credentials"),
        "credentials_file_source": "AWS_SHARED_CREDENTIALS_FILE",
        "target": None,
        "provider": "shared-credentials-file",
        "region": "us-west-2",
        "region_source": "AWS_REGION",
    }

    text = _cli.console_main(["iam", "list", "--no-progress"])
    assert text.exit_code == 0
    output = capsys.readouterr().out
    flattened = " ".join(output.split())  # Rich may wrap long temporary paths.
    assert output.startswith("Credentials: profile 'admin' (from AWS_PROFILE)\n")
    assert "(from AWS_CONFIG_FILE)" in flattened
    assert "(from AWS_SHARED_CREDENTIALS_FILE)" in flattened
    assert "region: us-west-2 (from AWS_REGION)" in flattened
    for secret in ("ADMINKEY", "adminkey-secret"):
        assert secret not in output
        assert secret not in json.dumps(payload)


def test_selector_parsers_no_longer_default_to_literal_default() -> None:
    parser = _cli._create_parser()
    iam = parser.parse_args(["iam", "list"])
    assert iam.profile is None
    assert iam.location is None
    cleanup = parser.parse_args(["cleanup", "--all"])
    assert cleanup.profile is None
    assert cleanup.location is None
    check = parser.parse_args(["config", "check"])
    assert check.profile is None
    assert check.location is None


# --------------------------------------------------------------------------
# Other read sites: config check/fix, account verification, policy fallback.
# --------------------------------------------------------------------------


class _IdentitySession:
    def __init__(self, recorder: list[dict[str, Any]], **kwargs: object) -> None:
        recorder.append(
            {
                **kwargs,
                "config": os.environ.get("AWS_CONFIG_FILE"),
                "access": os.environ.get("AWS_ACCESS_KEY_ID"),
            }
        )

    def get_credentials(self) -> SimpleNamespace:
        return SimpleNamespace(method="env")

    def client(self, _name: str) -> SimpleNamespace:
        return SimpleNamespace(
            get_caller_identity=lambda: {
                "Account": ACCOUNT,
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/test",
            },
            get_role=lambda **_kwargs: {"Role": {}},
        )


def test_config_check_remote_reports_ambient_provider_and_restores_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ENVACCESS")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "cfg"))
    before = dict(os.environ)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        boto3, "Session", lambda **kwargs: _IdentitySession(calls, **kwargs)
    )

    report = _sessions.check_config(argparse.Namespace(remote=True, account=None))

    assert calls[0] == {
        "config": str(tmp_path / "cfg"),
        "access": "ENVACCESS",
    }
    assert report["credentials"]["provider"] == "env"
    assert report["credentials"]["profile"] is None
    assert report["credentials"]["config_file_source"] == "AWS_CONFIG_FILE"
    assert dict(os.environ) == before


def test_account_add_and_config_fix_honor_aws_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _state_with_target(tmp_path, monkeypatch, source_profile="unused")
    monkeypatch.setenv("AWS_PROFILE", "admin")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ENVACCESS")
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        boto3, "Session", lambda **kwargs: _IdentitySession(calls, **kwargs)
    )

    # The stubbed caller is a different account, so verification refuses the
    # save; what matters is which credential source performed it.
    refused = _cli.console_main(["account", "add", "Second", "210987654321"])
    assert refused.exit_code != 0
    assert "does not match caller" in refused.message
    assert calls[-1]["profile_name"] == "admin"
    assert calls[-1]["access"] is None

    _sessions.fix_config(argparse.Namespace(account=None, remote=True, yes=True))
    assert calls[-1]["profile_name"] == "admin"
    assert os.environ["AWS_ACCESS_KEY_ID"] == "ENVACCESS"


def test_policy_fallback_session_uses_shared_resolver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HACKSAWS_HOME", str(tmp_path / "state"))
    _state.save_config(_state.default_config())
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "reader")
    calls: list[dict[str, Any]] = []

    class Client:
        def get_policy(self, **_kwargs: object) -> dict[str, Any]:
            calls.append({"config": os.environ.get("AWS_CONFIG_FILE")})
            return {"Policy": {"DefaultVersionId": "v1"}}

        def get_policy_version(self, **_kwargs: object) -> dict[str, Any]:
            return {
                "PolicyVersion": {
                    "Document": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "s3:Get*"}],
                    }
                }
            }

    class Session:
        def __init__(self, **kwargs: object) -> None:
            calls.append(kwargs)

        def client(self, _name: str) -> Client:
            return Client()

    monkeypatch.setattr(boto3, "Session", Session)
    arn = "arn:aws:iam::aws:policy/ReadOnly"
    resolved = _policies.resolve(arn, account_id=ACCOUNT, partition="aws")
    assert resolved.source_arn == arn
    assert calls[0] == {"profile_name": "reader"}
    assert calls[1] == {"config": str(Path.home() / ".aws" / "config")}


def test_login_context_helpers_bind_their_explicit_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Login contexts honor AWS_PROFILE but bind sessions to their explicit folder."""
    monkeypatch.setenv("AWS_PROFILE", "work")
    monkeypatch.setenv("AWS_ENDPOINT_URL_ECR", "https://attacker.invalid")
    before = dict(os.environ)
    seen: list[dict[str, object]] = []
    token = "QVdTOnBhc3N3b3Jk"  # noqa: S105 - base64("AWS:password") fixture

    class Client:
        def get_caller_identity(self) -> dict[str, str]:
            return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/test"}

        def get_authorization_token(self, **_kwargs: object) -> dict[str, object]:
            return {
                "authorizationData": [
                    {
                        "authorizationToken": token,
                        "expiresAt": datetime.now(UTC) + timedelta(hours=12),
                    }
                ]
            }

    class Session:
        region_name = "eu-west-1"

        def __init__(self, **kwargs: object) -> None:
            seen.append(
                {
                    **kwargs,
                    "config": os.environ.get("AWS_CONFIG_FILE"),
                    "endpoint": os.environ.get("AWS_ENDPOINT_URL_ECR"),
                }
            )

        def client(self, _name: str) -> Client:
            return Client()

    monkeypatch.setattr(boto3, "Session", Session)
    context = _configs.Context(
        argparse.Namespace(
            profile=None,
            directory=str(tmp_path / "aws"),
            aws_account_name=None,
            podman=False,
            ecr_region=[],
        )
    )
    assert context.profile == "work"
    assert context.credential_source.profile_source == "AWS_PROFILE"
    assert context.credential_source.config_file_source == "--directory"
    account = _configs.AwsAccount.from_context(context)
    assert account.region_name == "eu-west-1"
    monkeypatch.setattr(_ecr, "_run_container_engine", lambda *_a, **_k: None)
    registry = _ecr._do_login(context, account_id=ACCOUNT, region_name="us-east-1")
    assert registry.startswith(ACCOUNT)
    assert seen == [
        {
            "profile_name": "work",
            "config": str(tmp_path / "aws" / "config"),
            "endpoint": None,
        },
        {
            "profile_name": "work",
            "region_name": "us-east-1",
            "config": str(tmp_path / "aws" / "config"),
            "endpoint": None,
        },
    ]
    assert dict(os.environ) == before
    located = _configs.Context(
        argparse.Namespace(profile="ops", aws_account_name="west", directory=None)
    )
    assert located.aws_directory == Path.home() / ".aws-west"
    assert located.credential_source.config_file_source == "--name"
    monkeypatch.delenv("AWS_PROFILE")
    fallback = _configs.Context(argparse.Namespace(profile=None, directory=None))
    assert fallback.profile == "default"
    assert fallback.credential_source.profile_source == "fallback"
    assert fallback.credential_source.selected
    assert fallback.credential_source.text_lines()[0] == (
        "Credentials: profile 'default' (fallback)"
    )
