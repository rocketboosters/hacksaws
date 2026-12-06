"""AWS credential login and logout operations."""

from __future__ import annotations

import configparser
from typing import TYPE_CHECKING
from typing import cast

from botocore.exceptions import BotoCoreError
from botocore.exceptions import ClientError

from hacksaws import _configs
from hacksaws import _credential_source

if TYPE_CHECKING:
    from pathlib import Path


def _read_config(path: Path, *, description: str) -> configparser.ConfigParser:
    """Read an INI file or raise a concise operational error."""
    parser = configparser.ConfigParser()
    try:
        loaded = parser.read(path)
    except (configparser.Error, OSError) as error:
        message = f"Unable to parse {description} file {path}: {error}"
        raise _configs.OperationalError(message) from error
    if not loaded:
        message = f"{description} file does not exist: {path}"
        raise _configs.OperationalError(message)
    return parser


def _write_config(
    path: Path,
    parser: configparser.ConfigParser,
    *,
    description: str,
) -> None:
    """Write an INI file or raise a concise operational error."""
    try:
        with path.open("w", encoding="utf-8") as stream:
            parser.write(stream)
    except OSError as error:
        message = f"Unable to write {description} file {path}: {error}"
        raise _configs.OperationalError(message) from error


def _profile_section(
    parser: configparser.ConfigParser,
    profile: str,
    *,
    description: str,
) -> configparser.SectionProxy:
    """Return a required profile section."""
    if profile not in parser:
        message = f"Profile {profile!r} is missing from the {description} file."
        raise _configs.OperationalError(message)
    return parser[profile]


def storage_path(source: _credential_source.CredentialSource) -> Path:
    """Return the legacy static-credential backup beside ``source``'s credentials."""
    return source.credentials_file.parent / f"{source.profile_name}.store.credentials"


def logout(
    context: _configs.Context,
    destination: _credential_source.CredentialSource | None = None,
) -> None:
    """Restore static credentials when a temporary login is active.

    ``destination`` names the profile and credentials file to restore, such as a
    saved target's destination; it defaults to the context's credential source.
    """
    source = destination or context.credential_source
    backup = storage_path(source)
    if not backup.exists():
        return

    credentials = _read_config(
        source.credentials_file,
        description="credentials",
    )
    storage = _read_config(backup, description="credential backup")
    credentials[source.profile_name] = _profile_section(
        storage,
        source.profile_name,
        description="credential backup",
    )
    _write_config(
        source.credentials_file,
        credentials,
        description="credentials",
    )
    try:
        backup.unlink()
    except OSError as error:
        message = f"Unable to remove credential backup {backup}: {error}"
        raise _configs.OperationalError(message) from error


def login(context: _configs.Context) -> None:
    """Exchange static credentials for an MFA-authenticated session."""
    configs = _read_config(context.config_path, description="AWS config")
    profile_configs = _profile_section(
        configs,
        f"profile {context.profile}",
        description="AWS config",
    )
    if "mfa_serial" not in profile_configs:
        message = f"Profile {context.profile!r} does not define mfa_serial."
        raise _configs.OperationalError(message)

    try:
        with _credential_source.bound_session(context.credential_source) as session:
            response = session.client("sts").get_session_token(
                DurationSeconds=cast("int", context.args.lifespan),
                SerialNumber=profile_configs["mfa_serial"],
                TokenCode=cast("str", context.args.mfa_code),
            )
    except (BotoCoreError, ClientError) as error:
        message = f"Unable to start MFA session for {context.profile!r}: {error}"
        raise _configs.OperationalError(message) from error

    credentials = _read_config(
        context.credentials_path,
        description="credentials",
    )
    static_credentials = _profile_section(
        credentials,
        context.profile,
        description="credentials",
    )
    storage = configparser.ConfigParser()
    storage[context.profile] = static_credentials
    _write_config(
        context.storage_path,
        storage,
        description="credential backup",
    )

    temporary_credentials = response["Credentials"]
    credentials[context.profile] = {
        "aws_access_key_id": temporary_credentials["AccessKeyId"],
        "aws_secret_access_key": temporary_credentials["SecretAccessKey"],
        "aws_session_token": temporary_credentials["SessionToken"],
    }
    _write_config(
        context.credentials_path,
        credentials,
        description="credentials",
    )
