"""Shared AWS credential-source resolution with boto3-compatible precedence.

Every command that reads AWS credentials resolves *where* they come from here,
without contacting AWS. Each field is resolved independently with this
precedence, mirroring ``boto3.Session``::

    explicit CLI flag > saved target > environment > default

* profile: ``--profile`` > target ``source_profile`` > ``AWS_PROFILE`` >
  ``AWS_DEFAULT_PROFILE`` > none (the default provider chain).
* config file: ``--directory``/``--location`` > target source folder >
  ``AWS_CONFIG_FILE`` > ``~/.aws/config``.
* credentials file: ``--directory``/``--location`` > target source folder >
  ``AWS_SHARED_CREDENTIALS_FILE`` > ``~/.aws/credentials``.

Blank ``AWS_*`` values count as unset and ``~`` is expanded. The config and
credentials files are tracked separately, so they may live in different
folders.

Two credential modes follow from the profile field:

* **selected profile**: only that profile supplies credentials. Ambient
  environment keys, web identity, container, and instance-metadata providers are
  removed for the duration of the command. This deliberately differs from
  botocore, where ``AWS_ACCESS_KEY_ID`` beats ``AWS_PROFILE``.
* **ambient**: no profile is selected anywhere, so boto3's full provider chain
  runs against the resolved files (environment keys, ``[default]`` in the shared
  files, web identity, SSO, container, instance metadata). The botocore
  credential ``method`` is reported as the provider.

``AWS_ENDPOINT_URL*`` overrides (and configured ``endpoint_url`` values) are
always ignored, and :func:`environment` restores ``os.environ`` exactly.

Login and write paths can adopt this module through :func:`resolve` (argparse
selectors), :func:`for_directory` (an already-chosen folder and profile),
:func:`environment`, and :func:`session`.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
from pathlib import Path
from typing import TYPE_CHECKING
from typing import Any
from typing import Literal
from typing import cast

import boto3

from hacksaws import _aws_env
from hacksaws import _output
from hacksaws import _state

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable
    from collections.abc import Iterator
    from collections.abc import Mapping
    from collections.abc import MutableMapping

ProfileSource = Literal[
    "--profile", "target", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "none"
]
FileSource = Literal[
    "--directory",
    "--location",
    "target",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "default",
]

PROFILE_ENVIRONMENT_KEYS = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE")
"""Profile selectors honored in order when no flag or target supplies one."""

AMBIENT_CREDENTIAL_KEYS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_CREDENTIAL_EXPIRATION",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
)
"""Non-profile providers that may only supply credentials in ambient mode."""

ENDPOINT_PREFIX = "AWS_ENDPOINT_URL"
CREDENTIAL_ENVIRONMENT_KEYS = (
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    *PROFILE_ENVIRONMENT_KEYS,
    *AMBIENT_CREDENTIAL_KEYS,
    "AWS_EC2_METADATA_DISABLED",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_STS",
    "AWS_ENDPOINT_URL_IAM",
    "AWS_ENDPOINT_URL_ACCESSANALYZER",
    "AWS_ENDPOINT_URL_ACCESS_ANALYZER",
    "AWS_ENDPOINT_URL_ECR",
)
"""Every variable :func:`environment` may change; all are restored afterwards."""

_PROVIDER_DESCRIPTIONS = {
    "env": "environment keys",
    "shared-credentials-file": "shared credentials file",
    "config-file": "config file",
    "sso": "IAM Identity Center (SSO)",
    "assume-role": "assumed role",
    "assume-role-with-web-identity": "web identity token",
    "container-role": "container credentials",
    "iam-role": "instance metadata",
    "custom-process": "credential process",
    "login": "AWS console login",
}

_REGION_SOURCES = {
    "explicit": "--region",
    "aws-region-env": "AWS_REGION",
    "aws-default-region-env": "AWS_DEFAULT_REGION",
    "target": "target",
    "destination-profile": "profile",
    "source-profile": "profile",
    "account": "account",
    "global": "hacksaws-config",
    "prompt": "prompt",
}


@dataclasses.dataclass(frozen=True)
class CredentialSource:
    """Where one command's AWS credentials come from, with per-field sources.

    The descriptor never contains secret values: only the profile name, file
    paths, the botocore provider name, and the effective region.
    """

    profile: str | None
    profile_source: ProfileSource
    config_file: Path
    config_file_source: FileSource
    credentials_file: Path
    credentials_file_source: FileSource
    target: str | None = None
    location: str | None = None
    provider: str | None = None
    region: str | None = None
    region_source: str | None = None

    @property
    def selected(self) -> bool:
        """Return whether one named profile exclusively supplies credentials."""
        return self.profile is not None

    @property
    def mode(self) -> Literal["profile", "ambient"]:
        """Return ``profile`` for a selected profile, else ``ambient``."""
        return "profile" if self.selected else "ambient"

    @property
    def profile_name(self) -> str:
        """Return the profile boto3 reads from the shared files in either mode."""
        return self.profile or "default"

    def with_provider(self, provider: str | None) -> CredentialSource:
        """Return a copy that records the botocore provider that supplied keys."""
        return dataclasses.replace(self, provider=provider)

    def with_region(self, region: str | None, source: str | None) -> CredentialSource:
        """Return a copy that records the effective region and its source label."""
        return dataclasses.replace(
            self, region=region, region_source=_REGION_SOURCES.get(source or "", source)
        )

    def as_dict(self) -> dict[str, str | None]:
        """Return the stable, secret-free JSON descriptor."""
        return {
            "profile": self.profile,
            "profile_source": self.profile_source,
            "config_file": str(self.config_file),
            "config_file_source": self.config_file_source,
            "credentials_file": str(self.credentials_file),
            "credentials_file_source": self.credentials_file_source,
            "target": self.target,
            "provider": self.provider,
            "region": self.region,
            "region_source": self.region_source,
        }

    def text_lines(self) -> tuple[str, ...]:
        """Return the human credentials header block."""
        if self.selected:
            heading = (
                f"Credentials: profile {self.profile!r} "
                f"{_source_text(self.profile_source, self.target)}"
            )
        else:
            description = _PROVIDER_DESCRIPTIONS.get(
                self.provider or "", "default provider chain"
            )
            heading = (
                f"Credentials: {description} (provider: {self.provider or 'unknown'})"
            )
        lines = [
            heading,
            self._file_line("config:     ", self.config_file, self.config_file_source),
            self._file_line(
                "credentials:", self.credentials_file, self.credentials_file_source
            ),
        ]
        if self.region:
            lines.append(
                f"  region:      {self.region} "
                f"{_source_text(self.region_source or 'default', self.target)}"
            )
        return tuple(_output.safe_terminal_text(line) for line in lines)

    def _file_line(self, label: str, path: Path, source: str) -> str:
        return f"  {label} {display_path(path)} {_source_text(source, self.target)}"

    def text(self) -> str:
        """Return the human credentials header block as one string."""
        return "\n".join(self.text_lines())


def _source_text(source: str, target: str | None) -> str:
    if source == "default":
        return "(default)"
    if source == "target":
        return f"(from target {target!r})" if target else "(from target)"
    if source == "profile":
        return "(from profile config)"
    if source == "account":
        return "(from account preference)"
    if source == "hacksaws-config":
        return "(from hacksaws config)"
    return f"(from {source})"


def display_path(path: Path) -> str:
    """Abbreviate the home directory as ``~`` for human output."""
    home = Path.home()
    try:
        relative = path.relative_to(home)
    except ValueError:
        return str(path)
    return str(Path("~") / relative)


def normalize_profile(value: object) -> str | None:
    """Return a selected profile name; ``.`` means ``default``, blank means none."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return "default" if text == "." else text


def location_directory(location: str | None) -> Path:
    """Return the absolute AWS folder for a logical location such as ``west``."""
    return _state.aws_directory(location).expanduser().absolute()


def _expand(value: str | os.PathLike[str]) -> Path:
    return Path(value).expanduser().absolute()


def for_directory(
    profile: str | None,
    directory: Path,
    *,
    profile_source: ProfileSource = "--profile",
    directory_source: FileSource = "--directory",
    target: str | None = None,
) -> CredentialSource:
    """Describe an already-chosen AWS folder and profile (used by login paths)."""
    folder = _expand(directory)
    selected = normalize_profile(profile)
    return CredentialSource(
        profile=selected,
        profile_source=profile_source if selected is not None else "none",
        config_file=folder / "config",
        config_file_source=directory_source,
        credentials_file=folder / "credentials",
        credentials_file_source=directory_source,
        target=target,
    )


def resolve(
    args: argparse.Namespace | object,
    *,
    environ: Mapping[str, str] | None = None,
    config: dict[str, Any] | None = None,
) -> CredentialSource:
    """Resolve profile, config file, and credentials file without AWS calls.

    ``args`` may carry ``profile``, ``location``, ``directory``, and ``target``
    attributes; absent or ``None`` attributes are unset. A saved target is loaded
    from Hacksaws configuration (or ``config`` when supplied).
    """
    values = os.environ if environ is None else environ
    target_reference = cast("str | None", getattr(args, "target", None))
    target_name: str | None = None
    target: dict[str, Any] = {}
    if target_reference:
        data = _state.load_config() if config is None else config
        target_name, target = _state.get_resource(
            data, "target", target_reference.lstrip("+")
        )

    profile, profile_source = _resolve_profile(args, target, values)
    directory, directory_source, location = _resolve_directory(args, target)
    if directory is not None:
        config_file = directory / "config"
        credentials_file = directory / "credentials"
        config_source: FileSource = directory_source
        credentials_source: FileSource = directory_source
    else:
        default_directory = location_directory(None)
        config_file, config_source = _file_from_environment(
            "AWS_CONFIG_FILE", default_directory / "config", values
        )
        credentials_file, credentials_source = _file_from_environment(
            "AWS_SHARED_CREDENTIALS_FILE", default_directory / "credentials", values
        )
    return CredentialSource(
        profile=profile,
        profile_source=profile_source,
        config_file=config_file,
        config_file_source=config_source,
        credentials_file=credentials_file,
        credentials_file_source=credentials_source,
        target=target_name,
        location=location,
    )


def _resolve_profile(
    args: object, target: Mapping[str, Any], environ: Mapping[str, str]
) -> tuple[str | None, ProfileSource]:
    """Apply flag > target > AWS_PROFILE > AWS_DEFAULT_PROFILE > none."""
    flag_profile = normalize_profile(getattr(args, "profile", None))
    if flag_profile is not None:
        return flag_profile, "--profile"
    target_profile = normalize_profile(target.get("source_profile"))
    if target_profile is not None:
        return target_profile, "target"
    for key in PROFILE_ENVIRONMENT_KEYS:
        candidate = normalize_profile(_aws_env.aws_environment_value(key, environ))
        if candidate is not None:
            return candidate, cast("ProfileSource", key)
    return None, "none"


def _resolve_directory(
    args: object, target: Mapping[str, Any]
) -> tuple[Path | None, FileSource, str | None]:
    """Return a folder chosen by flag or target, its source, and its location."""
    flag_directory = cast("str | None", getattr(args, "directory", None))
    flag_location = cast("str | None", getattr(args, "location", None))
    if flag_directory:
        return _expand(flag_directory), "--directory", None
    if flag_location:
        location = _state.normalize_location(flag_location)
        return location_directory(location), "--location", location
    if target.get("source_directory"):
        return _expand(str(target["source_directory"])), "target", None
    if target.get("source_location"):
        location = _state.normalize_location(str(target["source_location"]))
        return location_directory(location), "target", location
    return None, "default", None


def _file_from_environment(
    key: str, default: Path, environ: Mapping[str, str]
) -> tuple[Path, FileSource]:
    value = _aws_env.aws_environment_value(key, environ)
    if value is None:
        return default, "default"
    return _expand(value.strip()), cast("FileSource", key)


@contextlib.contextmanager
def environment(
    source: CredentialSource,
    *,
    environ: MutableMapping[str, str] | None = None,
) -> Iterator[None]:
    """Temporarily bind boto3 to ``source`` and restore the environment exactly.

    Both modes point boto3 at the resolved config and credentials files, drop
    profile and region selectors (regions are always passed explicitly), drop
    blank ``AWS_*`` values, and ignore every endpoint override. Selected-profile
    mode additionally removes all non-profile credential providers and disables
    instance metadata so only the named profile can supply credentials.
    """
    values = os.environ if environ is None else environ
    keys = tuple(
        dict.fromkeys(
            (
                *CREDENTIAL_ENVIRONMENT_KEYS,
                *(key for key in values if key.startswith(ENDPOINT_PREFIX)),
                *_aws_env.blank_aws_environment_keys(values),
            )
        )
    )
    previous = {key: values.get(key) for key in keys}
    removed = [
        *PROFILE_ENVIRONMENT_KEYS,
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        *(key for key in keys if key.startswith(ENDPOINT_PREFIX)),
        *_aws_env.blank_aws_environment_keys(values),
    ]
    if source.selected:
        removed.extend(AMBIENT_CREDENTIAL_KEYS)
    for key in removed:
        values.pop(key, None)
    values["AWS_CONFIG_FILE"] = str(source.config_file)
    values["AWS_SHARED_CREDENTIALS_FILE"] = str(source.credentials_file)
    values["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = "true"
    if source.selected:
        values["AWS_EC2_METADATA_DISABLED"] = "true"
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                values.pop(key, None)
            else:
                values[key] = value


def session(
    source: CredentialSource,
    *,
    region_name: str | None = None,
    session_factory: Callable[..., Any] | None = None,
) -> Any:  # noqa: ANN401
    """Create a boto3 session for ``source``; call inside :func:`environment`.

    A selected profile is passed explicitly as ``profile_name`` (which also makes
    botocore skip its environment-key provider); ambient mode passes no profile
    so the full default provider chain runs.
    """
    factory = boto3.Session if session_factory is None else session_factory
    kwargs: dict[str, Any] = {}
    if source.profile is not None:
        kwargs["profile_name"] = source.profile
    if region_name is not None:
        kwargs["region_name"] = region_name
    return factory(**kwargs)


@contextlib.contextmanager
def bound_session(
    source: CredentialSource,
    *,
    region_name: str | None = None,
    session_factory: Callable[..., Any] | None = None,
) -> Iterator[Any]:
    """Yield a session for ``source`` while its environment binding is active."""
    with environment(source):
        yield session(source, region_name=region_name, session_factory=session_factory)


def credential_provider(credentials: object) -> str | None:
    """Return the botocore provider name (``method``) for resolved credentials."""
    method = getattr(credentials, "method", None)
    return method if isinstance(method, str) and method else None


def session_provider(aws_session: object) -> str | None:
    """Return the provider of a session's already-resolved credentials, if any."""
    get_credentials = getattr(aws_session, "get_credentials", None)
    if get_credentials is None:
        return None
    return credential_provider(get_credentials())


def missing_credentials_message(source: CredentialSource) -> str:
    """Return the operator-facing message for a source that produced no keys."""
    if source.selected:
        return f"Selected AWS profile {source.profile!r} has no credentials."
    return (
        "No AWS credentials were found in the default provider chain "
        "(environment keys, shared files, SSO, web identity, container, or "
        "instance metadata). Select a profile with --profile or AWS_PROFILE."
    )
