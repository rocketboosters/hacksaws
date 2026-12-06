"""Shared AWS credential-source resolution with boto3-compatible precedence.

Every command that reads AWS credentials resolves *where* they come from here,
without contacting AWS. Each field is resolved independently with this
precedence, mirroring ``boto3.Session``::

    explicit CLI flag > saved target > environment > default

* profile: ``--profile`` > target ``source_profile`` > ``AWS_PROFILE`` >
  ``AWS_DEFAULT_PROFILE`` > none (the default provider chain).
* config file: ``--directory``/``--location`` > target ``source_config_file``
  or source folder > ``AWS_CONFIG_FILE`` > ``~/.aws/config``.
* credentials file: ``--directory``/``--location`` > target
  ``source_credentials_file`` or source folder > ``AWS_SHARED_CREDENTIALS_FILE``
  > ``~/.aws/credentials``.

A saved target is a complete credential source: read and write commands reject
a target combined with ``--location``, ``-n/--name``, or ``--directory`` instead
of mixing the target's profile with another folder
(:class:`SelectorConflictError`).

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

Login and write commands (``mfa``, ``pk``/``web``, ``assume``, ``logout``, and
``profile region``) resolve with the same precedence through
:func:`resolve_write`, which never selects ambient mode: when no flag, target,
or environment variable names a profile they use ``default``, labelled as a
fallback. :func:`write_lines` renders the destination they are about to change.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import os
import types
from pathlib import Path
from typing import TYPE_CHECKING
from typing import Any
from typing import Literal
from typing import cast

import boto3
from botocore.exceptions import ConfigParseError
from botocore.exceptions import InvalidConfigError
from botocore.exceptions import ProfileNotFound

from hacksaws import _aws_env
from hacksaws import _output
from hacksaws import _state
from hacksaws._configs import EXIT_USAGE
from hacksaws._configs import OperationalError

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable
    from collections.abc import Iterator
    from collections.abc import Mapping
    from collections.abc import MutableMapping

ProfileSource = Literal[
    "--profile",
    "argument",
    "target",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "--to",
    "--to-profile",
    "fallback",
    "none",
]
FileSource = Literal[
    "--directory",
    "--location",
    "--name",
    "target",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "--to",
    "--to-directory",
    "session",
    "default",
]

FALLBACK_PROFILE = "default"
"""Profile login and write commands use when nothing selects one (never ambient)."""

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

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CredentialSource:
        """Rebuild a descriptor from :meth:`as_dict` output."""
        return cls(
            profile=data.get("profile"),
            profile_source=data["profile_source"],
            config_file=Path(str(data["config_file"])),
            config_file_source=data["config_file_source"],
            credentials_file=Path(str(data["credentials_file"])),
            credentials_file_source=data["credentials_file_source"],
            target=data.get("target"),
            provider=data.get("provider"),
            region=data.get("region"),
            region_source=data.get("region_source"),
        )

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


_SOURCE_TEXT = {
    "default": "(default)",
    "fallback": "(fallback)",
    "argument": "(from command argument)",
    "session": "(from active session)",
    "profile": "(from profile config)",
    "account": "(from account preference)",
    "hacksaws-config": "(from hacksaws config)",
}


def _source_text(source: str, target: str | None) -> str:
    if source == "target":
        return f"(from target {target!r})" if target else "(from target)"
    return _SOURCE_TEXT.get(source, f"(from {source})")


def source_label(source: CredentialSource) -> str:
    """Return the parenthesized origin of ``source``'s profile, for messages."""
    return _source_text(source.profile_source, source.target)


def describe_file(path: Path, source: str, target: str | None = None) -> str:
    """Name a resolved AWS file and where it came from, for warnings.

    Environment sources read as ``AWS_CONFIG_FILE=/other/config``; others as
    ``~/.aws/config (default)``.
    """
    if source in {"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"}:
        return f"{source}={display_path(path)}"
    return f"{display_path(path)} {_source_text(source, target)}"


def display_path(path: Path) -> str:
    """Abbreviate the home directory as ``~`` for human output."""
    home = Path.home()
    try:
        relative = path.relative_to(home)
    except ValueError:
        return str(path)
    return str(Path("~") / relative)


class SelectorConflictError(OperationalError):
    """A saved target was combined with folder flags that would override it."""

    def __init__(self, options: list[str]) -> None:
        super().__init__(
            "--target supplies its own credential source and cannot be combined "
            f"with {', '.join(options)}."
        )
        self.code = "ARGUMENT_ERROR"
        self.exit_code = EXIT_USAGE


_FOLDER_FLAGS = (
    ("--location", "location"),
    ("--name", "aws_account_name"),
    ("--directory", "directory"),
)
"""Folder selectors a saved target replaces, as ``(option, attribute)`` pairs."""


def reject_target_folder_flags(args: object) -> None:
    """Raise :class:`SelectorConflictError` for a target combined with folder flags.

    A saved target supplies its own AWS folder (or split files), so
    ``--location``, ``-n/--name``, and ``-d/--directory`` would silently be
    ignored beside it; every read and write command rejects the mix instead.
    """
    if not getattr(args, "target", None):
        return
    conflicts = [
        option for option, attribute in _FOLDER_FLAGS if getattr(args, attribute, None)
    ]
    if conflicts:
        raise SelectorConflictError(conflicts)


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


def for_directory(  # noqa: PLR0913 - keyword-only endpoint overrides
    profile: str | None,
    directory: Path,
    *,
    profile_source: ProfileSource = "--profile",
    directory_source: FileSource = "--directory",
    target: str | None = None,
    config_file: str | os.PathLike[str] | None = None,
    credentials_file: str | os.PathLike[str] | None = None,
) -> CredentialSource:
    """Describe an already-chosen AWS folder and profile (used by login paths).

    ``config_file`` and ``credentials_file`` replace the folder's standard
    ``config`` and ``credentials`` files, for example from a saved target that
    recorded a split layout.
    """
    folder = _expand(directory)
    selected = normalize_profile(profile)
    return CredentialSource(
        profile=selected,
        profile_source=profile_source if selected is not None else "none",
        config_file=_expand(config_file) if config_file else folder / "config",
        config_file_source=directory_source,
        credentials_file=(
            _expand(credentials_file) if credentials_file else folder / "credentials"
        ),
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
    from Hacksaws configuration (or ``config`` when supplied) and supplies its
    own folder, so combining it with ``location`` or ``directory`` raises
    :class:`SelectorConflictError`. A target that recorded ``source_config_file`` or
    ``source_credentials_file`` (a split layout) uses those exact files.
    """
    values = os.environ if environ is None else environ
    target_reference = cast("str | None", getattr(args, "target", None))
    target_name: str | None = None
    target: dict[str, Any] = {}
    if target_reference:
        reject_target_folder_flags(args)
        data = _state.load_config() if config is None else config
        target_name, target = _state.get_resource(
            data, "target", target_reference.lstrip("+")
        )

    profile, profile_source = _resolve_profile(args, target, values)
    directory, directory_source, location = _resolve_directory(args, target)
    if directory is not None:
        config_file = directory / "config"
        credentials_file = directory / "credentials"
        if directory_source == "target":
            if target.get("source_config_file"):
                config_file = _expand(str(target["source_config_file"]))
            if target.get("source_credentials_file"):
                credentials_file = _expand(str(target["source_credentials_file"]))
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


def resolve_write(
    args: argparse.Namespace | object,
    *,
    environ: Mapping[str, str] | None = None,
    config: dict[str, Any] | None = None,
    profile_flag: ProfileSource = "argument",
) -> CredentialSource:
    """Resolve a login or write endpoint with :func:`resolve` precedence.

    ``args`` may also carry ``aws_account_name`` (the login ``-n/--name``
    location selector, which wins over ``--directory`` as it always has). The
    explicit profile is labelled ``profile_flag`` (a positional ``argument`` for
    login commands). A saved target is a secure preset for write commands:
    folder flags beside it raise :class:`SelectorConflictError`, a profile flag
    is ignored (the CLI rejects it), and fields the target leaves unset still
    fall through to the environment. When
    nothing selects a profile, the result names :data:`FALLBACK_PROFILE` with
    source ``fallback`` so write commands never use ambient-chain credentials.
    """
    reject_target_folder_flags(args)
    target = cast("str | None", getattr(args, "target", None))
    name = (
        None if target else cast("str | None", getattr(args, "aws_account_name", None))
    )
    location = (
        None if target else cast("str | None", getattr(args, "location", None))
    ) or name
    selectors = types.SimpleNamespace(
        profile=None if target else getattr(args, "profile", None),
        directory=None if target or location else getattr(args, "directory", None),
        location=location,
        target=target,
    )
    source = resolve(selectors, environ=environ, config=config)
    if source.profile_source == "--profile":
        source = dataclasses.replace(source, profile_source=profile_flag)
    if name and source.config_file_source == "--location":
        source = dataclasses.replace(
            source, config_file_source="--name", credentials_file_source="--name"
        )
    if source.profile is None:
        source = dataclasses.replace(
            source, profile=FALLBACK_PROFILE, profile_source="fallback"
        )
    return source


def write_lines(
    action: str,
    destination: CredentialSource,
    *,
    source: CredentialSource | None = None,
    files: tuple[Literal["credentials", "config"], ...] = ("credentials", "config"),
    preposition: str = "into",
) -> tuple[str, ...]:
    """Return the human block naming the files a write command will change.

    For example::

        Writing MFA session for profile 'work' (from AWS_PROFILE)
          into ~/work/aws/credentials (from AWS_SHARED_CREDENTIALS_FILE)
          and ~/.aws/config (default)

    A ``source`` that differs from the destination is named on a final line.
    """
    profile = _source_text(destination.profile_source, destination.target)
    lines = [f"{action} for profile {destination.profile_name!r} {profile}"]
    for index, kind in enumerate(files):
        path, origin = (
            (destination.config_file, destination.config_file_source)
            if kind == "config"
            else (destination.credentials_file, destination.credentials_file_source)
        )
        lead = preposition if index == 0 else "and"
        lines.append(
            f"  {lead} {display_path(path)} {_source_text(origin, destination.target)}"
        )
    if source is not None and (
        source.profile_name,
        source.credentials_file,
        source.config_file,
    ) != (
        destination.profile_name,
        destination.credentials_file,
        destination.config_file,
    ):
        lines.append(
            f"  using source profile {source.profile_name!r} "
            f"{_source_text(source.profile_source, source.target)} in "
            f"{display_path(source.credentials_file)} "
            f"{_source_text(source.credentials_file_source, source.target)}"
        )
    return tuple(_output.safe_terminal_text(line) for line in lines)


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
    so the full default provider chain runs. A profile missing from the
    resolved files raises :class:`OperationalError` naming the profile, where it
    was selected, and the files searched (see :func:`open_session`).
    """
    kwargs: dict[str, Any] = {}
    if source.profile is not None:
        kwargs["profile_name"] = source.profile
    if region_name is not None:
        kwargs["region_name"] = region_name
    return open_session(
        config_file=source.config_file,
        credentials_file=source.credentials_file,
        profile_label=source_label(source),
        session_factory=session_factory,
        **kwargs,
    )


def open_session(
    *,
    config_file: Path,
    credentials_file: Path,
    profile_label: str | None = None,
    session_factory: Callable[..., Any] | None = None,
    **kwargs: Any,  # noqa: ANN401
) -> Any:  # noqa: ANN401
    """Construct a boto3 session, turning configuration errors into clean errors.

    ``kwargs`` are passed to ``boto3.Session`` unchanged. botocore raises
    ``ProfileNotFound`` (and ``ConfigParseError``/``InvalidConfigError`` for
    unreadable files) while the session is built; each becomes an
    :class:`OperationalError` naming ``profile_name``, ``profile_label`` (such as
    ``(from AWS_PROFILE)``), and the config and credentials files, so a stale
    profile selection never surfaces as a traceback.
    """
    factory = boto3.Session if session_factory is None else session_factory
    profile = kwargs.get("profile_name")
    label = f" {profile_label}" if profile_label else ""
    files = f"{display_path(config_file)} or {display_path(credentials_file)}"
    try:
        return factory(**kwargs)
    except ProfileNotFound as error:
        message = _output.safe_terminal_text(
            f"AWS profile {profile!r}{label} was not found in {files}. Select an "
            "existing profile with --profile or AWS_PROFILE, or check "
            "AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE."
        )
        raise OperationalError(message) from error
    except (ConfigParseError, InvalidConfigError) as error:
        subject = f"profile {profile!r}{label}" if profile else "the default chain"
        message = _output.safe_terminal_text(
            f"Unable to load AWS configuration for {subject} from {files}: {error}"
        )
        raise OperationalError(message) from error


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


_CONFIRMATION_SOURCE: contextvars.ContextVar[CredentialSource | None] = (
    contextvars.ContextVar("hacksaws_confirmation_source", default=None)
)


@contextlib.contextmanager
def confirming(source: object) -> Iterator[None]:
    """Make ``source`` the credentials shown above confirmation prompts."""
    token = _CONFIRMATION_SOURCE.set(
        source if isinstance(source, CredentialSource) else None
    )
    try:
        yield
    finally:
        _CONFIRMATION_SOURCE.reset(token)


def confirmation_header() -> str:
    """Return the credentials block to print before a mutation confirmation."""
    source = _CONFIRMATION_SOURCE.get()
    return f"{source.text()}\n\n" if source is not None else ""
