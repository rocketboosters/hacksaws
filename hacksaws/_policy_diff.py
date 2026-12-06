"""Semantic normalization and reviewable diffs for IAM policy documents.

IAM evaluates several document spellings identically: a scalar ``Action`` and a
one-item list, duplicate or reordered resources, or a differently cased service
prefix. Plans compare documents after this normalization so that cosmetic
rewrites are reported as no-ops, and they render the remaining semantic
difference as a unified diff of canonical YAML.

The helpers here are deliberately independent of managed-policy services so the
same review can be applied to role trust documents and inline policies.
Concurrency digests (``policy_digest``) intentionally keep hashing the raw
document; only review and no-op detection use the semantic form.
"""

from __future__ import annotations

import difflib
import json
from collections.abc import Iterable
from collections.abc import Mapping
from typing import TYPE_CHECKING
from typing import cast

import yaml
from rich.text import Text

from hacksaws import _output

if TYPE_CHECKING:
    from hacksaws._iam_policy_documents import JsonValue

_LIST_FIELDS = frozenset({"Action", "NotAction", "Resource", "NotResource"})
_ACTION_FIELDS = frozenset({"Action", "NotAction"})
_PRINCIPAL_FIELDS = frozenset({"Principal", "NotPrincipal"})
_YAML_WIDTH = 1_000_000


def _sort_key(value: JsonValue) -> tuple[int, str]:
    if isinstance(value, str):
        return (0, value)
    return (1, json.dumps(value, sort_keys=True, ensure_ascii=False))


def _sorted_keys(value: JsonValue) -> JsonValue:
    """Recursively order mapping keys without touching list order or scalars."""
    if isinstance(value, Mapping):
        return {key: _sorted_keys(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_sorted_keys(item) for item in value]
    return value


def _unique_sorted(values: Iterable[JsonValue]) -> list[JsonValue]:
    unique: dict[tuple[int, str], JsonValue] = {}
    for item in values:
        unique.setdefault(_sort_key(item), item)
    return [unique[key] for key in sorted(unique)]


def _as_list(value: JsonValue) -> list[JsonValue]:
    return list(value) if isinstance(value, list) else [value]


def _action_name(value: JsonValue) -> JsonValue:
    if not isinstance(value, str) or ":" not in value:
        return value
    prefix, _, name = value.partition(":")
    return f"{prefix.lower()}:{name}"


def _principal(value: JsonValue) -> JsonValue:
    if not isinstance(value, Mapping):
        return value
    return {
        key: _unique_sorted(_sorted_keys(item) for item in _as_list(value[key]))
        for key in sorted(value)
    }


def _statement(statement: JsonValue) -> JsonValue:
    if not isinstance(statement, Mapping):
        return _sorted_keys(statement)
    result: dict[str, JsonValue] = {}
    for key in sorted(statement):
        value = statement[key]
        if key in _LIST_FIELDS:
            items = _as_list(value)
            if key in _ACTION_FIELDS:
                items = [_action_name(item) for item in items]
            result[key] = _unique_sorted(_sorted_keys(item) for item in items)
        elif key in _PRINCIPAL_FIELDS:
            result[key] = _principal(value)
        else:
            result[key] = _sorted_keys(value)
    return result


def semantic_document(document: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """Return the IAM-equivalent normal form used for review and no-op checks.

    Rules: mapping keys are sorted recursively; ``Action``/``NotAction``/
    ``Resource``/``NotResource`` become sorted, de-duplicated lists, with the
    service prefix of actions lowercased; mapping ``Principal``/``NotPrincipal``
    values become sorted, de-duplicated lists (a ``"*"`` principal is kept);
    a single ``Statement`` object becomes a one-element list; statement order
    and ``Condition`` values are preserved as written.
    """
    result: dict[str, JsonValue] = {}
    for key in sorted(document):
        value = document[key]
        if key == "Statement":
            # IAM treats a single statement object as a one-statement list.
            statements = [value] if isinstance(value, Mapping) else value
            result[key] = (
                [_statement(item) for item in statements]
                if isinstance(statements, list)
                else _statement(statements)
            )
        else:
            result[key] = _sorted_keys(value)
    return result


def _canonical(document: Mapping[str, JsonValue]) -> str:
    return json.dumps(
        semantic_document(document),
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def semantically_equal(
    before: Mapping[str, JsonValue] | None,
    after: Mapping[str, JsonValue] | None,
) -> bool:
    """Return whether two documents are identical after semantic normalization."""
    if before is None or after is None:
        return before is after
    return _canonical(before) == _canonical(after)


def canonical_yaml(document: Mapping[str, JsonValue]) -> str:
    """Render the semantic form as stable, block-style YAML for review."""
    return cast(
        "str",
        yaml.safe_dump(
            semantic_document(document),
            sort_keys=True,
            default_flow_style=False,
            allow_unicode=True,
            width=_YAML_WIDTH,
        ),
    )


def document_diff(
    before: Mapping[str, JsonValue] | None,
    after: Mapping[str, JsonValue] | None,
    *,
    before_label: str,
    after_label: str,
    context: int = 3,
) -> list[str]:
    """Return unified-diff lines between semantic forms; empty when equal.

    ``None`` stands for an absent document (for example before a create), in
    which case every line of the other side is reported as added or removed.
    """
    if semantically_equal(before, after):
        return []
    old = canonical_yaml(before).splitlines() if before is not None else []
    new = canonical_yaml(after).splitlines() if after is not None else []
    return list(
        difflib.unified_diff(
            old,
            new,
            fromfile=before_label,
            tofile=after_label,
            n=context,
            lineterm="",
        )
    )


def diff_line_style(line: str) -> str:
    """Return the Rich style for one unified-diff line."""
    if line.startswith(("---", "+++")):
        return "bold"
    if line.startswith("@@"):
        return "cyan"
    if line.startswith("+"):
        return "green"
    if line.startswith("-"):
        return "red"
    return ""


def render_diff(lines: Iterable[str], *, indent: str = "") -> Text:
    r"""Render diff lines as terminal-safe Rich text with +/- coloring.

    Hidden control/format characters are shown as ``\uXXXX`` escapes so lines
    that differ only by an invisible character remain visibly different.
    """
    rendered = Text()
    for index, line in enumerate(lines):
        if index:
            rendered.append("\n")
        rendered.append(
            indent + _output.safe_terminal_text(line, escape_invisible=True),
            style=diff_line_style(line),
        )
    return rendered
