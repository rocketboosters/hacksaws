"""Shared credential-free mutation plans and results for human and JSON output."""

from __future__ import annotations

import json
from dataclasses import dataclass
from dataclasses import field
from typing import TYPE_CHECKING
from typing import Any
from typing import Literal

from rich.text import Text

from hacksaws import _output
from hacksaws._policy_diff import document_diff
from hacksaws._policy_diff import render_diff

if TYPE_CHECKING:
    from collections.abc import Mapping

Scalar = str | int | bool | None
Classification = Literal[
    "planned",
    "created",
    "updated",
    "deleted",
    "no-change",
    "conflict",
    "cancelled",
    "failed",
    "applied",
]


@dataclass(frozen=True, slots=True)
class FieldChange:
    """One exact scalar before-to-after resource field change."""

    field: str
    before: Scalar
    after: Scalar


@dataclass(frozen=True, slots=True)
class DocumentDiff:
    """One reviewed policy-document change rendered as a semantic YAML diff.

    ``diff`` holds unified-diff lines between the IAM-semantic canonical YAML
    forms (empty when the documents are semantically equal), and
    ``cosmetic_differences_ignored`` records that the raw documents differed
    only in ways IAM evaluates identically. Documents themselves are never
    stored here; only the reviewable diff is.
    """

    document: str
    diff: tuple[str, ...] = ()
    cosmetic_differences_ignored: bool = False

    @property
    def changed(self) -> bool:
        """Return whether the document changes semantically."""
        return bool(self.diff)


def document_change(
    document: str,
    before: Mapping[str, Any] | None,
    after: Mapping[str, Any] | None,
    *,
    before_label: str = "current",
    after_label: str = "proposed",
) -> DocumentDiff:
    """Build a reviewable semantic diff between two policy documents.

    ``None`` stands for an absent document and is labelled ``absent``.
    """
    lines = document_diff(
        before,
        after,
        before_label=before_label if before is not None else "absent",
        after_label=after_label if after is not None else "absent",
    )
    cosmetic = (
        not lines
        and before is not None
        and after is not None
        and _raw(before) != _raw(after)
    )
    return DocumentDiff(document, tuple(lines), cosmetic)


@dataclass(frozen=True, slots=True)
class ActionView:
    """One ordered remote action without request parameters or documents."""

    service: str
    action: str
    summary: str
    destructive: bool = False


@dataclass(frozen=True, slots=True)
class DependencyView:
    """One relevant resource dependency and its planned treatment."""

    relation: str
    resource: str
    treatment: str


@dataclass(frozen=True, slots=True)
class ChangeView:
    """One deterministic review contract shared by every IAM mutation family."""

    operation: str
    resource_type: str
    name: str
    classification: Classification
    arn: str | None = None
    account_id: str | None = None
    partition: str | None = None
    path: str | None = None
    ownership: str | None = None
    origin: str | None = None
    before_exists: bool = False
    after_exists: bool = False
    changes: tuple[FieldChange, ...] = ()
    actions: tuple[ActionView, ...] = ()
    dependencies: tuple[DependencyView, ...] = ()
    warnings: tuple[str, ...] = ()
    confirmation: str = "not required"
    documents: tuple[DocumentDiff, ...] = ()


@dataclass(frozen=True, slots=True)
class MutationResultView:
    """One explicit post-mutation outcome linked to its reviewed plan."""

    classification: Classification
    resource_type: str
    name: str
    arn: str | None = None
    resource_id: str | None = None
    console_url: str | None = None
    journal_id: str | None = None
    applied_actions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    plan: ChangeView | None = None
    details: dict[str, object] = field(default_factory=dict)


def change_data(view: ChangeView) -> dict[str, object]:
    """Return a stable JSON-ready mutation plan without raw AWS parameters."""
    return {
        "classification": view.classification,
        "operation": view.operation,
        "resource": {
            "type": view.resource_type,
            "name": view.name,
            "arn": view.arn,
            "accountId": view.account_id,
            "partition": view.partition,
            "path": view.path,
        },
        "ownership": {"status": view.ownership, "origin": view.origin},
        "before": {"exists": view.before_exists},
        "after": {"exists": view.after_exists},
        "changes": [
            {"field": item.field, "before": item.before, "after": item.after}
            for item in view.changes
        ],
        "documents": [
            {
                "document": item.document,
                "changed": item.changed,
                "diff": list(item.diff),
                "cosmeticDifferencesIgnored": item.cosmetic_differences_ignored,
            }
            for item in view.documents
        ],
        "actions": [
            {
                "service": item.service,
                "action": item.action,
                "summary": item.summary,
                "destructive": item.destructive,
            }
            for item in view.actions
        ],
        "dependencies": [
            {
                "relation": item.relation,
                "resource": item.resource,
                "treatment": item.treatment,
            }
            for item in view.dependencies
        ],
        "warnings": list(view.warnings),
        "confirmation": view.confirmation,
    }


def change_text(view: ChangeView) -> str:
    """Render the complete review contract as compact, self-educating text."""
    return change_rich(view).plain


def change_rich(view: ChangeView) -> Text:
    """Render the review contract with colored document diffs for terminals."""
    rendered = Text("\n".join(_identity_lines(view)))
    rendered.append_text(_document_section(view))
    rendered.append("\n" + "\n".join(_action_lines(view)))
    return rendered


def _identity_lines(view: ChangeView) -> list[str]:
    heading = f"{view.classification.upper()} — {view.operation} {view.resource_type}"
    lines = [heading, "", "Identity", f"  Name: {_safe(view.name)}"]
    for label, value in (
        ("ARN", view.arn),
        ("Account", view.account_id),
        ("Partition", view.partition),
        ("Path", view.path),
    ):
        if value is not None:
            lines.append(f"  {label}: {_safe(value)}")
    if view.ownership is not None or view.origin is not None:
        lines.extend(
            (
                "",
                "Ownership",
                f"  Status: {_safe(view.ownership or 'unknown')}",
                f"  Origin: {_safe(view.origin or 'unknown')}",
            )
        )
    lines.extend(("", "Before → After"))
    if view.changes:
        lines.extend(
            f"  {_safe(item.field)}: {_value(item.before)} → {_value(item.after)}"
            for item in view.changes
        )
    else:
        lines.append("  No field changes.")
    return lines


def _document_section(view: ChangeView) -> Text:
    rendered = Text()
    if not view.documents:
        return rendered
    rendered.append("\n\nDocument changes")
    for document in view.documents:
        rendered.append(f"\n  {_document_label(document)}")
        if document.diff:
            rendered.append(":\n")
            rendered.append_text(render_diff(document.diff, indent="    "))
    return rendered


def _action_lines(view: ChangeView) -> list[str]:
    lines = ["", "AWS actions"]
    if view.actions:
        lines.extend(
            f"  {index}. {_safe(item.service)}:{_safe(item.action)} — "
            f"{_safe(item.summary)}"
            for index, item in enumerate(view.actions, start=1)
        )
    else:
        lines.append("  None.")
    if view.dependencies:
        lines.extend(("", "Dependencies"))
        lines.extend(
            f"  {_safe(item.relation)}: {_safe(item.resource)} — "
            f"{_safe(item.treatment)}"
            for item in view.dependencies
        )
    if view.warnings:
        lines.extend(("", "Warnings"))
        lines.extend(f"  ! {_safe(item)}" for item in view.warnings)
    lines.extend(("", f"Confirmation: {_safe(view.confirmation)}"))
    return lines


def result_data(view: MutationResultView) -> dict[str, object]:
    """Return a stable JSON-ready mutation outcome and its reviewed plan."""
    return {
        "classification": view.classification,
        "resource": {
            "type": view.resource_type,
            "name": view.name,
            "arn": view.arn,
            "id": view.resource_id,
            "consoleUrl": view.console_url,
        },
        "journalId": view.journal_id,
        "appliedActions": list(view.applied_actions),
        "warnings": list(view.warnings),
        "plan": change_data(view.plan) if view.plan is not None else None,
        "details": view.details,
    }


def result_text(view: MutationResultView) -> str:
    """Render an outcome that makes success, no-change, and identity explicit."""
    heading = f"{view.classification.upper()} — {view.resource_type} {_safe(view.name)}"
    lines = [heading]
    for label, value in (
        ("ARN", view.arn),
        ("Resource ID", view.resource_id),
        ("Recovery journal", view.journal_id),
        ("AWS Console", view.console_url),
    ):
        if value is not None:
            lines.append(f"{label}: {_safe(value)}")
    if view.applied_actions:
        applied = ", ".join(_safe(item) for item in view.applied_actions)
        lines.append(f"Applied: {applied}")
    elif view.classification == "no-change":
        lines.append("Applied: none; remote state already matched the requested state.")
    if view.plan is not None:
        lines.extend(
            _document_label(item)
            for item in view.plan.documents
            if item.cosmetic_differences_ignored
        )
    if view.warnings:
        lines.extend(f"Warning: {_safe(item)}" for item in view.warnings)
    return "\n".join(lines)


def _safe(value: object) -> str:
    return _output.safe_terminal_text(value)


def _raw(document: Mapping[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, default=str)


def _document_label(document: DocumentDiff) -> str:
    name = _safe(document.document)
    name = name[:1].upper() + name[1:]
    if document.diff:
        return f"{name} diff"
    if document.cosmetic_differences_ignored:
        return f"{name} diff: none (cosmetic differences ignored)"
    return f"{name} diff: none (unchanged)"


def _value(value: Scalar) -> str:
    if value is None:
        return "∅"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return _safe(value)
