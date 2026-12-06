"""Semantic policy normalization, equality, diff rendering, and YAML loading."""

from __future__ import annotations

import unicodedata
from typing import TYPE_CHECKING
from typing import Any

from hacksaws import _policies
from hacksaws import _policy_diff as diff
from hacksaws._iam_policy_documents import load_policy_input

if TYPE_CHECKING:
    from pathlib import Path

    from hacksaws._iam_policy_documents import JsonValue


def statement(**fields: JsonValue) -> dict[str, JsonValue]:
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **fields}]}


def normalized_statement(document: dict[str, JsonValue]) -> JsonValue:
    statements = diff.semantic_document(document)["Statement"]
    assert isinstance(statements, list)
    return statements[0]


def test_mapping_keys_are_sorted_recursively_without_reordering_lists() -> None:
    document: dict[str, JsonValue] = {
        "Version": "2012-10-17",
        "Id": "x",
        "Statement": [
            {"Sid": "B", "Effect": "Allow", "Extra": {"z": 1, "a": [3, 1, {"y": 0}]}}
        ],
    }
    result = diff.semantic_document(document)
    assert list(result) == ["Id", "Statement", "Version"]
    first = normalized_statement(document)
    assert isinstance(first, dict)
    assert list(first) == ["Effect", "Extra", "Sid"]
    assert first["Extra"] == {"a": [3, 1, {"y": 0}], "z": 1}
    assert list(first["Extra"]) == ["a", "z"]  # type: ignore[arg-type]


def test_action_and_resource_fields_become_sorted_unique_lists() -> None:
    for field in ("Action", "NotAction", "Resource", "NotResource"):
        scalar_fields: dict[str, JsonValue] = {field: "b:Read"}
        scalar = normalized_statement(statement(**scalar_fields))
        assert isinstance(scalar, dict)
        assert scalar[field] == ["b:Read"]
        list_fields: dict[str, JsonValue] = {field: ["c:Write", "b:Read", "c:Write"]}
        listed = normalized_statement(statement(**list_fields))
        assert isinstance(listed, dict)
        assert listed[field] == ["b:Read", "c:Write"]


def test_action_service_prefix_is_lowercased_but_name_and_resources_kept() -> None:
    result = normalized_statement(
        statement(
            Action=["S3:GetObject", "s3:GetObject", "IAM:PassRole", "*"],
            NotAction="EC2:Describe*",
            Resource="arn:aws:S3:::Bucket/Key",
        )
    )
    assert isinstance(result, dict)
    assert result["Action"] == ["*", "iam:PassRole", "s3:GetObject"]
    assert result["NotAction"] == ["ec2:Describe*"]
    assert result["Resource"] == ["arn:aws:S3:::Bucket/Key"]


def test_non_string_list_items_sort_after_strings_deterministically() -> None:
    result = normalized_statement(
        statement(Resource=[{"b": 1, "a": 2}, "z", {"a": 2, "b": 1}, 3])
    )
    assert isinstance(result, dict)
    assert result["Resource"] == ["z", 3, {"a": 2, "b": 1}]


def test_principal_mapping_values_become_sorted_unique_lists() -> None:
    for field in ("Principal", "NotPrincipal"):
        principal: dict[str, JsonValue] = {
            field: {
                "Service": "lambda.amazonaws.com",
                "AWS": ["arn:aws:iam::2:root", "arn:aws:iam::1:root"] * 2,
            }
        }
        result = normalized_statement(statement(**principal))
        assert isinstance(result, dict)
        assert result[field] == {
            "AWS": ["arn:aws:iam::1:root", "arn:aws:iam::2:root"],
            "Service": ["lambda.amazonaws.com"],
        }
    star = normalized_statement(statement(Principal="*"))
    assert isinstance(star, dict)
    assert star["Principal"] == "*"


def test_condition_values_are_untouched_except_key_order() -> None:
    condition: dict[str, JsonValue] = {
        "StringEquals": {"aws:PrincipalTag/team": ["b", "a", "b"], "Action": "X:y"},
        "DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"},
    }
    result = normalized_statement(statement(Condition=condition))
    assert isinstance(result, dict)
    assert result["Condition"] == {
        "DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"},
        "StringEquals": {"Action": "X:y", "aws:PrincipalTag/team": ["b", "a", "b"]},
    }
    assert list(result["Condition"]) == ["DateLessThan", "StringEquals"]  # type: ignore[arg-type]


def test_statement_order_is_preserved_and_single_statement_supported() -> None:
    second: dict[str, JsonValue] = {"Sid": "Second", "Effect": "Deny", "Action": "s3:*"}
    first: dict[str, JsonValue] = {
        "Sid": "First",
        "Effect": "Allow",
        "Action": "s3:Get*",
    }
    document: dict[str, JsonValue] = {"Statement": [second, first, "not-a-statement"]}
    statements = diff.semantic_document(document)["Statement"]
    assert isinstance(statements, list)
    sids = [item.get("Sid") for item in statements if isinstance(item, dict)]
    assert sids == ["Second", "First"]
    assert statements[2] == "not-a-statement"
    assert not diff.semantically_equal(
        {"Statement": [second, first]}, {"Statement": [first, second]}
    )
    single = diff.semantic_document({"Statement": {"Action": "S3:Get", "Effect": "A"}})
    assert single["Statement"] == [{"Action": ["s3:Get"], "Effect": "A"}]
    scalar = diff.semantic_document({"Statement": "not-a-statement"})
    assert scalar["Statement"] == "not-a-statement"


def test_single_statement_object_equals_one_element_statement_list() -> None:
    statement_object: dict[str, JsonValue] = {
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
    }
    as_object: dict[str, JsonValue] = {
        "Version": "2012-10-17",
        "Statement": statement_object,
    }
    as_list: dict[str, JsonValue] = {
        "Version": "2012-10-17",
        "Statement": [dict(statement_object)],
    }
    assert diff.semantically_equal(as_object, as_list)
    assert (
        diff.document_diff(as_object, as_list, before_label="a", after_label="b") == []
    )
    assert diff.canonical_yaml(as_object) == diff.canonical_yaml(as_list)


def test_semantic_equality_ignores_cosmetic_rewrites_only() -> None:
    raw = statement(Action="S3:GetObject", Resource="*")
    cosmetic: dict[str, JsonValue] = {
        "Statement": [
            {"Resource": ["*", "*"], "Action": ["s3:GetObject"], "Effect": "Allow"}
        ],
        "Version": "2012-10-17",
    }
    assert diff.semantically_equal(raw, cosmetic)
    assert not diff.semantically_equal(raw, statement(Action="s3:PutObject"))
    assert not diff.semantically_equal(raw, statement(Action="s3:getobject"))
    assert diff.semantically_equal(None, None)
    assert not diff.semantically_equal(raw, None)
    assert not diff.semantically_equal(None, raw)
    assert (
        diff.document_diff(
            raw, cosmetic, before_label="current", after_label="proposed"
        )
        == []
    )


def test_canonical_yaml_is_block_style_sorted_and_keeps_long_lines() -> None:
    long_arn = "arn:aws:s3:::" + "b" * 200
    text = diff.canonical_yaml(statement(Resource=long_arn, Action="S3:Get"))
    assert text.splitlines() == [
        "Statement:",
        "- Action:",
        "  - s3:Get",
        "  Effect: Allow",
        "  Resource:",
        f"  - {long_arn}",
        "Version: '2012-10-17'",
    ]


def test_document_diff_renders_unified_semantic_changes_with_labels() -> None:
    before = statement(Action="s3:GetObject", Resource="*")
    after = statement(Action=["S3:GetObject", "s3:PutObject"], Resource="*")
    lines = diff.document_diff(
        before,
        after,
        before_label="current (v3, default)",
        after_label="proposed",
    )
    assert lines == [
        "--- current (v3, default)",
        "+++ proposed",
        "@@ -1,6 +1,7 @@",
        " Statement:",
        " - Action:",
        "   - s3:GetObject",
        "+  - s3:PutObject",
        "   Effect: Allow",
        "   Resource:",
        "   - '*'",
    ]
    narrow = diff.document_diff(
        before, after, before_label="a", after_label="b", context=0
    )
    assert narrow == ["--- a", "+++ b", "@@ -3,0 +4 @@", "+  - s3:PutObject"]


def test_document_diff_handles_absent_documents() -> None:
    document = statement(Action="s3:GetObject")
    created = diff.document_diff(
        None, document, before_label="absent", after_label="proposed"
    )
    assert created[:3] == ["--- absent", "+++ proposed", "@@ -0,0 +1,5 @@"]
    assert all(line.startswith("+") for line in created[3:])
    removed = diff.document_diff(
        document, None, before_label="current", after_label="absent"
    )
    assert all(line.startswith("-") for line in removed[3:])
    assert diff.document_diff(None, None, before_label="a", after_label="b") == []


def test_render_diff_colors_lines_and_strips_terminal_controls() -> None:
    lines = ["--- a", "+++ b", "@@ -1 +1 @@", " same", "-old", "+new\x1b[31m"]
    rendered = diff.render_diff(lines, indent="  ")
    assert rendered.plain.splitlines() == [
        "  --- a",
        "  +++ b",
        "  @@ -1 +1 @@",
        "   same",
        "  -old",
        "  +new",
    ]
    assert "\x1b" not in rendered.plain
    styles = [str(span.style) for span in rendered.spans]
    assert styles == ["bold", "bold", "cyan", "red", "green"]
    assert diff.diff_line_style(" context") == ""
    assert diff.render_diff([]).plain == ""


def test_render_diff_escapes_hidden_characters_visibly() -> None:
    before: dict[str, Any] = {
        "Statement": [{"Effect": "Deny", "Resource": "arn:aws:s3:::prod"}]
    }
    for hidden in ("\u200b", "\u202e"):
        after: dict[str, Any] = {
            "Statement": [{"Effect": "Deny", "Resource": f"arn:aws:s3:::prod{hidden}"}]
        }
        lines = diff.document_diff(before, after, before_label="a", after_label="b")
        rendered = diff.render_diff(lines).plain
        escape = f"\\u{ord(hidden):04x}"
        assert escape in rendered
        changed = [x for x in rendered.splitlines() if "arn:aws:s3:::prod" in x]
        assert len(changed) == 2
        assert changed[0][1:] != changed[1][1:]
        assert all(
            unicodedata.category(char) not in {"Cc", "Cf"}
            for char in rendered.replace("\n", "")
        )
    assert "é" in diff.render_diff(["+café"]).plain


def test_yaml_loader_keeps_unquoted_dates_as_exact_strings(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "Version: 2012-10-17\n"
        "Statement:\n"
        "  - Effect: Allow\n"
        "    Action: s3:GetObject\n"
        "    Resource: '*'\n"
        "    Condition:\n"
        "      DateLessThan:\n"
        "        aws:CurrentTime: 2030-01-01T00:00:00Z\n"
        "      DateGreaterThan:\n"
        "        aws:EpochTime: 2001-12-14 21:59:43.10 -5\n",
        encoding="utf-8",
    )
    loaded = load_policy_input(path)
    assert loaded.document["Version"] == "2012-10-17"
    condition = loaded.document["Statement"][0]["Condition"]  # type: ignore[index,call-overload]
    assert condition == {
        "DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"},
        "DateGreaterThan": {"aws:EpochTime": "2001-12-14 21:59:43.10 -5"},
    }
    session_policy = _policies.parse_policy_bytes(
        path.read_bytes(), kind="yaml", source=str(path)
    )
    assert session_policy["Version"] == "2012-10-17"
