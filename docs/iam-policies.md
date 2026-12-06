# IAM policies

Remote commands live under `hacksaws iam policy` (`remote` is an alias).

```shell
hacksaws iam policy create agent.yaml AgentRead --profile admin --dry-run
hacksaws iam policy list --profile admin
hacksaws iam policy list "*Agent*" --custom --profile admin
hacksaws iam policy get AgentRead --profile admin
hacksaws iam policy export AgentRead agent.yaml --metadata nested --profile admin
hacksaws iam policy update AgentRead agent.yaml --profile admin
hacksaws iam policy versions AgentRead --profile admin
hacksaws iam policy delete AgentRead --profile admin
```

`list` shows Hacksaws-owned customer-managed policies by default. Ownership is
read from each customer-managed policy's live tags (current or legacy Hacksaws
ownership; partial or conflicting tags are not owned), so adopted policies
outside the configured IAM path are listed too. Widen the view with one of the
mutually exclusive scope flags:

| Flag       | Lists                                         |
| ---------- | --------------------------------------------- |
| (none)     | Hacksaws-owned customer-managed policies      |
| `--custom` | every customer-managed policy, owned or not   |
| `--aws`    | AWS-managed policies                          |
| `--all`    | every AWS-managed and customer-managed policy |

The default text view ends with a hint naming those flags; JSON reports the view
as `managedOnly`.

References accept names or ARNs. Create checks AWS first: identical state is
`NO CHANGE`; different state is `CONFLICT`. Prefer `update`; use `--replace`
only for a deliberate create-style replacement preview.

Policy files accept JSON, YAML, and TOML. Export metadata modes are:

- `nested`: top-level `metadata` and `policy` keys in one file.
- `sidecar`: bare policy plus a separate metadata file.
- `none`: bare IAM policy document.

Create accepts `NAME FILE` or `FILE NAME`; omit the name to derive it from the
filename. `--name NAME --file FILE` is the explicit form. Update accepts
`POLICY FILE` in either unambiguous order and provides `--policy` / `--file` for
the explicit form. Path syntax, a supported extension, or an existing local file
identifies the file; ambiguous input fails before AWS access.

All mutations accept `--dry-run`. AWS Access Analyzer validation is used unless
`--local-validation-only` is explicit.

Every create, update, edit, rollback, and `create --replace` plan shows a
semantic unified diff of the policy document as canonical YAML, labelled for
example `--- current (v3, default)` and `+++ proposed` (`+++ target (v1)` for a
rollback; `--- absent` for a create). Additions are green and removals red when
color is enabled.

```text
Document diff:
  --- current (v1, default)
  +++ proposed
  @@ -1,5 +1,6 @@
   Statement:
   - Action:
  +  - logs:FilterLogEvents
     - logs:GetLogEvents
     Effect: Allow
     Resource:
```

Before diffing or comparing, documents are normalized the way IAM evaluates
them: keys are sorted; `Action`, `NotAction`, `Resource`, and `NotResource`
become sorted, de-duplicated lists, with the action service prefix lowercased
(`S3:GetObject` equals `s3:GetObject`); mapping `Principal`/`NotPrincipal`
values become sorted, de-duplicated lists; a single `Statement` object is a
one-statement list. Statement order and `Condition` values are kept exactly as
written, and YAML comments are irrelevant. A file that differs only cosmetically
from the live default version is a `NO CHANGE` plan noting that cosmetic
differences were ignored, and nothing is published. When a real change is
published, the document is sent as written.

YAML input never converts unquoted dates: `Version: 2012-10-17` and Condition
timestamps load as the exact strings written.

`create --replace` never adopts an unowned name collision. Use `adopt` as a
separate reviewed mutation. Adoption reconciles the protected Hacksaws ownership
tags while preserving the policy document and unrelated tags; `release` removes
only protected ownership tags. Legacy partial ownership is never silently
inferred—run `adopt --dry-run` to review its exact tag repair.

Local reusable documents use `hacksaws policy add|get|list|update|remove|rename`
and are stored as YAML under `~/.hacksaws/stored_session_policies`.
