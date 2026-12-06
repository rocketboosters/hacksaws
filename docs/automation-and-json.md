# Automation and JSON

Place `--json` anywhere before the literal `--` to receive one versioned result
envelope on stdout or stderr. Prompts are disabled in JSON mode. Mutations that
would prompt require explicit `--yes`; create collisions additionally require
`--replace` where supported.

Progress is suppressed in JSON mode, even when `--progress` is present, so the
selected stream still contains exactly one envelope. Human progress uses stderr
and never contaminates a final table written to stdout. Inventory summary JSON
uses `detailsComplete: false` and omits dependency fields unless `--details` was
explicitly requested; progress timing and transient counts are never part of the
stable envelope. `scope` is `canonical` or `all-account`;
`inventoryComplete: false` means one or more candidates were omitted and the
`warnings` array explains why. Explicit `--created`, `--adopted`, or `--legacy`
filters still narrow an `--all` (alias `--all-account`) inventory;
`detailsComplete` reports whether dependency-detail inclusion was requested, not
whether warnings occurred.

`iam list`, `iam role list`, and `iam policy list` default to Hacksaws-managed
resources and report that view with a boolean `managedOnly` field: `true` for
the default view and `false` when `--all` (or, for roles, `--custom` or
`--service`; for policies, `--custom` or `--aws`) widens it. Ownership is the
shared live-tag classification (current or legacy; unsafe tag sets are not
owned) at any IAM path, so adopted resources outside `/hacksaws/` appear in the
default view. For `iam list`, `scope` keeps its existing values: `canonical` now
means the managed view (discovery is account-wide) and `all-account` means
`--all`. Policy-list `scope` remains the IAM `Local`, `AWS`, or `All` value that
was queried. The text-only footer hint that names `--all` never appears in JSON.

```shell
hacksaws --json iam policy create agent.yaml --profile admin --dry-run
hacksaws iam list --profile admin --json
hacksaws cleanup --all --profile admin --dry-run --json
hacksaws assume admin --role AgentSession --to default:agent --yes --json
```

Results from commands that use AWS credentials include a secret-free
`credentials` object describing where they came from (see
[AWS credential resolution](configuration.md#aws-credential-resolution)):

- `profile` and `profile_source`: the selected profile, or `null` when the
  provider chain was used. Sources are `--profile`, `argument`, `target`,
  `AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, `fallback`, or `none`.
- `config_file`, `config_file_source`, `credentials_file`, and
  `credentials_file_source`: absolute paths and their sources (`--directory`,
  `--location`, `--name`, `target`, `AWS_CONFIG_FILE`,
  `AWS_SHARED_CREDENTIALS_FILE`, `session`, or `default`).
- `target`, `provider` (the botocore provider that supplied keys), `region`, and
  `region_source`.

Login and write results also describe the source side as `sourceCredentials`. An
active-session file mismatch is reported in `warnings`.

Global color controls are `--color auto|always|never` and `--no-color`.
Automation should inspect both numeric exit codes and symbolic result codes or
classifications. Cleanup plan JSON uses `planned`, `no-matches`, or `blocked`.
Executed cleanup results use `cleaned`, `partial`, `blocked`, or
`recovery-required`; the outer result code additionally distinguishes a safety
refusal. See [cleanup.md](cleanup.md).

Managed-policy plans carry `plan.changes.document` with `before`/`after`
summaries (SHA-256, size, statement counts), `changed`, `diff`, and
`cosmeticDifferencesIgnored`. `diff` is a list of plain (uncolored) unified-diff
lines over the semantic, canonical-YAML form of the document, starting with the
`---`/`+++` labels; it is empty when the documents are semantically equal and
for delete or ownership-only plans. A `noop` plan with
`cosmeticDifferencesIgnored: true` means the input differed only in ways IAM
ignores. See [iam-policies.md](iam-policies.md).

Role mutation plans (`plan` in role results and `--dry-run` envelopes) carry
`plan.documents`, a list with one entry per reviewed policy document: `document`
(for example `trust policy` or `inline policy Read`), `changed`, `diff`, and
`cosmeticDifferencesIgnored`. `diff` has the same plain unified-diff line shape
as managed policies, labelled `--- current` or `--- absent` and `+++ proposed`.
The list is empty for plans that change no document. A `no-change`
classification with `cosmeticDifferencesIgnored: true` means the trust or inline
document differed only in ways IAM ignores and nothing was sent to AWS. See
[iam-roles-and-trust.md](iam-roles-and-trust.md).

Dry runs on normal remote mutations perform remote reads and validation but
create no journal and make no AWS or local mutation. They can therefore fail
when credentials, account assertions, references, validation, or dependencies
are invalid. Recovery `continue` and `rollback` resume an existing journal and
do not offer dry-run mode.

`hacksaws assume` always performs a secret-free preflight. JSON and other
noninteractive invocations require `--yes` before `AssumeRole` or local
mutation; the envelope contains endpoint, identity, role, account, partition,
and lifecycle metadata but never credentials, backups, or policy documents.
