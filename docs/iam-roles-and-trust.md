# IAM roles and trust

Create an agent role whose default trust principal is the selected caller:

```shell
hacksaws iam role create AgentSession --trust-caller --profile admin --dry-run
hacksaws iam role create AgentSession --trust-caller --profile admin --yes
```

The caller needs both sides of authorization:

- The role trust policy allows that caller principal to use `sts:AssumeRole`.
- An identity policy on the caller allows `sts:AssumeRole` on that role ARN.

Inspect and modify trust explicitly:

```shell
hacksaws iam role trust get AgentSession --profile admin
hacksaws iam role trust edit AgentSession --profile admin
hacksaws iam role trust add user AgentSession alice --profile admin
hacksaws iam role trust remove user AgentSession alice --profile admin
hacksaws iam role trust grant group AgentSession Developers --profile admin
hacksaws iam role trust add group-members Developers alice bob --profile admin
```

IAM groups are not valid trust principals. `trust grant group` manages an
identity policy on the group. `trust add group-members` resolves current group
members and writes individual user principals; later membership changes do not
automatically change that trust policy. Names and ARNs are interchangeable where
AWS permits resolution.

Role commands also support get/list/update/delete, tag CRUD, managed-policy
attach/detach, and inline-policy list/get/export/put/edit/delete. Use
`--dry-run` on every mutation.

`iam role list` shows every Hacksaws-owned role by default, wherever its IAM
path is, so adopted roles outside `/hacksaws/` are included. Ownership uses the
same tag classification as adopt and release: current or legacy ownership tags
count, while partial or conflicting `hacksaws:` tags do not. Owned roles whose
trust policy does not name the caller stay visible and are flagged `D` instead
of being hidden:

```shell
hacksaws iam role list --profile admin
hacksaws iam role list --all --wide --profile admin
```

| Flag | Meaning                                             |
| ---- | --------------------------------------------------- |
| `O`  | Hacksaws-owned                                      |
| `A`  | potentially assumable                               |
| `?`  | assumability indeterminate (conditions, SCPs, etc.) |
| `D`  | caller not trusted (cannot assume)                  |
| `S`  | service-linked                                      |

`ListRoles` does not return tags, so the default view reads one `GetRole` per
pattern-matching role to verify ownership and fetches attachments, inline
policies, and instance profiles only for the roles it lists. Pass patterns to
narrow the scan. `--all` lists every role, `--custom` lists customer roles
Hacksaws does not own, and `--service` lists service-linked roles. The default
text view ends with
`Showing hacksaws-managed roles. Use --all to include everything.`; JSON reports
the view as `managedOnly`.

Local document leaves accept ergonomic order-independent input:

```shell
hacksaws iam role inline-policy put Agent LocalRead ./read.yaml
hacksaws iam role inline-policy put Agent ./read.yaml LocalRead
hacksaws iam role inline-policy put Agent --policy-name LocalRead --file ./read.yaml
hacksaws iam role trust set Agent ./trust.yaml
hacksaws iam role trust set ./trust.yaml Agent
hacksaws iam role trust set --role Agent --file ./trust.yaml
```

Path syntax, a supported extension, or an existing file identifies the file.
Ambiguous inputs fail before AWS access with the explicit flags to use.

Create/replace never adopts an unowned same-name role. `adopt` is the explicit
ownership transition and reconciles protected ownership tags while preserving
trust, permissions, and unrelated tags; `release` removes only those protected
tags. A legacy safely-owned role can be upgraded by reviewing `adopt --dry-run`.

Every mutation preview shows credential-free identity/ownership, exact scalar
before→after changes, ordered AWS actions, dependencies, warnings, and required
confirmation. Results report the applied actions, ARN/ID, console link, and
recovery journal. Tag values are represented only by non-reversible summaries.
Ordinary mutations require exact `yes`; role deletion requires the exact role
name. `--yes` is the explicit noninteractive form.

Plans that change a policy document — `trust set`/`edit` (and the trust
`add`/`remove` forms built on them), `inline-policy put`/`edit`,
`attach --inline`, `update --trust-policy`, and `create` — show a semantic
unified diff of that document as canonical YAML under `Document changes`, with
additions green and removals red when color is enabled. Existing documents are
labelled `--- current`, new inline policies and new roles `--- absent`, and the
requested document `+++ proposed`:

```text
Document changes
  Trust policy diff:
    --- current
    +++ proposed
    @@ -5,4 +5,10 @@
       Principal:
         AWS:
         - arn:aws:iam::123456789012:user/scott
    +- Action:
    +  - sts:AssumeRole
    +  Effect: Allow
    +  Principal:
    +    AWS:
    +    - arn:aws:iam::123456789012:role/Other
     Version: '2012-10-17'
```

Documents are compared with the same IAM-semantic normalization as managed
policies (see [iam-policies.md](iam-policies.md)), including treating a single
`Statement` object as a one-statement list. A trust or inline-policy document
that differs only cosmetically from the live one is a `NO-CHANGE` plan noting
`Trust policy diff: none (cosmetic differences ignored)` (or
`Inline policy NAME diff: ...`), and no AWS mutation is made; in
`update --trust-policy` the cosmetic trust rewrite is dropped while other field
changes still apply. When a real change is applied, the document is sent as
written. Drift checks and recovery journals keep hashing the exact raw
documents.

Trust-policy diffs include `Condition` values such as `sts:ExternalId`, so
review and share plan output accordingly.

The complete role command families are:

```text
hacksaws iam role create|get|list|update|delete ...
hacksaws iam role attach|detach ROLE POLICY ...
hacksaws iam role adopt|release ROLE ...
hacksaws iam role tag list|set|remove ROLE ...
hacksaws iam role inline-policy list|get|export|put|edit|delete ROLE ...
hacksaws iam role trust get|set|edit|export|check ROLE ...
hacksaws iam role trust add|remove user|role|account|principal ROLE PRINCIPAL ...
hacksaws iam role trust add|remove|sync group-members GROUP [MEMBER]... ...
hacksaws iam role trust grant|revoke group ROLE GROUP ...
```

Run `hacksaws iam role COMMAND --help` at the terminal leaf for input, selector,
output, and safety details. `adopt` places an existing role under Hacksaws
ownership; `release` removes that ownership without deleting the role.
