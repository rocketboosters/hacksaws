# Configuration

Hacksaws stores first-class configuration in `~/.hacksaws/config.json`. Accounts
scope boundaries, naming rules, validation, check/fix, and remote IAM
operations. Targets save login source/destination choices; boundaries save role,
policy, external ID, and duration choices.

```shell
hacksaws account add prod 123456789012 --profile admin
hacksaws account list
hacksaws account rename prod production
hacksaws boundary add logs AgentSession --account prod --policy LogsRead
hacksaws target add debug --source-account prod --source-profile admin
hacksaws target add debug-copy --from-session debug
hacksaws target update debug --region oregon
hacksaws config set aws.region us-east-2
hacksaws config show --account prod
hacksaws config explain debug
hacksaws config check --account prod --profile admin --remote
hacksaws config fix --account prod --profile admin --remote
hacksaws config fix --account prod --target prod-admin --remote --probe
```

Both `check` and `fix` accept `--profile`, `--location`, `--directory`, or a
saved `--target` to select account credentials. `--no-verify` skips individual
resource verification where supported. `--probe` implies remote checking and
performs a deny-all AssumeRole probe before offering interactive repairs.

`config option list` teaches every supported setting with a short description.
Naming rules have global account defaults and policy/role overrides for prefix,
suffix, case, path, and enforcement.

Region preferences are also first-class settings. Values supplied through the
CLI may be canonical names or aliases; the configuration always stores the
canonical region. Global custom aliases are input-only and portable across
accounts:

```shell
hacksaws region alias add pacific us-west-2 --description "Primary west region"
hacksaws account update prod --region pacific
hacksaws target update debug --region oregon
hacksaws config get aws.region
hacksaws config reset targets.debug.region
```

The schema-one region fields are `aws.region`, `aws.region_aliases`, optional
`accounts.NAME.region`, and optional `targets.NAME.region`. `config export`
includes them, and `config import`, `check`, and `fix` validate canonical
storage, alias collisions, and account partition compatibility. See
[Regions and aliases](regions.md) for precedence and discovery commands.

Local history settings are first-class options as well:

```shell
hacksaws config get history.enabled
hacksaws config set history.enabled false
hacksaws config set history.max_age 7776000
hacksaws config set history.max_entries 10000
hacksaws config set history.max_bytes 52428800
```

The limits use seconds, entries, and bytes. See
[Local command history](history.md) for the redaction and retention contract.

## AWS credential resolution

Every command resolves its profile, config file, credentials file, and region
through one shared resolver, each field independently, in this order. The first
source that supplies a field wins:

| Field            | 1. CLI flag                         | 2. Saved target                            | 3. Environment                            | 4. Default                       |
| ---------------- | ----------------------------------- | ------------------------------------------ | ----------------------------------------- | -------------------------------- |
| Profile          | `--profile` (or positional profile) | target source profile                      | `AWS_PROFILE`, then `AWS_DEFAULT_PROFILE` | none (see below)                 |
| Config file      | `--directory/-d`, `--location/-n`   | target folder or recorded config file      | `AWS_CONFIG_FILE`                         | `~/.aws/config`                  |
| Credentials file | `--directory/-d`, `--location/-n`   | target folder or recorded credentials file | `AWS_SHARED_CREDENTIALS_FILE`             | `~/.aws/credentials`             |
| Region           | `--region`                          | saved region preferences                   | `AWS_REGION`, then `AWS_DEFAULT_REGION`   | profile region, then AWS default |

The config and credentials paths are independent, so they may live in different
folders. A saved target is a complete credential source: `--target` cannot be
combined with `--profile`, `--location`, `--directory`, or `-n/--name`
(`--account` may still accompany it as an assertion). Region precedence is
unchanged; see [Regions and aliases](regions.md). Blank values are unset.

Credential commands (`iam`, `config check/fix --remote`, `account add`, and
inventory) behave in one of two modes:

- **Profile selected** (by flag, target, or environment): only that profile
  supplies credentials. Ambient `AWS_ACCESS_KEY_ID`, web-identity, container,
  and instance-metadata credentials never override it. This deliberately differs
  from boto3, where environment keys beat `AWS_PROFILE`.
- **No profile selected anywhere**: boto3's full provider chain runs against the
  resolved files (environment keys, `[default]`, web identity, SSO, container,
  instance metadata) and Hacksaws reports which provider supplied the keys.

Login and write commands (`mfa`, `pk`/`web`, `assume`, `logout`, and
`profile region get|set|clear`) use the same precedence but never the ambient
chain. With nothing selected they use profile `default`, labelled `(fallback)`,
and print the profile and files they will change before writing. A selected
profile that does not exist fails with an error naming the profile, where it was
selected, and the files searched. `AWS_ENDPOINT_URL*` and configured endpoint
URLs are always ignored, and the process environment is restored after every
command.

Text output for IAM commands, and the prompt before any confirmation, begins
with a `Credentials:` block showing the profile or provider, files, and region
with their sources (for example `(from AWS_PROFILE)`). JSON output carries the
same secret-free data; see [Automation and JSON](automation-and-json.md).

## AWS environment values

Hacksaws treats an unset, empty, or whitespace-only value for any `AWS_*`
environment variable as absent. Literal nonblank values are preserved exactly;
for example, `null` and `none` remain profile names or paths rather than special
sentinels. This normalization does not rewrite the parent shell environment.

Static region and service metadata is loaded independently of AWS credentials,
while a nonblank `AWS_DATA_PATH` continues to extend Botocore's metadata search
path. Region selection keeps its documented precedence: `AWS_REGION` precedes
`AWS_DEFAULT_REGION`, and blank values at either layer are skipped.

`config export` creates a portable zip excluding temporary caches.
`config import` validates the complete archive before replacing state.

Login, browser login, and role assumption can create this graph automatically
with `--save=NAME`. Account identity is anchored to the verified AWS partition
and 12-digit account ID; friendly names are discovery metadata, not identity.
See [Saving login workflows](saved-targets.md) for discovery precedence,
cross-account behavior, create-only collision rules, and session recovery.
