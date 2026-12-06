# Security model

Hacksaws reduces credential blast radius; it cannot make readable credentials
secret from a process with equivalent filesystem access.

Credentials are resolved from flags, saved targets, and the AWS environment (see
[AWS credential resolution](configuration.md#aws-credential-resolution)), so the
guarantees are about which source may supply them:

- A selected profile is the only credential source. Ambient environment keys,
  web identity, container, and instance-metadata credentials can never silently
  replace it, unlike boto3 where `AWS_ACCESS_KEY_ID` beats `AWS_PROFILE`.
- Only when no profile is selected do read and IAM commands use the full
  provider chain, and they print the provider that supplied credentials.
- Login and write commands never use the ambient chain; an unselected profile is
  `default`, shown as `(fallback)`.
- `AWS_ENDPOINT_URL*` and configured endpoint URLs are always ignored, so
  credentials are not redirected to another service endpoint.
- Every command shows the profile and files it reads or will change, and
  restores the process environment afterward. Output never contains secrets.
- An active session stays bound to the files recorded at login, so a different
  `AWS_CONFIG_FILE` or `AWS_SHARED_CREDENTIALS_FILE` cannot make logout or
  re-login mix files.

For MFA login, persistent unauthenticated source credentials remain available.
They should permit only the MFA/bootstrap operations required by the workflow.
MFA-authenticated intermediate credentials are not backed up when a role or
policy boundary is used. Only the final boundary credentials are written to the
agent-facing destination.

Session policies are intersections, not grants: the assumed role must already
permit an action, and the session policy may only remove access. AWS enforces
both a plaintext session-policy limit and a separate packed binary limit.
Hacksaws detects and explains these failures but does not transform policy
semantics.

Remote mutations verify caller identity and expected account before planning.
Hacksaws tags created/adopted resources, uses immutable AWS resource IDs in
recovery checks, detects drift before mutation, and refuses destructive action
when ownership cannot be proven.

Managed-policy plans (create, update, edit, rollback, and `create --replace`)
and role plans that change a trust or inline policy document (`trust set`/
`edit`, `inline-policy put`/`edit`, `update --trust-policy`, `create`) show a
semantic diff of the document so the reviewer approves the exact permission or
trust change, in both the human plan and the JSON/`--dry-run` envelope. Policy
documents describe permissions rather than secrets, but treat plan output with
the same care as the policy file itself. Trust-policy diffs include `Condition`
values such as `sts:ExternalId`, so review and share plan output accordingly.
Tag values remain non-reversible summaries, plan diffs are never written to
command history, and recovery journals keep only the credential-free state
needed to resume or compensate.

Logout never preserves intermediate authenticated credentials. It edits only the
managed profile section using fingerprints and leaves unrelated file data
untouched.

Standalone role assumption follows the same contract. The assumed credentials
are obtained before the local transaction begins; then the destination is
installed and the managed source is removed unless `--keep-source` was explicit.
In-place `--self` retains only the pre-login backup required by logout, not a
second copy of the broader authenticated session. Preview and JSON surfaces omit
credential values, backups, and policy documents.

An assumption confirmation is bound to one immutable prepared plan. Hacksaws
does not re-resolve a target, boundary, role, policy, duration, or endpoint
after approval, and it aborts if source, destination, cache, or configuration
state changes before the credential transaction begins.
