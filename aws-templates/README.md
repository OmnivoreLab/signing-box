# AWS templates (FORMATS §43.1)

Policy templates the box compares its live AWS settings against (box-awsrules) and that
caphub-aws-infra deploys, rendered from these same files with no tool-added statements.
They are build inputs of the box image, so PCR0 covers them; changing one is a box release.

Placeholders (string values only, substituted after JSON parsing):
`{account}`, `{region}`, `{box_role_arn}`, `{pcr0s}` (list), `{tenant}`, `{anchor_arns}` (list),
`{signing_bucket}`, `{ops_bucket}`, `{key_admin_role_arn}` (FORMATS §50).

| File | Deployed as |
| --- | --- |
| `sealing-key.policy.json` | key policy of the per-version sealing key (§26.4, §50): `{pcr0s}` = exactly this version, one key per version |
| `passphrase-key.policy.json` | key policy of the passphrase key (§42.1); `{pcr0s}` = activated versions |
| `rulebook-key.policy.json` | key policy of each mode A rule-book key (§15.1) |
| `exchange-key.policy.json` | key policy of each exchange key (§15.3) |
| `box-role.trust.json` | trust policy of the box role (§43.4) |
| `box-role.permissions.json` | the box role's single inline policy (§15.4, §43.7) |

Status (FORMATS §50): exchange-key and passphrase-key templates CONFIRMED by keys-intake
(110449b); rule-book-key template CONFIRMED by box-rulebook (110449b). All remain subject to
caphub-aws-infra deploying them unchanged. Originally drafted by box-awsrules for the owners of the
crates whose AWS calls the box role permits (box-rulebook, keys-intake, box-ex-*, box-records).
