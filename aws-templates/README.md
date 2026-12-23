# AWS templates

Policy templates the box compares its live AWS settings against (box-awsrules) and that
infra deploys, rendered from these same files with no tool-added statements.
They are build inputs of the box image, so PCR0 covers them; changing one is a box release.

Placeholders (string values only, substituted after JSON parsing):
`{account}`, `{region}`, `{box_role_arn}`, `{pcr0s}` (list), `{tenant}`, `{anchor_arns}` (list),
`{signing_bucket}`, `{ops_bucket}`, `{key_admin_role_arn}`.

| File | Deployed as |
| --- | --- |
| `sealing-key.policy.json` | key policy of the per-version sealing key: `{pcr0s}` = exactly this version, one key per version |
| `passphrase-key.policy.json` | key policy of the passphrase key; `{pcr0s}` = activated versions |
| `rulebook-key.policy.json` | key policy of each mode A rule-book key |
| `exchange-key.policy.json` | key policy of each exchange key |
| `box-role.trust.json` | trust policy of the box role |
| `box-role.permissions.json` | the box role's single inline policy |

Status: exchange-key and passphrase-key templates CONFIRMED by keys-intake
(110449b); rule-book-key template CONFIRMED by box-rulebook (110449b). All remain subject to
infra deploying them unchanged. Originally drafted by box-awsrules for the owners of the
crates whose AWS calls the box role permits (box-rulebook, keys-intake, box-ex-*, box-records).
