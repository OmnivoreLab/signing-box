//! box-awsrules' inputs from the measured config and the release log: one place that
//! builds them, for the boot's settings check, `find_sealing_key` and box-rulebook's per-use key check.

use std::collections::BTreeSet;

use box_awsrules::bucket::LockDefault;
use box_awsrules::check::{Expectations, ReleaseView};
use box_freshness::follower::ReleaseLogFollower;

use crate::config::BoxConfig;

/// The image's expectations. `sealing_key_arn` is `find_sealing_key`'s answer, never configured. The mode A
/// rule-book key is the one that encrypts (the list's last entry); the full check reads the older ones too.
pub fn expectations(cfg: &BoxConfig, sealing_key_arn: &str) -> Expectations {
    let a = &cfg.aws;
    let lock = &a.signing_bucket_lock;
    Expectations {
        account: a.account_id.clone(),
        region: a.region.clone(),
        box_role_name: a
            .role_arn
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string(),
        box_role_arn: a.role_arn.clone(),
        sealing_key_arn: sealing_key_arn.to_string(),
        passphrase_key_arn: a.passphrase_key_arn.clone(),
        rulebook_key_arn: cfg
            .rulebook_mode_a_kms_arns
            .last()
            .cloned()
            .unwrap_or_default(),
        older_rulebook_key_arns: cfg
            .rulebook_mode_a_kms_arns
            .split_last()
            .map(|(_, older)| older.to_vec())
            .unwrap_or_default(),
        trust_anchor_arn: a.trust_anchor_arn.clone(),
        profile_arn: a.profile_arn.clone(),
        role_policy_name: a.role_policy_name.clone(),
        signing_bucket: a.signing_bucket.clone(),
        signing_bucket_lock: LockDefault {
            mode: lock.mode.clone(),
            days: lock.days,
            years: lock.years,
        },
        ops_bucket: a.release_log_bucket.clone(),
        key_admin_role_arn: a.key_admin_role_arn.clone(),
        door_role_name: a.door_role_name.clone(),
        door_role_arn: a.door_role_arn.clone(),
        door_role_policy_name: a.door_role_policy_name.clone(),
        door_vpc_id: a.door_vpc_id.clone(),
        door_vpce_ids: a.door_vpce_ids.clone(),
    }
}

/// The release log's view of box versions now: live (activated, not switched off) and switched off (activated, then
/// switched off). `None` while the log isn't fresh: the caller refuses.
pub fn release_view(log: &ReleaseLogFollower, own_pcr0: &str) -> Option<ReleaseView> {
    let live: BTreeSet<String> = log
        .pcr0_allow_list()?
        .entries
        .into_iter()
        .map(|e| e.pcr0)
        .collect();
    let activated: BTreeSet<String> = log
        .report()?
        .activations
        .into_iter()
        .map(|a| a.pcr0)
        .collect();
    Some(ReleaseView {
        own_pcr0: own_pcr0.to_string(),
        switched_off_pcr0s: activated.difference(&live).cloned().collect(),
        live_pcr0s: live,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expectations come from the config (never stored objects); the checked mode A key is the
    // list's last (encrypting) entry; the sealing key is the one found, not configured; the box role's name comes
    // from its ARN.
    #[test]
    fn expectations_come_from_the_config() {
        let c = crate::config::tests::sample_config();
        let e = expectations(&c, "arn:aws:kms:eu-central-1:111122223333:key/found");
        assert_eq!(
            e.sealing_key_arn,
            "arn:aws:kms:eu-central-1:111122223333:key/found"
        );
        assert_eq!(
            &e.rulebook_key_arn,
            c.rulebook_mode_a_kms_arns.last().unwrap()
        );
        // Every older mode A key is checked in the full check too: the list's other entries, oldest first.
        let n = c.rulebook_mode_a_kms_arns.len();
        assert!(n >= 2, "the sample lists an older key");
        assert_eq!(
            e.older_rulebook_key_arns,
            c.rulebook_mode_a_kms_arns[..n - 1]
        );
        assert_eq!(e.box_role_name, "pb-box");
        assert_eq!(e.role_policy_name, "pb-box");
        assert_eq!(e.ops_bucket, "pb-release-log");
        assert_eq!(e.signing_bucket_lock.mode, "COMPLIANCE");
        assert_eq!(e.door_vpce_ids, c.aws.door_vpce_ids);
    }
}
