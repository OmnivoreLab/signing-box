//! The PCR0 allow-list (FORMATS §31): the box versions the release log has activated and not switched off.
//!
//! The file is written by `caphub verify release --pcr0-allow-out` on PB's host (atomic rename), exactly as for
//! pb-ledger. This module re-reads it whenever its modification time changes, so an off switch takes effect on the
//! next connection (§33.2) without a restart. A file that fails to parse is refused and the previous list stays.

use pb_formats::releaselog::{
    parse_pcr0_allow_list_v2, Pcr0AllowListError, Pcr0AllowListV2, PCR0_ALLOW_LIST_V2,
};
use pb_formats::Hash32;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

pub const MAX_ALLOW_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowError {
    Read(String),
    Parse(String),
    NotCanonical,
    /// The file's `v` is not 2 (a v1 list names no attestation root).
    UnsupportedVersion(u64),
    /// The list was written for another attestation root than the one this build accepts.
    WrongAttestationRoot {
        list: Hash32,
        build: Hash32,
    },
    /// A PCR0 that is not 96 lowercase hex, or all zeros, or entries not strictly sorted.
    Entries,
}

impl std::fmt::Display for AllowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(e) => write!(f, "cannot read the file: {e}"),
            Self::Parse(e) => write!(f, "not a valid list: {e}"),
            Self::NotCanonical => f.write_str("the bytes are not canonical"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "the list is v {v}; only v {PCR0_ALLOW_LIST_V2} (bound to an attestation root) is accepted"
            ),
            Self::WrongAttestationRoot { list, build } => write!(
                f,
                "the list is for attestation root {}, but this build accepts only {}",
                list.0, build.0
            ),
            Self::Entries => f.write_str("malformed, all-zero or unsorted PCR0 entries"),
        }
    }
}

/// Only the version, read first so that a v1 file is named as such instead of as a missing field.
#[derive(serde::Deserialize)]
struct Version {
    v: u64,
}

/// Parse and check one allow-list file's bytes. Only v 2 is accepted, and only a list bound to `root`, the
/// attestation root this build accepts.
pub fn parse(bytes: &[u8], root: &Hash32) -> Result<Pcr0AllowListV2, AllowError> {
    if bytes.len() > MAX_ALLOW_BYTES {
        return Err(AllowError::Parse("file too large".into()));
    }
    let version: Version =
        serde_json::from_slice(bytes).map_err(|e| AllowError::Parse(e.to_string()))?;
    if version.v != u64::from(PCR0_ALLOW_LIST_V2) {
        return Err(AllowError::UnsupportedVersion(version.v));
    }
    let list = parse_pcr0_allow_list_v2(bytes).map_err(|e| match e {
        Pcr0AllowListError::NotCanonical => AllowError::NotCanonical,
        Pcr0AllowListError::BadPcr0(_) | Pcr0AllowListError::Unsorted => AllowError::Entries,
        other => AllowError::Parse(other.to_string()),
    })?;
    // The debug-mode PCR0 is never a released box.
    if list
        .entries
        .iter()
        .any(|e| e.pcr0.bytes().all(|c| c == b'0'))
    {
        return Err(AllowError::Entries);
    }
    if list.attestation_root_sha256 != *root {
        return Err(AllowError::WrongAttestationRoot {
            list: list.attestation_root_sha256,
            build: root.clone(),
        });
    }
    Ok(list)
}

struct Loaded {
    mtime: Option<SystemTime>,
    list: Pcr0AllowListV2,
}

/// The allow-list file, re-read when it changes.
pub struct AllowFile {
    path: PathBuf,
    /// The attestation root this build accepts; a list bound to any other root is refused.
    root: Hash32,
    current: RwLock<Option<Loaded>>,
    /// The last refresh error alarmed on, so a persisting fault alarms once, not on every connection.
    last_error: std::sync::Mutex<Option<AllowError>>,
}

impl AllowFile {
    /// Load once; a missing or bad file at start is an error (the sidecar does not start without a list).
    pub fn open(path: &Path, root: &Hash32) -> Result<Self, AllowError> {
        let f = AllowFile {
            path: path.to_owned(),
            root: root.clone(),
            current: RwLock::new(None),
            last_error: std::sync::Mutex::new(None),
        };
        f.refresh()?;
        if f.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
        {
            return Err(AllowError::Read("no list loaded".into()));
        }
        Ok(f)
    }

    /// Re-read if the file's modification time changed. On error the previous list stays in force and the error
    /// is returned so the caller can alarm.
    pub fn refresh(&self) -> Result<(), AllowError> {
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .map_err(|e| AllowError::Read(e.to_string()))?;
        {
            let cur = self.current.read().unwrap_or_else(|p| p.into_inner());
            if cur.as_ref().is_some_and(|c| c.mtime == Some(mtime)) {
                return Ok(());
            }
        }
        let bytes = std::fs::read(&self.path).map_err(|e| AllowError::Read(e.to_string()))?;
        let list = parse(&bytes, &self.root)?;
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = Some(Loaded {
            mtime: Some(mtime),
            list,
        });
        Ok(())
    }

    /// [`Self::refresh`], with an alarm on stderr when it fails (once per distinct error). The previous list stays
    /// in force: a stale list is alarmed, never silently used (FORMATS §31.3).
    pub fn refresh_or_alarm(&self) {
        let r = self.refresh();
        let mut last = self.last_error.lock().unwrap_or_else(|p| p.into_inner());
        match r {
            Ok(()) => *last = None,
            Err(e) => {
                if last.as_ref() != Some(&e) {
                    eprintln!("pb-box-client: ALARM PCR0 allow-list refresh failed, previous list kept: {e}");
                }
                *last = Some(e);
            }
        }
    }

    /// Seconds since the list in force was written (its file's modification time), for health output.
    pub fn age_secs(&self) -> Option<u64> {
        let cur = self.current.read().unwrap_or_else(|p| p.into_inner());
        let m = cur.as_ref()?.mtime?;
        SystemTime::now()
            .duration_since(m)
            .ok()
            .map(|d| d.as_secs())
    }

    /// Whether `pcr0` (96 lowercase hex) is currently allowed.
    pub fn allows(&self, pcr0: &str) -> bool {
        let cur = self.current.read().unwrap_or_else(|p| p.into_inner());
        cur.as_ref()
            .is_some_and(|c| c.list.entries.iter().any(|e| e.pcr0 == pcr0))
    }

    /// `log_seq` of the list in force (for health output).
    pub fn log_seq(&self) -> Option<u64> {
        let cur = self.current.read().unwrap_or_else(|p| p.into_inner());
        cur.as_ref().map(|c| c.list.log_seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::canonical::canonical_bytes;
    use pb_formats::releaselog::{Pcr0AllowList, Pcr0Allowed};

    fn root() -> Hash32 {
        Hash32::of(b"the accepted root")
    }

    fn parse(bytes: &[u8]) -> Result<Pcr0AllowListV2, AllowError> {
        super::parse(bytes, &root())
    }

    fn list(pcrs: &[&str]) -> Vec<u8> {
        let l = Pcr0AllowListV2 {
            v: 2,
            log_id: Hash32::of(b"l"),
            log_seq: 3,
            log_head_hash: Hash32::of(b"h"),
            attestation_root_sha256: root(),
            entries: pcrs
                .iter()
                .map(|p| Pcr0Allowed {
                    pcr0: p.to_string(),
                    activation_seq: 2,
                })
                .collect(),
        };
        canonical_bytes(&l).unwrap()
    }

    // FORMATS §31.2: canonical, sorted, 96 lowercase hex, never the all-zero (debug) PCR0.
    #[test]
    fn allow_list_rules() {
        let a = "a".repeat(96);
        let b = "b".repeat(96);
        assert!(parse(&list(&[&a, &b])).is_ok());
        assert_eq!(parse(&list(&[&b, &a])), Err(AllowError::Entries));
        assert_eq!(parse(&list(&[&a, &a])), Err(AllowError::Entries));
        assert_eq!(parse(&list(&[&"0".repeat(96)])), Err(AllowError::Entries));
        assert_eq!(parse(&list(&[&"A".repeat(96)])), Err(AllowError::Entries));
        assert_eq!(parse(&list(&[&"a".repeat(95)])), Err(AllowError::Entries));
        let mut pretty = list(&[&a]);
        pretty.push(b'\n');
        assert!(parse(&pretty).is_err());
    }

    // A v1 list names no attestation root: refused, and the error names the version.
    #[test]
    fn v1_list_is_refused() {
        let v1 = canonical_bytes(&Pcr0AllowList {
            v: 1,
            log_id: Hash32::of(b"l"),
            log_seq: 3,
            log_head_hash: Hash32::of(b"h"),
            entries: vec![Pcr0Allowed {
                pcr0: "a".repeat(96),
                activation_seq: 2,
            }],
        })
        .unwrap();
        let e = parse(&v1).unwrap_err();
        assert_eq!(e, AllowError::UnsupportedVersion(1));
        assert!(e.to_string().contains("the list is v 1; only v 2"), "{e}");
    }

    // A list bound to another root is refused, naming both roots.
    #[test]
    fn list_for_another_attestation_root_is_refused() {
        let other = Hash32::of(b"another root");
        let e = super::parse(&list(&[&"a".repeat(96)]), &other).unwrap_err();
        assert_eq!(
            e,
            AllowError::WrongAttestationRoot {
                list: root(),
                build: other.clone()
            }
        );
        let text = e.to_string();
        assert!(
            text.contains(&root().0) && text.contains(&other.0),
            "{text}"
        );
    }

    // v 2 without the root, with a malformed one, or with an unknown field: refused.
    #[test]
    fn v2_list_needs_a_well_formed_root() {
        let good = String::from_utf8(list(&[&"a".repeat(96)])).unwrap();
        let field = format!("\"attestation_root_sha256\":\"{}\",", root().0);
        assert!(good.contains(&field), "{good}");
        let missing = parse(good.replace(&field, "").as_bytes()).unwrap_err();
        assert!(
            matches!(&missing, AllowError::Parse(m) if m.contains("attestation_root_sha256")),
            "{missing}"
        );
        let upper = good.replace(&root().0, &root().0.to_uppercase());
        assert!(matches!(parse(upper.as_bytes()), Err(AllowError::Parse(_))));
        let extra = good.replacen('{', "{\"a\":1,", 1);
        assert!(matches!(parse(extra.as_bytes()), Err(AllowError::Parse(_))));
    }
}
