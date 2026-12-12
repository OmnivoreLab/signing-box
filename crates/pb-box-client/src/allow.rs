//! The PCR0 allow-list (FORMATS §31): the box versions the release log has activated and not switched off.
//!
//! The file is written by `caphub verify release --pcr0-allow-out` on PB's host (atomic rename), exactly as for
//! pb-ledger. This module re-reads it whenever its modification time changes, so an off switch takes effect on the
//! next connection (§33.2) without a restart. A file that fails to parse is refused and the previous list stays.

use pb_formats::canonical::{canonical_bytes, from_slice_checked};
use pb_formats::releaselog::Pcr0AllowList;
use pb_formats::FORMAT_VERSION;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

pub const MAX_ALLOW_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowError {
    Read(String),
    Parse(String),
    NotCanonical,
    UnsupportedVersion,
    /// A PCR0 that is not 96 lowercase hex, or all zeros, or entries not strictly sorted.
    Entries,
}

/// Parse and check one allow-list file's bytes.
pub fn parse(bytes: &[u8]) -> Result<Pcr0AllowList, AllowError> {
    if bytes.len() > MAX_ALLOW_BYTES {
        return Err(AllowError::Parse("file too large".into()));
    }
    let list: Pcr0AllowList =
        from_slice_checked(bytes).map_err(|e| AllowError::Parse(format!("{e:?}")))?;
    if list.v != FORMAT_VERSION {
        return Err(AllowError::UnsupportedVersion);
    }
    if canonical_bytes(&list).ok().as_deref() != Some(bytes) {
        return Err(AllowError::NotCanonical);
    }
    let mut prev: Option<&str> = None;
    for e in &list.entries {
        let p = e.pcr0.as_str();
        let hex_ok = p.len() == 96 && p.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        if !hex_ok || p.bytes().all(|c| c == b'0') || prev.is_some_and(|q| q >= p) {
            return Err(AllowError::Entries);
        }
        prev = Some(p);
    }
    Ok(list)
}

struct Loaded {
    mtime: Option<SystemTime>,
    list: Pcr0AllowList,
}

/// The allow-list file, re-read when it changes.
pub struct AllowFile {
    path: PathBuf,
    current: RwLock<Option<Loaded>>,
    /// The last refresh error alarmed on, so a persisting fault alarms once, not on every connection.
    last_error: std::sync::Mutex<Option<AllowError>>,
}

impl AllowFile {
    /// Load once; a missing or bad file at start is an error (the sidecar does not start without a list).
    pub fn open(path: &Path) -> Result<Self, AllowError> {
        let f = AllowFile {
            path: path.to_owned(),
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
        let list = parse(&bytes)?;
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
                    eprintln!("pb-box-client: ALARM PCR0 allow-list refresh failed, previous list kept: {e:?}");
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
    use pb_formats::releaselog::Pcr0Allowed;
    use pb_formats::Hash32;

    fn list(pcrs: &[&str]) -> Vec<u8> {
        let l = Pcr0AllowList {
            v: 1,
            log_id: Hash32::of(b"l"),
            log_seq: 3,
            log_head_hash: Hash32::of(b"h"),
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
}
