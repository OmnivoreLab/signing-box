//! Release-log fixtures: key rings (ML-DSA-65; Ed25519 for interim members), signed entries, and a
//! builder that lays out S3 objects exactly as readers see them (bytes per S3 version, delete
//! markers, S3 stored time, fetchability), chained by SHA-256 of the stored bytes (F§13.11).

use super::mldsa::MlDsaKey;
use super::{seed32, DAY, T0};
use ed25519_dalek::Signer as _;
use pb_formats::canonical::canonical_bytes;
use pb_formats::releaselog::*;
use pb_formats::{B64u, Exchange, Hash32, KeyRef, UnixMillis, FORMAT_VERSION};

enum SignKey {
    MlDsa(MlDsaKey),
    Ed25519(ed25519_dalek::SigningKey),
}

pub struct Signer {
    pub id: String,
    pub role: Role,
    pub alg: SigAlg,
    key_label: String,
    key: SignKey,
}

impl Signer {
    pub fn ml_dsa(id: &str, role: Role, key_label: &str) -> Self {
        Signer {
            id: id.into(),
            role,
            alg: SigAlg::MlDsa65,
            key_label: key_label.into(),
            key: SignKey::MlDsa(MlDsaKey::from_label(key_label)),
        }
    }
    pub fn ed25519(id: &str, role: Role, key_label: &str) -> Self {
        let k = ed25519_dalek::SigningKey::from_bytes(&seed32(&format!(
            "pb-spec release ed25519 {key_label}"
        )));
        Signer {
            id: id.into(),
            role,
            alg: SigAlg::Ed25519,
            key_label: key_label.into(),
            key: SignKey::Ed25519(k),
        }
    }
    pub fn public_key(&self) -> Vec<u8> {
        match &self.key {
            SignKey::MlDsa(k) => k.public_key(),
            SignKey::Ed25519(k) => k.verifying_key().to_bytes().to_vec(),
        }
    }
    pub fn member(&self) -> KeySetMember {
        KeySetMember {
            id: self.id.clone(),
            role: self.role,
            alg: self.alg,
            public_key: B64u::encode(&self.public_key()),
        }
    }
    pub fn sign_bytes(&self, msg: &[u8]) -> Vec<u8> {
        match &self.key {
            SignKey::MlDsa(k) => k.sign(msg),
            SignKey::Ed25519(k) => k.sign(msg).to_bytes().to_vec(),
        }
    }
    /// The signature this signer puts on `e` (over `signing_bytes`).
    pub fn signature(&self, e: &LogEntry) -> EntrySignature {
        EntrySignature {
            signer: self.id.clone(),
            alg: self.alg,
            sig: B64u::encode(&self.sign_bytes(&e.signing_bytes().expect("canonical"))),
        }
    }
    /// Same id and role, a different key (key rotation, or an impostor).
    pub fn rekeyed(&self, new_label: &str) -> Signer {
        match self.alg {
            SigAlg::MlDsa65 => Signer::ml_dsa(&self.id, self.role, new_label),
            SigAlg::Ed25519 => Signer::ed25519(&self.id, self.role, new_label),
        }
    }
    pub fn key_label(&self) -> &str {
        &self.key_label
    }
}

pub struct KeyRing {
    pub signers: Vec<Signer>,
}

impl KeyRing {
    /// engineer-1..3, manager-1..3, staging-runner, watcher-off; all ML-DSA-65.
    pub fn standard(label: &str) -> Self {
        let mut s = Vec::new();
        for i in 1..=3 {
            s.push(Signer::ml_dsa(
                &format!("engineer-{i}"),
                Role::Engineer,
                &format!("{label} engineer-{i}"),
            ));
        }
        for i in 1..=3 {
            s.push(Signer::ml_dsa(
                &format!("manager-{i}"),
                Role::Manager,
                &format!("{label} manager-{i}"),
            ));
        }
        s.push(Signer::ml_dsa(
            "staging-runner",
            Role::StagingRunner,
            &format!("{label} staging-runner"),
        ));
        s.push(Signer::ml_dsa(
            "watcher-off",
            Role::WatcherOff,
            &format!("{label} watcher-off"),
        ));
        KeyRing { signers: s }
    }

    /// Limited production (F§7, F§13.10): founder A's one key holds engineer-1 and manager-1;
    /// founder B's holds engineer-2 and manager-2.
    pub fn founders(label: &str) -> Self {
        let a = format!("{label} founder-a");
        let b = format!("{label} founder-b");
        KeyRing {
            signers: vec![
                Signer::ml_dsa("engineer-1", Role::Engineer, &a),
                Signer::ml_dsa("manager-1", Role::Manager, &a),
                Signer::ml_dsa("engineer-2", Role::Engineer, &b),
                Signer::ml_dsa("manager-2", Role::Manager, &b),
                Signer::ml_dsa(
                    "staging-runner",
                    Role::StagingRunner,
                    &format!("{label} staging-runner"),
                ),
                Signer::ml_dsa(
                    "watcher-off",
                    Role::WatcherOff,
                    &format!("{label} watcher-off"),
                ),
            ],
        }
    }

    pub fn get(&self, id: &str) -> &Signer {
        self.signers
            .iter()
            .find(|s| s.id == id)
            .unwrap_or_else(|| panic!("no signer {id}"))
    }

    pub fn members(&self) -> Vec<KeySetMember> {
        self.signers.iter().map(Signer::member).collect()
    }

    /// The same ring with one member's key replaced.
    pub fn with_rekeyed(self, id: &str, new_label: &str) -> KeyRing {
        KeyRing {
            signers: self
                .signers
                .into_iter()
                .map(|s| if s.id == id { s.rekeyed(new_label) } else { s })
                .collect(),
        }
    }

    /// The same ring with one member swapped for an Ed25519 key (interim L4 key).
    pub fn with_ed25519(self, id: &str, new_label: &str) -> KeyRing {
        KeyRing {
            signers: self
                .signers
                .into_iter()
                .map(|s| {
                    if s.id == id {
                        Signer::ed25519(&s.id, s.role, new_label)
                    } else {
                        s
                    }
                })
                .collect(),
        }
    }
}

/// The object's stored checksum (F§24.5, F§34.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checksum {
    /// Present and matching the fetched bytes.
    Ok,
    /// No full-object SHA-256 in the stored metadata (none, or a multipart composite): a
    /// deterministic no-op + alarm, the same for every reader.
    Missing,
    /// Present but not matching the fetched bytes: transient, the reader pauses (never a no-op).
    Mismatch,
}

/// One S3 key of the release log, as a reader sees it (F§24).
#[derive(Clone, Debug, PartialEq)]
pub struct StoredObject {
    /// The number in the key name `entries/<key:012>.json` (dense from 1; not the entry's `seq`).
    pub key: u64,
    /// Bytes of each S3 object version, oldest first. The oldest is the object (F§24.4).
    pub versions: Vec<Vec<u8>>,
    /// A delete marker sits on the key: ignored, alarm (F§24.4).
    pub delete_marker: bool,
    /// S3's stored time of the oldest version: authoritative for the 14 days.
    pub stored_at: UnixMillis,
    /// False = the read fails: transient, the reader pauses here (F§24.5).
    pub fetchable: bool,
    /// The stored full-object `x-amz-checksum-sha256` (F§34.1).
    pub checksum: Checksum,
}

impl StoredObject {
    pub fn key_name(&self) -> String {
        format!("entries/{:012}.json", self.key)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.versions[0]
    }
}

/// Builds a release log the way the `caphub` tool writes it (F§24.6): each entry chains onto the last
/// VALID entry (`seq` = its seq + 1, `prev_hash` = SHA-256 of its stored bytes) and lands at the next
/// free key. Tests say which pushes are valid (`push`) and which are not (`push_noop`); readers decide.
pub struct LogBuilder {
    pub ring: KeyRing,
    pub objects: Vec<StoredObject>,
    pub log_id: Hash32,
    /// Signer-claimed `created_at` for the next entry (defaults to the stored time).
    pub claim_created_at: Option<UnixMillis>,
    /// The last valid entry: (seq, stored bytes).
    head: Option<(u64, Vec<u8>)>,
    genesis: Vec<u8>,
}

impl LogBuilder {
    /// A log whose entry 1 is the ring's `key_set`, signed by manager-1 and manager-2 (F§13.9), stored at T0.
    pub fn new(ring: KeyRing) -> Self {
        let log_id = Hash32::of(&ring.get("manager-1").public_key());
        Self::with_log_id(ring, log_id)
    }

    pub fn with_log_id(ring: KeyRing, log_id: Hash32) -> Self {
        let mut b = LogBuilder {
            ring,
            objects: Vec::new(),
            log_id,
            claim_created_at: None,
            head: None,
            genesis: Vec::new(),
        };
        let members = b.ring.members();
        b.push(
            EntryBody::KeySet {
                set_version: 1,
                members,
            },
            &["manager-1", "manager-2"],
            T0,
        );
        b.genesis = b.head.as_ref().expect("genesis").1.clone();
        b
    }

    /// Pinned trust root = SHA-256 of entry 1's stored bytes (F§16).
    pub fn trust_root(&self) -> Hash32 {
        Hash32::of(&self.genesis)
    }

    pub fn next_key(&self) -> u64 {
        self.objects.last().map(|o| o.key + 1).unwrap_or(1)
    }

    /// seq the next valid entry must carry.
    pub fn next_seq(&self) -> u64 {
        self.head.as_ref().map(|(s, _)| s + 1).unwrap_or(1)
    }

    /// An unsigned entry chained onto the last valid entry.
    pub fn entry(&self, body: EntryBody, at: UnixMillis) -> LogEntry {
        LogEntry {
            v: FORMAT_VERSION,
            log_id: self.log_id.clone(),
            seq: self.next_seq(),
            prev_hash: self.head.as_ref().map(|(_, b)| Hash32::of(b)),
            created_at: self.claim_created_at.unwrap_or(at),
            body,
            signatures: Vec::new(),
        }
    }

    pub fn sign(&self, mut e: LogEntry, signers: &[&str]) -> LogEntry {
        for id in signers {
            let sig = self.ring.get(id).signature(&e);
            e.signatures.push(sig);
        }
        e
    }

    /// Appends a VALID entry: `body` signed by `signers`, stored at `at`. Returns its `seq`.
    pub fn push(&mut self, body: EntryBody, signers: &[&str], at: UnixMillis) -> u64 {
        let e = self.sign(self.entry(body, at), signers);
        self.push_entry(&e, at, true);
        e.seq
    }

    /// Appends an entry the test expects readers to treat as a no-op (it does not advance the chain).
    pub fn push_noop(&mut self, body: EntryBody, signers: &[&str], at: UnixMillis) -> u64 {
        let e = self.sign(self.entry(body, at), signers);
        self.push_entry(&e, at, false)
    }

    /// Stores `e` as its canonical bytes at the next free key; `valid` advances the chain head.
    pub fn push_entry(&mut self, e: &LogEntry, at: UnixMillis, valid: bool) -> u64 {
        let bytes = canonical_bytes(e).expect("canonical");
        if valid {
            self.head = Some((e.seq, bytes.clone()));
        }
        self.push_bytes(bytes, at)
    }

    /// Stores raw bytes at the next free key (junk, non-canonical, replays). Never advances the chain.
    pub fn push_bytes(&mut self, bytes: Vec<u8>, at: UnixMillis) -> u64 {
        let key = self.next_key();
        self.objects.push(StoredObject {
            key,
            versions: vec![bytes],
            delete_marker: false,
            stored_at: at,
            fetchable: true,
            checksum: Checksum::Ok,
        });
        key
    }

    pub fn object_mut(&mut self, key: u64) -> &mut StoredObject {
        self.objects
            .iter_mut()
            .find(|o| o.key == key)
            .unwrap_or_else(|| panic!("no object {key}"))
    }

    /// Removes the object at `key` (the listing then ends before it, F§24.1).
    pub fn drop_object(&mut self, key: u64) {
        self.objects.retain(|o| o.key != key);
    }

    /// Stored bytes at `key`.
    pub fn bytes_at(&self, key: u64) -> Vec<u8> {
        self.objects
            .iter()
            .find(|o| o.key == key)
            .expect("object")
            .bytes()
            .to_vec()
    }
}

pub fn hex_label(label: &str, len: usize) -> String {
    let mut s = String::new();
    let mut i = 0;
    while s.len() < len {
        s.push_str(&hex::encode(seed32(&format!("{label} {i}"))));
        i += 1;
    }
    s.truncate(len);
    s
}

pub fn pcrs(label: &str) -> Pcrs {
    Pcrs {
        pcr0: hex_label(&format!("{label} pcr0"), 96),
        pcr1: hex_label(&format!("{label} pcr1"), 96),
        pcr2: hex_label(&format!("{label} pcr2"), 96),
    }
}

pub fn release(label: &str) -> EntryBody {
    EntryBody::Release {
        component: "signing-box".into(),
        version: format!("0.1.0-{}", &hex_label(label, 6)),
        commit: hex_label(&format!("{label} commit"), 40),
        source_sha256: Hash32(hex_label(&format!("{label} src"), 64)),
        images: vec![ImageRef {
            name: "box".into(),
            digest: format!("sha256:{}", hex_label(&format!("{label} img"), 64)),
            inputs_sha256: Hash32(hex_label(&format!("{label} inputs"), 64)),
        }],
        pcrs: Some(pcrs(label)),
        build_record: None,
        // FORMATS §71.205: a box release past its log's ceiling (0 for a test log) signs its box
        // config hash and box-main.
        box_config_sha256: Some(Hash32(hex_label(&format!("{label} box config"), 64))),
        box_main: Some(BoxMain {
            sha256: Hash32(hex_label(&format!("{label} box-main"), 64)),
            arch: "aarch64-unknown-linux-gnu".into(),
            inputs_sha256: Hash32(hex_label(&format!("{label} box-main inputs"), 64)),
            features: vec!["nitro".into()],
        }),
    }
}

pub fn activation(
    release_seq: u64,
    label: &str,
    fast_lane: bool,
    reason: Option<&str>,
) -> EntryBody {
    EntryBody::Activation {
        release_seq,
        pcr0: pcrs(label).pcr0,
        fast_lane,
        reason: reason.map(String::from),
    }
}

pub fn staging_passed(release_seq: u64) -> EntryBody {
    EntryBody::StagingPassed {
        release_seq,
        report_sha256: Hash32(hex_label("report", 64)),
    }
}

pub fn off_switch(scope: SwitchScope) -> EntryBody {
    EntryBody::OffSwitch {
        scope,
        reason_code: "spec-test".into(),
    }
}

pub fn scope_exchange() -> SwitchScope {
    SwitchScope::Exchange {
        exchange: Exchange::Okx,
    }
}

pub fn scope_account(key_ref: &KeyRef) -> SwitchScope {
    SwitchScope::Account {
        key_ref: key_ref.clone(),
    }
}

pub const FOURTEEN_DAYS: i64 = 14 * DAY;
