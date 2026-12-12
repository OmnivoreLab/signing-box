//! nitro-cli, behind a trait so the installer's decisions are tested without an enclave.
//!
//! The door never passes `--debug-mode` (a debug enclave's PCRs are all zero and KMS refuses it anyway), and treats
//! any enclave whose flags show debug mode as not healthy.

use std::future::Future;
use std::path::Path;

use pb_formats::releaselog::Pcrs;
use serde::Deserialize;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NitroError {
    #[error("nitro-cli failed: {0}")]
    Failed(String),
    #[error("nitro-cli output: {0}")]
    Output(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveInfo {
    pub id: String,
    pub state: String,
    pub flags: String,
}

impl EnclaveInfo {
    pub fn running_production(&self) -> bool {
        self.state == "RUNNING" && !self.flags.to_ascii_uppercase().contains("DEBUG")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources {
    pub cid: u32,
    pub cpus: u32,
    pub memory_mib: u32,
}

pub trait Enclaves: Send + Sync {
    fn describe_eif(&self, eif: &Path) -> impl Future<Output = Result<Pcrs, NitroError>> + Send;
    fn run(
        &self,
        eif: &Path,
        r: Resources,
    ) -> impl Future<Output = Result<String, NitroError>> + Send;
    fn describe(&self) -> impl Future<Output = Result<Vec<EnclaveInfo>, NitroError>> + Send;
    fn terminate_all(&self) -> impl Future<Output = Result<(), NitroError>> + Send;
}

#[derive(Deserialize)]
struct DescribeEif {
    #[serde(rename = "Measurements")]
    measurements: Measurements,
}

#[derive(Deserialize)]
struct Measurements {
    #[serde(rename = "HashAlgorithm")]
    hash_algorithm: String,
    #[serde(rename = "PCR0")]
    pcr0: String,
    #[serde(rename = "PCR1")]
    pcr1: String,
    #[serde(rename = "PCR2")]
    pcr2: String,
}

/// Parses `nitro-cli describe-eif` output. Only SHA-384 measurements (96 lowercase hex) are accepted.
pub fn parse_describe_eif(json: &[u8]) -> Result<Pcrs, NitroError> {
    let d: DescribeEif =
        serde_json::from_slice(json).map_err(|e| NitroError::Output(e.to_string()))?;
    let m = d.measurements;
    // SHA-384 measurements. nitro-cli 1.5.x prints the Rust type name `Sha512_48 { .. }` (SHA-512 truncated to 48
    // bytes = SHA-384); older builds print `Sha384 { .. }`. The real gate is the 96-hex PCR0-2 compared with the
    // activation; this only refuses a different measurement algorithm.
    // Exact forms only (fail closed): anything else, e.g. `Sha512_480`, is refused.
    const SHA384_FORMS: [&str; 4] = ["Sha512_48 { .. }", "Sha384 { .. }", "Sha512_48", "Sha384"];
    if !SHA384_FORMS.contains(&m.hash_algorithm.trim()) {
        return Err(NitroError::Output(format!(
            "hash algorithm {}",
            m.hash_algorithm
        )));
    }
    for p in [&m.pcr0, &m.pcr1, &m.pcr2] {
        if p.len() != 96
            || !p
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(NitroError::Output("PCR is not 96 lowercase hex".into()));
        }
    }
    Ok(Pcrs {
        pcr0: m.pcr0,
        pcr1: m.pcr1,
        pcr2: m.pcr2,
    })
}

#[derive(Deserialize)]
struct Described {
    #[serde(rename = "EnclaveID")]
    id: String,
    #[serde(rename = "State")]
    state: String,
    #[serde(rename = "Flags", default)]
    flags: String,
}

pub fn parse_describe_enclaves(json: &[u8]) -> Result<Vec<EnclaveInfo>, NitroError> {
    let v: Vec<Described> =
        serde_json::from_slice(json).map_err(|e| NitroError::Output(e.to_string()))?;
    Ok(v.into_iter()
        .map(|d| EnclaveInfo {
            id: d.id,
            state: d.state,
            flags: d.flags,
        })
        .collect())
}

#[derive(Deserialize)]
struct RunOut {
    #[serde(rename = "EnclaveID")]
    id: String,
}

/// Longest any nitro-cli call may take (run-enclave boots the enclave; the rest are quick).
pub const NITRO_CLI_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// The real nitro-cli on the door.
pub struct NitroCli {
    pub binary: String,
}

impl NitroCli {
    async fn run_cli(&self, args: &[&str]) -> Result<Vec<u8>, NitroError> {
        // kill_on_drop: a timed-out nitro-cli is killed, so a stuck call never freezes the installer.
        let cmd = tokio::process::Command::new(&self.binary)
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        let out = tokio::time::timeout(NITRO_CLI_TIMEOUT, cmd)
            .await
            .map_err(|_| NitroError::Failed(format!("{} timed out", args[0])))?
            .map_err(|e| NitroError::Failed(e.to_string()))?;
        if !out.status.success() {
            let tail: String = String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(300)
                .collect();
            return Err(NitroError::Failed(format!(
                "{} {}: {tail}",
                args[0], out.status
            )));
        }
        Ok(out.stdout)
    }
}

fn path_str(p: &Path) -> Result<&str, NitroError> {
    p.to_str()
        .ok_or_else(|| NitroError::Failed("non-UTF-8 path".into()))
}

impl Enclaves for NitroCli {
    async fn describe_eif(&self, eif: &Path) -> Result<Pcrs, NitroError> {
        parse_describe_eif(
            &self
                .run_cli(&["describe-eif", "--eif-path", path_str(eif)?])
                .await?,
        )
    }

    async fn run(&self, eif: &Path, r: Resources) -> Result<String, NitroError> {
        let (cpus, mem, cid) = (
            r.cpus.to_string(),
            r.memory_mib.to_string(),
            r.cid.to_string(),
        );
        let out = self
            .run_cli(&[
                "run-enclave",
                "--eif-path",
                path_str(eif)?,
                "--cpu-count",
                &cpus,
                "--memory",
                &mem,
                "--enclave-cid",
                &cid,
            ])
            .await?;
        let o: RunOut =
            serde_json::from_slice(&out).map_err(|e| NitroError::Output(e.to_string()))?;
        Ok(o.id)
    }

    async fn describe(&self) -> Result<Vec<EnclaveInfo>, NitroError> {
        parse_describe_enclaves(&self.run_cli(&["describe-enclaves"]).await?)
    }

    async fn terminate_all(&self) -> Result<(), NitroError> {
        self.run_cli(&["terminate-enclave", "--all"])
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex96(c: char) -> String {
        std::iter::repeat_n(c, 96).collect()
    }

    #[test]
    fn describe_eif_reads_sha384_pcrs() {
        let j = format!(
            r#"{{"EifVersion":4,"Measurements":{{"HashAlgorithm":"Sha384 {{ .. }}","PCR0":"{}","PCR1":"{}","PCR2":"{}"}}}}"#,
            hex96('a'),
            hex96('b'),
            hex96('c')
        );
        let p = parse_describe_eif(j.as_bytes()).unwrap();
        assert_eq!((p.pcr0, p.pcr1), (hex96('a'), hex96('b')));
    }

    #[test]
    fn describe_eif_accepts_nitro_cli_1_5_sha512_48_form() {
        // Exactly what nitro-cli 1.5.3 (AL2023) prints, as in ci-repro's measurements-dev.json.
        let j = format!(
            r#"{{"Measurements":{{"HashAlgorithm":"Sha512_48 {{ .. }}","PCR0":"{}","PCR1":"{}","PCR2":"{}"}}}}"#,
            hex96('a'),
            hex96('b'),
            hex96('c')
        );
        assert_eq!(parse_describe_eif(j.as_bytes()).unwrap().pcr0, hex96('a'));
        for bad in [
            "Sha512 { .. }",
            "Sha256 { .. }",
            "Sha512_32 { .. }",
            "Sha512_480 { .. }",
            "sha512_48 { .. }",
            "Sha512_48 { .. } x",
            "",
        ] {
            let j = format!(
                r#"{{"Measurements":{{"HashAlgorithm":"{bad}","PCR0":"{0}","PCR1":"{0}","PCR2":"{0}"}}}}"#,
                hex96('a')
            );
            assert!(parse_describe_eif(j.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn describe_eif_refuses_bad_measurements() {
        let mk = |alg: &str, p0: &str| {
            format!(
                r#"{{"Measurements":{{"HashAlgorithm":"{alg}","PCR0":"{p0}","PCR1":"{0}","PCR2":"{0}"}}}}"#,
                hex96('1')
            )
        };
        assert!(parse_describe_eif(mk("Sha256", &hex96('a')).as_bytes()).is_err());
        assert!(parse_describe_eif(mk("Sha384", &hex96('A')).as_bytes()).is_err());
        assert!(parse_describe_eif(mk("Sha384", "abc").as_bytes()).is_err());
        assert!(parse_describe_eif(b"{}").is_err());
    }

    #[test]
    fn debug_mode_enclave_is_never_healthy() {
        let v = parse_describe_enclaves(
            br#"[{"EnclaveID":"i-1-enc-1","State":"RUNNING","Flags":"DEBUG_MODE"},{"EnclaveID":"i-1-enc-2","State":"RUNNING","Flags":"NONE"}]"#,
        )
        .unwrap();
        assert!(!v[0].running_production());
        assert!(v[1].running_production());
    }
}
