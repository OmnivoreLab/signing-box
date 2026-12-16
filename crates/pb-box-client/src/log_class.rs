//! The class of the release log this build follows, compiled in by the image build (`CAPHUB_PBBC_LOG_CLASS`, set next
//! to the trust root in the Dockerfile) and reported as `log_class` by `GET /v1/health`. It is a build constant:
//! nothing a deployment sets can change it.

/// The classes a build may carry. A default build never accepts (or holds) the `dev-log` one, and the reverse.
#[cfg(not(feature = "dev-log"))]
const CLASSES: &[&str] = &["prod", "staging"];
#[cfg(feature = "dev-log")]
const CLASSES: &[&str] = &["capdev"];

/// The baked class (`option_env!("CAPHUB_PBBC_LOG_CLASS")` in main.rs). A binary built without one, or with one that does
/// not fit its build, never starts.
pub fn baked_log_class(baked: Option<&'static str>) -> Result<&'static str, String> {
    let class = baked.ok_or(
        "this pb-box-client was built without CAPHUB_PBBC_LOG_CLASS (ci/pb-box-client/build.sh); refusing to start",
    )?;
    if !CLASSES.contains(&class) {
        return Err(format!(
            "the baked CAPHUB_PBBC_LOG_CLASS {class:?} does not fit this build (want one of {CLASSES:?}); refusing to start"
        ));
    }
    Ok(class)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_builds_classes_are_accepted() {
        for c in CLASSES {
            assert_eq!(baked_log_class(Some(c)).unwrap(), *c);
        }
        #[cfg(not(feature = "dev-log"))]
        let other = ["capdev", "dev", "", "PROD", "prod\n"];
        #[cfg(feature = "dev-log")]
        let other = ["prod", "staging", "dev", "", "CAPDEV"];
        for c in other {
            assert!(baked_log_class(Some(c)).is_err(), "{c:?}");
        }
        assert!(baked_log_class(None).is_err());
    }
}
