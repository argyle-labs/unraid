use crate::generated::SUPPORTED_VERSIONS;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnraidVersion {
    pub raw: String,
    pub module: Option<&'static str>,
}

impl UnraidVersion {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()
            .unwrap_or(raw);
        let module = SUPPORTED_VERSIONS
            .iter()
            .find(|(v, _)| *v == trimmed)
            .map(|(_, m)| *m);
        Self {
            raw: raw.to_string(),
            module,
        }
    }

    pub fn supported() -> &'static [(&'static str, &'static str)] {
        SUPPORTED_VERSIONS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_committed_schema() {
        let v = UnraidVersion::parse("7.3.1");
        assert_eq!(v.module, Some("v7_3_1"));
    }

    #[test]
    fn strips_prerelease_and_build_suffix() {
        assert_eq!(UnraidVersion::parse("7.3.1-rc1").module, Some("v7_3_1"));
        assert_eq!(UnraidVersion::parse("7.3.1+ci").module, Some("v7_3_1"));
    }

    #[test]
    fn unknown_returns_none_module_but_preserves_raw() {
        let v = UnraidVersion::parse("99.0.0");
        assert!(v.module.is_none());
        assert_eq!(v.raw, "99.0.0");
    }

    #[test]
    fn supported_list_is_non_empty() {
        assert!(!UnraidVersion::supported().is_empty());
    }
}
