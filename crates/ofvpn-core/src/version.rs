//! Minimal sing-box version parsing/comparison (major.minor.patch, pre-release ignored for
//! feature gating). The shipped core is pinned in scripts/assets.lock; `certificate_sha256` gating (1.15+) stays so
//! the generator never emits a field the pinned core rejects.

use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoreVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl CoreVersion {
    pub const CERT_SHA256_MIN: CoreVersion = CoreVersion { major: 1, minor: 15, patch: 0 };
    /// `tls.certificate_public_key_sha256` (SPKI pin) exists since 1.13.0.
    pub const PUBKEY_SHA256_MIN: CoreVersion = CoreVersion { major: 1, minor: 13, patch: 0 };

    /// Parses "1.15.0", "v1.15.0-alpha.13", "sing-box version 1.15.0-alpha.13".
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let s = s.rsplit(' ').next().unwrap_or(s);
        let s = s.trim_start_matches('v');
        let core = s.split(['-', '+']).next()?;
        let mut it = core.split('.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        let patch = it.next().unwrap_or("0").parse().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some(CoreVersion { major, minor, patch })
    }

    pub fn supports_public_key_sha256(&self) -> bool {
        self.cmp(&Self::PUBKEY_SHA256_MIN) != Ordering::Less
    }

    pub fn supports_certificate_sha256(&self) -> bool {
        self.cmp(&Self::CERT_SHA256_MIN) != Ordering::Less
    }
}

impl std::fmt::Display for CoreVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_variants() {
        assert_eq!(CoreVersion::parse("1.15.0"), Some(CoreVersion { major: 1, minor: 15, patch: 0 }));
        assert_eq!(CoreVersion::parse("v1.15.0-alpha.13").unwrap().minor, 15);
        assert_eq!(CoreVersion::parse("sing-box version 1.14.4").unwrap().patch, 4);
        assert!(CoreVersion::parse("abc").is_none());
    }

    #[test]
    fn gating() {
        assert!(CoreVersion::parse("1.15.0-alpha.1").unwrap().supports_certificate_sha256());
        assert!(CoreVersion::parse("1.16.2").unwrap().supports_certificate_sha256());
        assert!(!CoreVersion::parse("1.14.4").unwrap().supports_certificate_sha256());
    }
}
