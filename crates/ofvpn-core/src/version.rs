//! Minimal sing-box version parsing/comparison (major.minor.patch, pre-release ignored for
//! feature gating). The shipped core is 1.14.4; `certificate_sha256` gating (1.15+) stays so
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

    /// Parses "1.15.0", "v1.15.0-alpha.13", "sing-box version 1.15.0-alpha.13",
    /// including multi-line `sing-box version` stdout.
    pub fn parse(s: &str) -> Option<Self> {
        let first_line = s.lines().map(str::trim).find(|l| !l.is_empty())?;
        let token = first_line.split_whitespace().last()?;
        let token = token.strip_prefix('v').or_else(|| token.strip_prefix('V')).unwrap_or(token);
        let core = token.split(['-', '+']).next()?;
        let parse_num = |part: &str| -> Option<u32> {
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        };
        let mut it = core.split('.');
        let major = parse_num(it.next()?)?;
        let minor = parse_num(it.next()?)?;
        let patch = parse_num(it.next().unwrap_or("0"))?;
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
        // Multi-line sing-box version output and uppercase V prefix
        assert_eq!(
            CoreVersion::parse("sing-box version 1.14.4\n\nEnvironment: go1.23 linux/amd64"),
            Some(CoreVersion { major: 1, minor: 14, patch: 4 })
        );
        assert_eq!(CoreVersion::parse("V1.15.2"), Some(CoreVersion { major: 1, minor: 15, patch: 2 }));
        // Reject repeated v prefix or leading + signs
        assert!(CoreVersion::parse("vv1.15.0").is_none());
        assert!(CoreVersion::parse("+1.15.0").is_none());
        assert!(CoreVersion::parse("1.+15.0").is_none());
    }

    #[test]
    fn gating() {
        assert!(CoreVersion::parse("1.15.0-alpha.1").unwrap().supports_certificate_sha256());
        assert!(CoreVersion::parse("1.16.2").unwrap().supports_certificate_sha256());
        assert!(!CoreVersion::parse("1.14.4").unwrap().supports_certificate_sha256());
    }
}
