//! Optional IP registration lookup (api.ip.sb), only after an explicit user action.
//!
//! The client sends the current exit IP to a third party in that call; nothing else is queried
//! automatically and the response is never logged.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpInfo {
    pub ip: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u64>,
    pub organization: Option<String>,
}

pub fn parse(ip: &str, body: &[u8]) -> Result<IpInfo> {
    #[derive(Deserialize)]
    struct Raw {
        ip: Option<String>,
        country: Option<String>,
        city: Option<String>,
        asn: Option<u64>,
        organization: Option<String>,
        isp: Option<String>,
    }
    let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let r: Raw = serde_json::from_slice(body).map_err(|_| Error::Invalid("ip info: bad json".into()))?;
    Ok(IpInfo {
        ip: clean(r.ip).unwrap_or_else(|| ip.trim().to_string()),
        country: clean(r.country),
        city: clean(r.city),
        asn: r.asn,
        organization: clean(r.organization).or_else(|| clean(r.isp)),
    })
}

/// 通过指定的 `ureq::Agent` 查询指定 IP（或当前出口 IP）的地理归属信息。
pub fn lookup_with_agent(agent: &ureq::Agent, ip: Option<&str>) -> Result<IpInfo> {
    let (target, url) = match ip.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let addr: IpAddr = raw.parse().map_err(|_| Error::Invalid("ip info: not an ip".into()))?;
            (raw, format!("https://api.ip.sb/geoip/{addr}"))
        }
        None => ("", "https://api.ip.sb/geoip".to_string()),
    };
    let resp = agent
        .get(&url)
        .call()
        .map_err(|_| Error::Invalid("ip info: unreachable".into()))?;
    let mut body = Vec::new();
    resp.into_reader()
        .take(64 * 1024)
        .read_to_end(&mut body)
        .map_err(|_| Error::Invalid("ip info: read failed".into()))?;
    parse(target, &body)
}

pub fn lookup(ip: &str) -> Result<IpInfo> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).redirects(0).build();
    lookup_with_agent(&agent, Some(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_public_fields_and_rejects_garbage() {
        let info = parse("1.2.3.4", br#"{"ip":"1.2.3.4","country":"United States","city":"Santa Clara","asn":20473,"organization":"The Constant Company, LLC"}"#)
            .unwrap();
        assert_eq!(info.country.as_deref(), Some("United States"));
        assert_eq!(info.city.as_deref(), Some("Santa Clara"));
        assert_eq!(info.asn, Some(20473));
        assert_eq!(info.organization.as_deref(), Some("The Constant Company, LLC"));
        let isp_only = parse("1.2.3.4", br#"{"isp":"Example ISP"}"#).unwrap();
        assert_eq!(isp_only.organization.as_deref(), Some("Example ISP"));
        assert_eq!(isp_only.ip, "1.2.3.4");
        assert!(parse("1.2.3.4", b"not json").is_err());
        // Blank organization/ip strings must fall back to isp / passed ip
        let blank_fallback = parse("1.2.3.4", br#"{"ip":"  ","organization":"  ","isp":"Fallback ISP","city":""}"#).unwrap();
        assert_eq!(blank_fallback.ip, "1.2.3.4");
        assert_eq!(blank_fallback.organization.as_deref(), Some("Fallback ISP"));
        assert_eq!(blank_fallback.city, None);
    }
}
