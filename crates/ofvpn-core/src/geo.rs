//! Best-effort mapping from a node name to an exit city + coordinates for the UI world map.
//! Node names come from the subscription (e.g. "美国-洛杉矶-REALITY"); unknown names fall back
//! to the country, then to the continental US (the service's exits are US-only).

/// (keywords, city label, lon, lat)
const CITIES: &[(&[&str], &str, f64, f64)] = &[
    (&["洛杉矶", "los angeles", "lax"], "洛杉矶", -118.2, 34.0),
    (&["圣何塞", "san jose", "sjc"], "圣何塞", -121.9, 37.3),
    (&["旧金山", "san francisco", "sfo"], "旧金山", -122.4, 37.8),
    (&["西雅图", "seattle", "sea"], "西雅图", -122.3, 47.6),
    (&["芝加哥", "chicago", "chi", "ord"], "芝加哥", -87.6, 41.9),
    (&["达拉斯", "dallas", "dfw"], "达拉斯", -96.8, 32.8),
    (&["迈阿密", "miami", "mia"], "迈阿密", -80.2, 25.8),
    (&["纽约", "new york", "nyc", "jfk"], "纽约", -74.0, 40.7),
    (&["阿什本", "ashburn", "iad"], "阿什本", -77.5, 39.0),
    (&["凤凰城", "phoenix", "phx"], "凤凰城", -112.1, 33.4),
    (&["东京", "tokyo", "nrt", "hnd"], "东京", 139.7, 35.7),
    (&["新加坡", "singapore", "sin"], "新加坡", 103.8, 1.35),
    (&["香港", "hong kong", "hkg", "hk"], "香港", 114.2, 22.3),
    (&["法兰克福", "frankfurt", "fra"], "法兰克福", 8.7, 50.1),
    (&["伦敦", "london", "lhr"], "伦敦", -0.1, 51.5),
];

const COUNTRIES: &[(&[&str], &str, f64, f64)] = &[
    (&["美国", "us", "usa", "united states"], "美国", -98.5, 39.8),
    (&["加拿大", "ca", "canada"], "加拿大", -106.3, 56.1),
    (&["日本", "jp", "japan"], "日本", 139.7, 35.7),
    (&["德国", "de", "germany"], "德国", 10.4, 51.2),
];

#[derive(Debug, Clone, PartialEq)]
pub struct Geo {
    pub city: String,
    pub lon: f64,
    pub lat: f64,
}

fn tokens(name: &str) -> Vec<String> {
    name.to_lowercase()
        // Subscription codes often touch a Chinese label or a sequence number (家宽CA, 01HK).
        // Keep matching whole ASCII words so e.g. "research" cannot match "sea".
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn find(name: &str, table: &[(&[&str], &str, f64, f64)]) -> Option<Geo> {
    let lower = name.to_lowercase();
    let toks = tokens(name);
    table.iter().find_map(|(keys, label, lon, lat)| {
        let hit = keys.iter().any(|k| {
            if k.is_ascii() && k.len() <= 3 {
                toks.iter().any(|t| t == k) // short codes must be whole tokens
            } else {
                lower.contains(k)
            }
        });
        hit.then(|| Geo { city: (*label).to_string(), lon: *lon, lat: *lat })
    })
}

pub fn lookup(name: &str) -> Geo {
    let locate = |part: &str| find(part, CITIES).or_else(|| find(part, COUNTRIES));
    // Skip trailing multipliers and notes. The rightmost known region is the exit.
    name.rsplit(['|', '｜']).find_map(locate).unwrap_or(Geo { city: "美国".into(), lon: -98.5, lat: 39.8 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_prefixes_and_region_codes() {
        let canada = lookup("Canada");
        assert_eq!(canada.city, "加拿大");
        assert_eq!(lookup("【1.5x】中转|加拿大家宽CA"), canada);
        assert_eq!(lookup("【1.5x】中转|加拿大家宽"), canada);
        assert_eq!(lookup("中转|家宽ca"), canada);
        assert_eq!(lookup("[1x] HY2|香港动态家宽-01HK").city, "香港");
        assert_eq!(lookup("HY2|01HK").city, "香港");
        assert_eq!(lookup("中转|CA-洛杉矶").city, "洛杉矶");
        assert_eq!(lookup("🇭🇰 HK01中转|加拿大家宽CA"), canada);
        assert_eq!(lookup("CA01中转｜日本家宽JP"), lookup("日本"));
        assert_eq!(lookup("香港|未标注").city, "香港");
        assert_eq!(lookup("local").city, "美国");
    }

    #[test]
    fn relay_exit_before_trailing_fields() {
        let canada = Geo { city: "加拿大".into(), lon: -106.3, lat: 56.1 };
        for name in [
            "HK01中转|加拿大家宽CA|1x",
            "HK01中转｜加拿大家宽CA｜1x",
            "HK01中转｜加拿大家宽CA｜",
            "日本|香港｜CA|备注||",
        ] {
            assert_eq!(lookup(name), canada, "{name}");
        }
        assert_eq!(lookup("香港|CA-洛杉矶｜1x"), lookup("洛杉矶"));
        assert_eq!(lookup("未标注|1x｜"), lookup("local"));
    }

    #[test]
    fn lookups() {
        assert_eq!(lookup("美国-洛杉矶-REALITY").city, "洛杉矶");
        assert_eq!(lookup("US-LAX-ws").city, "洛杉矶");
        assert_eq!(lookup("美国-Hy2").city, "美国");
        assert_eq!(lookup("CF-WS").city, "美国"); // fallback
        assert_eq!(lookup("sea-优选1").city, "西雅图");
        assert_ne!(lookup("research").city, "西雅图"); // "sea" not a token
    }
}
