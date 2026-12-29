//! Resolve wall-clock schedules using the date and UTC offset of the same instant.
use serde_json::Value;
use time::{Date, OffsetDateTime};

pub fn resolve(schedule: Option<&Value>) -> &'static str {
    match OffsetDateTime::now_local() {
        Ok(now) => resolve_at(schedule, now),
        Err(_) => "system",
    }
}

fn parse_hhmm_minutes(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    if !(1..=2).contains(&h.len()) || m.len() != 2 || !h.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: u32 = h.parse().ok()?;
    let mm: u32 = m.parse().ok()?;
    (hh < 24 && mm < 60).then_some(hh * 60 + mm)
}

#[derive(Debug, PartialEq)]
enum Sun {
    Day,
    Night,
    Times(u32, u32),
}

/// 离线计算本地日出与日落分钟数（NOAA 近似太阳高度角算法，无任何网络请求）。
fn sun_minutes(date: Date, lat: f64, lon: f64, tz_hours: f64) -> Option<Sun> {
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) || !(-12.0..=14.0).contains(&tz_hours) {
        return None;
    }
    let days = f64::from(time::util::days_in_year(date.year()));
    let gamma = std::f64::consts::TAU / days * f64::from(date.ordinal() - 1);
    let eqtime = 229.18
        * (0.000075 + 0.001868 * gamma.cos()
            - 0.032077 * gamma.sin()
            - 0.014615 * (2.0 * gamma).cos()
            - 0.040849 * (2.0 * gamma).sin());
    let decl = 0.006918 - 0.399912 * gamma.cos() + 0.070257 * gamma.sin() - 0.006758 * (2.0 * gamma).cos()
        + 0.000907 * (2.0 * gamma).sin()
        - 0.002697 * (3.0 * gamma).cos()
        + 0.00148 * (3.0 * gamma).sin();
    let lat_rad = lat.to_radians();
    let zenith = 90.833_f64.to_radians();
    let cos_ha = (zenith.cos() / (lat_rad.cos() * decl.cos())) - lat_rad.tan() * decl.tan();
    // Clamping both cases to coincident times would turn polar night into daylight.
    if cos_ha >= 1.0 {
        return Some(Sun::Night);
    }
    if cos_ha <= -1.0 {
        return Some(Sun::Day);
    }
    let ha_deg = cos_ha.acos().to_degrees();
    let sunrise = (720.0 - 4.0 * (lon + ha_deg) - eqtime + tz_hours * 60.0).rem_euclid(1440.0);
    let sunset = (720.0 - 4.0 * (lon - ha_deg) - eqtime + tz_hours * 60.0).rem_euclid(1440.0);
    let rise = sunrise.round() as u32 % 1440;
    let set = sunset.round() as u32 % 1440;
    Some(if rise != set {
        Sun::Times(rise, set)
    } else if ha_deg < 90.0 {
        Sun::Night
    } else {
        Sun::Day
    })
}

fn is_in_dark_range(now_min: u32, dark_start: u32, dark_end: u32) -> bool {
    if dark_start == dark_end {
        false
    } else if dark_start < dark_end {
        now_min >= dark_start && now_min < dark_end
    } else {
        now_min >= dark_start || now_min < dark_end
    }
}

fn resolve_at(sched: Option<&Value>, now: OffsetDateTime) -> &'static str {
    let now_min = u32::from(now.hour()) * 60 + u32::from(now.minute());
    let mode = sched.and_then(|s| s.get("mode")).and_then(Value::as_str);
    let dark = if mode == Some("sun") {
        let offset = f64::from(now.offset().whole_seconds()) / 3600.0;
        let coord = |key: &str, fallback| match sched.and_then(|s| s.get(key)) {
            None | Some(Value::Null) => fallback,
            Some(value) => value.as_f64().unwrap_or(f64::NAN),
        };
        let lat = coord("lat", 31.23);
        // UTC+13 and UTC+14 cross the date line.
        let lon = coord("lon", (offset * 15.0 + 180.0).rem_euclid(360.0) - 180.0);
        match sun_minutes(now.date(), lat, lon, offset) {
            Some(Sun::Day) => false,
            Some(Sun::Night) => true,
            Some(Sun::Times(rise, set)) => is_in_dark_range(now_min, set, rise),
            None => return "system",
        }
    } else {
        let start = sched
            .and_then(|s| s.get("darkStart"))
            .and_then(|v| v.as_str())
            .and_then(parse_hhmm_minutes)
            .unwrap_or(19 * 60);
        let end = sched
            .and_then(|s| s.get("darkEnd"))
            .and_then(|v| v.as_str())
            .and_then(parse_hhmm_minutes)
            .unwrap_or(7 * 60);
        is_in_dark_range(now_min, start, end)
    };
    if dark {
        "dark"
    } else {
        "light"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::{Month, UtcOffset};

    fn date(month: Month) -> Date {
        Date::from_calendar_date(2026, month, 21).unwrap()
    }

    #[test]
    fn auto_theme_range_and_sun_calc() {
        assert_eq!(parse_hhmm_minutes("19:00"), Some(19 * 60));
        assert_eq!(parse_hhmm_minutes("07:30"), Some(7 * 60 + 30));
        assert_eq!(parse_hhmm_minutes("24:00"), None);
        assert_eq!(parse_hhmm_minutes("12:60"), None);

        // 跨午夜时段 19:00 -> 07:00
        assert!(is_in_dark_range(20 * 60, 19 * 60, 7 * 60));
        assert!(is_in_dark_range(3 * 60, 19 * 60, 7 * 60));
        assert!(!is_in_dark_range(12 * 60, 19 * 60, 7 * 60));
        assert!(!is_in_dark_range(7 * 60, 19 * 60, 7 * 60));
        // 同日时段 13:00 -> 15:00
        assert!(is_in_dark_range(14 * 60, 13 * 60, 15 * 60));
        assert!(!is_in_dark_range(16 * 60, 13 * 60, 15 * 60));

        // 上海（31.23°N, 121.47°E, UTC+8）夏至与冬至日出日落应落在合理区间
        let Some(Sun::Times(sr_sum, ss_sum)) = sun_minutes(date(Month::June), 31.23, 121.47, 8.0) else { panic!() };
        assert!((4 * 60 + 30..=5 * 60 + 30).contains(&sr_sum), "summer sunrise={sr_sum}");
        assert!((18 * 60 + 30..=19 * 60 + 30).contains(&ss_sum), "summer sunset={ss_sum}");
        let Some(Sun::Times(sr_win, ss_win)) = sun_minutes(date(Month::December), 31.23, 121.47, 8.0) else { panic!() };
        assert!((6 * 60 + 30..=7 * 60 + 20).contains(&sr_win), "winter sunrise={sr_win}");
        assert!((16 * 60 + 30..=17 * 60 + 30).contains(&ss_win), "winter sunset={ss_win}");
    }
    #[test]
    fn custom_time_is_bounded_and_has_exclusive_end() {
        for bad in ["+1:00", "12:+1", "12:1", "001:00", "12:00:00", " 7:00"] {
            assert_eq!(parse_hhmm_minutes(bad), None);
        }
        assert_eq!(parse_hhmm_minutes("7:00"), Some(420));
        assert!(!is_in_dark_range(0, 0, 0));
        assert!(is_in_dark_range(1439, 1439, 0));
        assert!(!is_in_dark_range(0, 1439, 0));
        let night = date(Month::June).midnight().assume_utc();
        assert_eq!(resolve_at(Some(&json!({"darkStart":"bad","darkEnd":"bad"})), night), "dark");
    }

    #[test]
    fn custom_schedule_tracks_skipped_and_repeated_wall_minutes() {
        let sched = json!({"darkStart":"01:30", "darkEnd":"03:00"});
        let at = |hour, offset| {
            let instant = date(Month::March).with_hms(hour, 30, 0).unwrap().assume_utc();
            resolve_at(Some(&sched), instant.to_offset(UtcOffset::from_hms(offset, 0, 0).unwrap()))
        };
        assert_eq!(at(6, -5), "dark"); // 01:30
        assert_eq!(at(7, -4), "light"); // 03:30 after spring forward
        assert_eq!(at(5, -4), "dark"); // first 01:30
        assert_eq!(at(6, -5), "dark"); // repeated 01:30
    }

    #[test]
    fn invalid_coordinates_and_offsets_fall_back_without_nan_casts() {
        let day = date(Month::June);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 181.0, -181.0] {
            assert_eq!(sun_minutes(day, bad, 0.0, 0.0), None);
            assert_eq!(sun_minutes(day, 0.0, bad, 0.0), None);
            assert_eq!(sun_minutes(day, 0.0, 0.0, bad), None);
        }
        assert_eq!(sun_minutes(day, 90.1, 0.0, 0.0), None);
        for lat in [json!(100), json!("bad")] {
            let sched = json!({"mode":"sun","lat":lat});
            assert_eq!(resolve_at(Some(&sched), day.midnight().assume_utc()), "system");
        }
    }

    #[test]
    fn polar_night_is_distinct_from_polar_day() {
        for lat in [78.0, 90.0] {
            assert_eq!(sun_minutes(date(Month::June), lat, 0.0, 0.0), Some(Sun::Day));
            assert_eq!(sun_minutes(date(Month::December), lat, 0.0, 0.0), Some(Sun::Night));
            assert_eq!(sun_minutes(date(Month::June), -lat, 0.0, 0.0), Some(Sun::Night));
        }
    }

    #[test]
    fn leap_day_fractional_offsets_and_date_line_wrap() {
        let day = Date::from_calendar_date(2024, Month::February, 29).unwrap();
        let times = |offset| {
            let Some(Sun::Times(rise, set)) = sun_minutes(day, 0.0, 0.0, offset) else { panic!() };
            (rise, set)
        };
        let (rise, set) = times(0.0);
        assert_eq!(times(5.75), ((rise + 345) % 1440, (set + 345) % 1440));
        assert_eq!(times(-12.0), ((rise + 720) % 1440, (set + 720) % 1440));
        let now = day.midnight().assume_offset(UtcOffset::from_hms(14, 0, 0).unwrap());
        assert_eq!(resolve_at(Some(&json!({"mode":"sun"})), now), "dark");
    }
}
