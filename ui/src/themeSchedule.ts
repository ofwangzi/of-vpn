import type { ThemeSchedule } from './backend';
import type { Mode } from './theme';

export const DEFAULT_THEME_SCHEDULE: ThemeSchedule = {
  mode: 'custom',
  darkStart: '19:00',
  darkEnd: '07:00',
  lat: null,
  lon: null,
  city: null,
};

export interface SunCityPreset {
  id: string;
  label: string;
  lat: number | null;
  lon: number | null;
}

/** 常用城市离线坐标预设（不调用任何在线定位接口）；「自动估算」按系统本地时区推算经度。 */
export const SUN_CITY_PRESETS: SunCityPreset[] = [
  { id: 'auto', label: '自动按时区估算', lat: null, lon: null },
  { id: '北京', label: '北京', lat: 39.90, lon: 116.41 },
  { id: '上海', label: '上海', lat: 31.23, lon: 121.47 },
  { id: '广州', label: '广州', lat: 23.13, lon: 113.26 },
  { id: '深圳', label: '深圳', lat: 22.54, lon: 114.06 },
  { id: '成都', label: '成都', lat: 30.57, lon: 104.07 },
  { id: '杭州', label: '杭州', lat: 30.27, lon: 120.15 },
  { id: '香港', label: '香港', lat: 22.32, lon: 114.17 },
  { id: '台北', label: '台北', lat: 25.03, lon: 121.56 },
  { id: '东京', label: '东京', lat: 35.68, lon: 139.65 },
  { id: '新加坡', label: '新加坡', lat: 1.35, lon: 103.82 },
  { id: '伦敦', label: '伦敦', lat: 51.51, lon: -0.13 },
  { id: '纽约', label: '纽约', lat: 40.71, lon: -74.01 },
];

export function parseHhmm(s: string): number | null {
  const m = /^(\d{2}):(\d{2})$/.exec(s.trim());
  if (!m) return null;
  const hh = Number(m[1]);
  const mm = Number(m[2]);
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
  return hh * 60 + mm;
}

export function fmtMinutes(min: number): string {
  const norm = ((Math.round(min) % 1440) + 1440) % 1440;
  const hh = String(Math.floor(norm / 60)).padStart(2, '0');
  const mm = String(norm % 60).padStart(2, '0');
  return `${hh}:${mm}`;
}

export function isInDarkRange(nowMin: number, darkStart: number, darkEnd: number): boolean {
  if (darkStart === darkEnd) return false;
  if (darkStart < darkEnd) return nowMin >= darkStart && nowMin < darkEnd;
  return nowMin >= darkStart || nowMin < darkEnd;
}

/** 离线 NOAA 太阳高度角公式，计算给定日期与经纬度的本地日出/日落分钟数（0..1439）。 */
export function computeSunTimes(
  date: Date,
  lat: number,
  lon: number,
  tzHours = -date.getTimezoneOffset() / 60,
): { sunriseMin: number; sunsetMin: number; allDay?: Mode } {
  // Compare calendar dates, independent of any DST changes since January 1.
  const year = date.getFullYear();
  const start = Date.UTC(year, 0, 1);
  const today = Date.UTC(year, date.getMonth(), date.getDate());
  const gamma = 2 * Math.PI * (today - start) / (Date.UTC(year + 1, 0, 1) - start);
  const eqtime = 229.18 * (
    0.000075
    + 0.001868 * Math.cos(gamma)
    - 0.032077 * Math.sin(gamma)
    - 0.014615 * Math.cos(2 * gamma)
    - 0.040849 * Math.sin(2 * gamma)
  );
  const decl = 0.006918
    - 0.399912 * Math.cos(gamma)
    + 0.070257 * Math.sin(gamma)
    - 0.006758 * Math.cos(2 * gamma)
    + 0.000907 * Math.sin(2 * gamma)
    - 0.002697 * Math.cos(3 * gamma)
    + 0.00148 * Math.sin(3 * gamma);
  const latRad = (lat * Math.PI) / 180;
  const zenith = (90.833 * Math.PI) / 180;
  const cosHa = (Math.cos(zenith) / (Math.cos(latRad) * Math.cos(decl))) - Math.tan(latRad) * Math.tan(decl);
  const clamped = Math.max(-1, Math.min(1, cosHa));
  const haDeg = (Math.acos(clamped) * 180) / Math.PI;
  const mod1440 = (x: number) => ((Math.round(x) % 1440) + 1440) % 1440;
  const sunriseMin = mod1440(720 - 4 * (lon + haDeg) - eqtime + tzHours * 60);
  const sunsetMin = mod1440(720 - 4 * (lon - haDeg) - eqtime + tzHours * 60);
  // Like the shell, distinguish polar night from continuous daylight even
  // when rounding both transitions to the same minute.
  if (sunriseMin === sunsetMin) return { sunriseMin, sunsetMin, allDay: haDeg < 90 ? 'dark' : 'light' };
  return { sunriseMin, sunsetMin };
}

export function resolveAutoTheme(
  schedule: ThemeSchedule | null | undefined,
  now: Date = new Date(),
  tzHours: number = -now.getTimezoneOffset() / 60,
): { mode: Mode; sunrise: string; sunset: string } {
  const s = schedule ?? DEFAULT_THEME_SCHEDULE;
  const lat = typeof s.lat === 'number' && Number.isFinite(s.lat) ? s.lat : 31.23;
  const lon = typeof s.lon === 'number' && Number.isFinite(s.lon) ? s.lon : tzHours * 15;
  const { sunriseMin, sunsetMin, allDay } = computeSunTimes(now, lat, lon, tzHours);
  const nowMin = now.getHours() * 60 + now.getMinutes();

  if (s.mode === 'sun') {
    if (allDay) return { mode: allDay, sunrise: '—', sunset: '—' };
    const dark = isInDarkRange(nowMin, sunsetMin, sunriseMin);
    return { mode: dark ? 'dark' : 'light', sunrise: fmtMinutes(sunriseMin), sunset: fmtMinutes(sunsetMin) };
  }
  const start = parseHhmm(s.darkStart) ?? 19 * 60;
  const end = parseHhmm(s.darkEnd) ?? 7 * 60;
  const dark = isInDarkRange(nowMin, start, end);
  return { mode: dark ? 'dark' : 'light', sunrise: fmtMinutes(sunriseMin), sunset: fmtMinutes(sunsetMin) };
}
