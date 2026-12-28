//! Desktop coordinates are physical pixels. Convert logical sizes only after choosing a display.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl Rect {
    pub fn valid(self) -> bool {
        self.w > 0.0 && self.h > 0.0 && (self.x + self.w).is_finite() && (self.y + self.h).is_finite()
    }

    pub fn center(self) -> (f64, f64) {
        (self.x + self.w / 2.0, self.y + self.h / 2.0)
    }

    pub fn contains(self, (x, y): (f64, f64)) -> bool {
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }

    pub fn clamped(self, area: Rect, margin: f64) -> (i32, i32) {
        (
            clamp_axis(self.x, self.w, area.x, area.w, margin),
            clamp_axis(self.y, self.h, area.y, area.h, margin),
        )
    }
}

fn clamp_axis(pos: f64, size: f64, origin: f64, length: f64, margin: f64) -> i32 {
    // Keep the title bar / near edge reachable even on a screen smaller than the window.
    let slack = (length - size.ceil()).max(0.0);
    let inset = margin.min((slack / 2.0).floor());
    pos.round().clamp(origin + inset, origin + slack - inset) as i32
}

pub fn scale(value: f64) -> f64 {
    if value.is_finite() && value > 0.0 { value } else { 1.0 }
}

#[derive(Clone, Copy, Debug)]
pub struct Display {
    pub bounds: Rect,
    pub work: Rect,
    pub scale: f64,
}

impl Display {
    pub fn new(bounds: Rect, work: Rect, dpi: f64) -> Option<Self> {
        if !bounds.valid() {
            return None;
        }
        // Some platforms report a zero work area during display changes.
        let x = work.x.max(bounds.x);
        let y = work.y.max(bounds.y);
        let clipped = Rect {
            x,
            y,
            w: (work.x + work.w).min(bounds.x + bounds.w) - x,
            h: (work.y + work.h).min(bounds.y + bounds.h) - y,
        };
        let work = if work.valid() && clipped.valid() { clipped } else { bounds };
        Some(Self { bounds, work, scale: scale(dpi) })
    }

    pub fn tray_position(self, icon: Rect, logical_size: (f64, f64)) -> (i32, i32) {
        let area = self.work;
        let gap = (8.0 * self.scale).round();
        let w = (logical_size.0 * self.scale).ceil();
        let h = (logical_size.1 * self.scale).ceil();
        let (cx, cy) = icon.center();
        let mut popup = Rect { x: cx - w / 2.0, y: cy - h / 2.0, w, h };
        if cx < area.x || cx >= area.x + area.w {
            // On a vertical taskbar, center beside the icon instead of above it.
            popup.x = if cx < area.x { icon.x + icon.w + gap } else { icon.x - w - gap };
        } else {
            let above = icon.y - area.y;
            let below = area.y + area.h - icon.y - icon.h;
            popup.y = if above < h + gap && below > above {
                icon.y + icon.h + gap
            } else {
                icon.y - h - gap
            };
        }
        popup.clamped(area, gap)
    }
}

pub fn display_at(displays: &[Display], point: (f64, f64)) -> Option<Display> {
    displays.iter().copied().find(|d| d.bounds.contains(point))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: i32, y: i32, w: i32, h: i32) -> Rect {
        Rect { x: x.into(), y: y.into(), w: w.into(), h: h.into() }
    }

    #[test]
    fn monitor_selection_uses_full_bounds_including_taskbar_and_excludes_far_edges() {
        let left = rect(-1920, -180, 1920, 1080);
        let primary = rect(0, 0, 2560, 1440);
        let displays = [
            Display::new(left, rect(-1920, -180, 1920, 1040), 1.5).unwrap(),
            Display::new(primary, primary, 1.0).unwrap(),
        ];
        assert_eq!(display_at(&displays, (-100.0, 880.0)).unwrap().bounds, left);
        assert_eq!(display_at(&displays, (0.0, 0.0)).unwrap().bounds, primary);
        assert!(display_at(&displays, (2560.0, 100.0)).is_none());
        assert!(display_at(&displays, (f64::NAN, 0.0)).is_none());
    }

    #[test]
    fn tray_respects_work_area_on_all_four_edges() {
        let screen = rect(0, 0, 1000, 800);
        for (work, icon, expected) in [
            (rect(0, 0, 1000, 750), rect(970, 760, 20, 20), (792, 442)),
            (rect(0, 50, 1000, 750), rect(970, 10, 20, 20), (792, 58)),
            (rect(50, 0, 950, 800), rect(10, 390, 20, 20), (58, 250)),
            (rect(0, 0, 950, 800), rect(970, 390, 20, 20), (742, 250)),
        ] {
            let display = Display::new(screen, work, 1.0).unwrap();
            assert_eq!(display.tray_position(icon, (200.0, 300.0)), expected);
        }
    }

    #[test]
    fn target_dpi_scales_size_and_margin_on_negative_display() {
        let display = Display::new(rect(-1800, -200, 1800, 1200), rect(-1800, -200, 1800, 1140), 1.5).unwrap();
        assert_eq!(display.tray_position(rect(-40, 960, 30, 30), (360.0, 560.0)), (-552, 88));
        let display = Display::new(rect(0, 0, 900, 800), rect(0, 0, 900, 800), 1.25).unwrap();
        assert_eq!(display.tray_position(rect(880, 780, 20, 20), (361.0, 301.0)), (438, 393));
    }

    #[test]
    fn mini_to_wide_resize_clamps_without_moving_a_window_that_fits() {
        let area = rect(-1200, -200, 1200, 960);
        assert_eq!(rect(-360, 200, 360, 560).clamped(area, 0.0), (-360, 200));
        assert_eq!(rect(-360, 200, 840, 640).clamped(area, 0.0), (-840, 120));
        assert_eq!(rect(-840, 120, 360, 560).clamped(area, 0.0), (-840, 120));
        assert_eq!(rect(-1350, -300, 840, 640).clamped(area, 0.0), (-1200, -200));
    }

    #[test]
    fn tiny_or_invalid_areas_and_tight_fits_do_not_push_windows_offscreen() {
        let area = rect(-100, 0, 100, 50);
        assert_eq!(rect(20, 20, 100, 80).clamped(area, 8.0), (-100, 0));
        assert_eq!(rect(20, 20, 96, 44).clamped(area, 8.0), (-98, 3));
        assert_eq!(rect(20, 40, 50, 20).clamped(area, 8.0), (-58, 22));
        assert_eq!(rect(20, 20, 50, 20).clamped(rect(-5, 2, 1, 1), 8.0), (-5, 2));
        let empty = rect(0, 0, 0, 1);
        assert!(Display::new(empty, area, 1.0).is_none());
        assert_eq!(Display::new(area, empty, 1.0).unwrap().work, area);
        assert_eq!(Display::new(area, rect(-150, 10, 100, 80), 1.0).unwrap().work, rect(-100, 10, 50, 40));
        for dpi in [f64::NAN, f64::INFINITY, 0.0, -1.0] {
            assert_eq!(scale(dpi), 1.0);
        }
    }
}
