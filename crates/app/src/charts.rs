use crate::clash_api::format_rate;
use crate::theme;
use gpui::{IntoElement, ParentElement, PathBuilder, Styled, canvas, div, hsla, point, px};
use std::collections::VecDeque;

const MAX_SAMPLES: usize = 60;

/// Bounded ring buffer of `(upload_bps, download_bps)` telemetry samples.
pub struct TrafficHistory {
    samples: VecDeque<(u64, u64)>,
}

impl Default for TrafficHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficHistory {
    pub fn new() -> Self {
        let mut samples = VecDeque::with_capacity(MAX_SAMPLES);
        for _ in 0..MAX_SAMPLES {
            samples.push_back((0, 0));
        }
        Self { samples }
    }

    pub fn push(&mut self, up_bps: u64, down_bps: u64) {
        if self.samples.len() >= MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back((up_bps, down_bps));
    }

    pub fn snapshot(&self) -> Vec<(u64, u64)> {
        self.samples.iter().copied().collect()
    }

    pub fn peak_bps(&self) -> u64 {
        self.samples
            .iter()
            .map(|(u, d)| (*u).max(*d))
            .max()
            .unwrap_or(0)
            .max(1024)
    }
}

/// GPU-rendered Surge-style live throughput area + line waveform chart.
pub fn throughput_chart(samples: Vec<(u64, u64)>, height_px: f32) -> impl IntoElement {
    let peak = samples
        .iter()
        .map(|(u, d)| (*u).max(*d))
        .max()
        .unwrap_or(0)
        .max(1024);

    let peak_label = format_rate(peak);
    let mid_label = format_rate(peak / 2);

    div()
        .w_full()
        .h(px(height_px))
        .relative()
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let x0 = f32::from(bounds.origin.x);
                    let y0 = f32::from(bounds.origin.y) + 4.0;
                    let w = f32::from(bounds.size.width);
                    let h = (f32::from(bounds.size.height) - 8.0).max(16.0);
                    let max_v = peak as f32;

                    // Horizontal subtle gridlines (theme-adaptive)
                    let mut grid = PathBuilder::stroke(px(1.0));
                    for frac in [0.0f32, 0.5, 1.0] {
                        let gy = y0 + h * frac;
                        grid.move_to(point(px(x0), px(gy)));
                        grid.line_to(point(px(x0 + w), px(gy)));
                    }
                    if let Ok(gp) = grid.build() {
                        let grid_col = if theme::is_light_theme() {
                            hsla(240.0 / 360.0, 0.08, 0.60, 0.22)
                        } else {
                            hsla(240.0 / 360.0, 0.06, 0.45, 0.20)
                        };
                        window.paint_path(gp, grid_col);
                    }

                    let count = samples.len().max(2);
                    let step_x = w / ((count - 1) as f32);

                    let down_pts: Vec<(f32, f32)> = samples
                        .iter()
                        .enumerate()
                        .map(|(i, &(_, d))| {
                            let px_x = x0 + (i as f32) * step_x;
                            let frac = (d as f32 / max_v).clamp(0.0, 1.0);
                            (px_x, y0 + h * (1.0 - frac))
                        })
                        .collect();
                    let up_pts: Vec<(f32, f32)> = samples
                        .iter()
                        .enumerate()
                        .map(|(i, &(u, _))| {
                            let px_x = x0 + (i as f32) * step_x;
                            let frac = (u as f32 / max_v).clamp(0.0, 1.0);
                            (px_x, y0 + h * (1.0 - frac))
                        })
                        .collect();

                    fn trace_smooth_curve(builder: &mut PathBuilder, pts: &[(f32, f32)], move_first: bool) {
                        if pts.is_empty() {
                            return;
                        }
                        if move_first {
                            builder.move_to(point(px(pts[0].0), px(pts[0].1)));
                        } else {
                            builder.line_to(point(px(pts[0].0), px(pts[0].1)));
                        }
                        for i in 1..pts.len() {
                            let prev = pts[i - 1];
                            let cur = pts[i];
                            let mid_x = (prev.0 + cur.0) * 0.5;
                            let mid_y = (prev.1 + cur.1) * 0.5;
                            builder.curve_to(point(px(mid_x), px(mid_y)), point(px(prev.0), px(prev.1)));
                        }
                        if let Some(last) = pts.last() {
                            builder.line_to(point(px(last.0), px(last.1)));
                        }
                    }

                    fn rgba_with_alpha(c: gpui::Rgba, a: u8) -> gpui::Rgba {
                        gpui::rgba((u32::from(c) & 0xffffff00) | (a as u32))
                    }

                    // Download smooth area fill (follows custom accent color!)
                    let mut down_area = PathBuilder::fill();
                    down_area.move_to(point(px(x0), px(y0 + h)));
                    trace_smooth_curve(&mut down_area, &down_pts, false);
                    down_area.line_to(point(px(x0 + w), px(y0 + h)));
                    down_area.close();
                    if let Ok(path) = down_area.build() {
                        window.paint_path(path, rgba_with_alpha(theme::sys_blue(), 0x2c));
                    }

                    // Upload smooth area fill
                    let mut up_area = PathBuilder::fill();
                    up_area.move_to(point(px(x0), px(y0 + h)));
                    trace_smooth_curve(&mut up_area, &up_pts, false);
                    up_area.line_to(point(px(x0 + w), px(y0 + h)));
                    up_area.close();
                    if let Ok(path) = up_area.build() {
                        window.paint_path(path, rgba_with_alpha(theme::sys_green(), 0x22));
                    }

                    // Download smooth stroke
                    let mut down_line = PathBuilder::stroke(px(2.0));
                    trace_smooth_curve(&mut down_line, &down_pts, true);
                    if let Ok(path) = down_line.build() {
                        window.paint_path(path, theme::sys_blue());
                    }

                    // Upload smooth stroke
                    let mut up_line = PathBuilder::stroke(px(1.5));
                    trace_smooth_curve(&mut up_line, &up_pts, true);
                    if let Ok(path) = up_line.build() {
                        window.paint_path(path, theme::sys_green());
                    }

                    // Live glowing endpoint dots when traffic is active
                    if let (Some(&(lu, ld)), Some(&(dx, dy)), Some(&(ux, uy))) =
                        (samples.last(), down_pts.last(), up_pts.last())
                    {
                        if ld > 0 {
                            window.paint_quad(gpui::fill(
                                gpui::Bounds::centered_at(point(px(dx), px(dy)), gpui::size(px(10.0), px(10.0))),
                                rgba_with_alpha(theme::sys_blue(), 0x44),
                            ).corner_radii(gpui::Corners::all(px(5.0))));
                            window.paint_quad(gpui::fill(
                                gpui::Bounds::centered_at(point(px(dx), px(dy)), gpui::size(px(5.0), px(5.0))),
                                theme::sys_blue(),
                            ).corner_radii(gpui::Corners::all(px(2.5))));
                        }
                        if lu > 0 {
                            window.paint_quad(gpui::fill(
                                gpui::Bounds::centered_at(point(px(ux), px(uy)), gpui::size(px(9.0), px(9.0))),
                                rgba_with_alpha(theme::sys_green(), 0x40),
                            ).corner_radii(gpui::Corners::all(px(4.5))));
                            window.paint_quad(gpui::fill(
                                gpui::Bounds::centered_at(point(px(ux), px(uy)), gpui::size(px(4.5), px(4.5))),
                                theme::sys_green(),
                            ).corner_radii(gpui::Corners::all(px(2.25))));
                        }
                    }
                },
            )
            .size_full(),
        )
        .child(
            div()
                .absolute()
                .top(px(2.0))
                .right(px(4.0))
                .font_family(crate::components::mono_font())
                .text_xs()
                .text_color(theme::text_tertiary())
                .child(peak_label),
        )
        .child(
            div()
                .absolute()
                .top(px(height_px * 0.5 - 8.0))
                .right(px(4.0))
                .font_family(crate::components::mono_font())
                .text_xs()
                .text_color(theme::text_tertiary())
                .child(mid_label),
        )
}
