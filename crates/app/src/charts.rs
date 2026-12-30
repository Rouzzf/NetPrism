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

                    // Download area fill (Apple blue translucent)
                    let mut down_area = PathBuilder::fill();
                    down_area.move_to(point(px(x0), px(y0 + h)));
                    for (i, &(_, d)) in samples.iter().enumerate() {
                        let px_x = x0 + (i as f32) * step_x;
                        let frac = (d as f32 / max_v).clamp(0.0, 1.0);
                        let px_y = y0 + h * (1.0 - frac);
                        down_area.line_to(point(px(px_x), px(px_y)));
                    }
                    down_area.line_to(point(px(x0 + w), px(y0 + h)));
                    down_area.close();
                    if let Ok(path) = down_area.build() {
                        window.paint_path(path, hsla(211.0 / 360.0, 0.98, 0.54, 0.18));
                    }

                    // Upload area fill (Apple green translucent)
                    let mut up_area = PathBuilder::fill();
                    up_area.move_to(point(px(x0), px(y0 + h)));
                    for (i, &(u, _)) in samples.iter().enumerate() {
                        let px_x = x0 + (i as f32) * step_x;
                        let frac = (u as f32 / max_v).clamp(0.0, 1.0);
                        let px_y = y0 + h * (1.0 - frac);
                        up_area.line_to(point(px(px_x), px(px_y)));
                    }
                    up_area.line_to(point(px(x0 + w), px(y0 + h)));
                    up_area.close();
                    if let Ok(path) = up_area.build() {
                        window.paint_path(path, hsla(136.0 / 360.0, 0.65, 0.50, 0.14));
                    }

                    // Download line (system blue)
                    let mut down_line = PathBuilder::stroke(px(1.8));
                    for (i, &(_, d)) in samples.iter().enumerate() {
                        let px_x = x0 + (i as f32) * step_x;
                        let frac = (d as f32 / max_v).clamp(0.0, 1.0);
                        let px_y = y0 + h * (1.0 - frac);
                        if i == 0 {
                            down_line.move_to(point(px(px_x), px(px_y)));
                        } else {
                            down_line.line_to(point(px(px_x), px(px_y)));
                        }
                    }
                    if let Ok(path) = down_line.build() {
                        window.paint_path(path, theme::sys_blue());
                    }

                    // Upload line (system green)
                    let mut up_line = PathBuilder::stroke(px(1.4));
                    for (i, &(u, _)) in samples.iter().enumerate() {
                        let px_x = x0 + (i as f32) * step_x;
                        let frac = (u as f32 / max_v).clamp(0.0, 1.0);
                        let px_y = y0 + h * (1.0 - frac);
                        if i == 0 {
                            up_line.move_to(point(px(px_x), px(px_y)));
                        } else {
                            up_line.line_to(point(px(px_x), px(px_y)));
                        }
                    }
                    if let Ok(path) = up_line.build() {
                        window.paint_path(path, theme::sys_green());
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
