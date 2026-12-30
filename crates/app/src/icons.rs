use gpui::{IntoElement, PathBuilder, Pixels, Rgba, Styled, canvas, point, px};

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Overview,
    Activity,
    Policy,
    Apps,
    Rules,
    Modules,
    Capture,
    Dns,
    Shield,
    Search,
    Zap,
    Copy,
    Play,
    Pause,
    Plus,
    ChevronDown,
    Check,
    Trash,
    Logs,
    Sun,
    Moon,
    Folder,
    Toolkit,
    Command,
    Palette,
    SidebarToggle,
    Image,
    Sparkles,
    ArrowUp,
    ArrowDown,
}

/// Crisp SF-Symbols-style / Comic-friendly linear vector icon rendered on the GPU via `PathBuilder`.
pub fn icon(kind: IconKind, size_px: f32, color: Rgba) -> impl IntoElement {
    let sz = px(size_px);
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let x = f32::from(bounds.origin.x);
            let y = f32::from(bounds.origin.y);
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            let p = |nx: f32, ny: f32| point(px(x + nx * w), px(y + ny * h));
            let sw = px((size_px * 0.115).clamp(1.45, 2.2));
            let stroke = |b: &mut PathBuilder, window: &mut gpui::Window| {
                let path = std::mem::replace(b, PathBuilder::stroke(sw));
                if let Ok(built) = path.build() {
                    window.paint_path(built, color);
                }
            };

            let mut b = PathBuilder::stroke(sw);
            match kind {
                IconKind::Overview => {
                    // Dashboard gauge arc + needle
                    b.move_to(p(0.15, 0.72));
                    b.curve_to(p(0.5, 0.2), p(0.15, 0.2));
                    b.curve_to(p(0.85, 0.72), p(0.85, 0.2));
                    b.move_to(p(0.5, 0.7));
                    b.line_to(p(0.72, 0.4));
                    stroke(&mut b, window);
                }
                IconKind::Activity => {
                    // Pulse line
                    b.move_to(p(0.08, 0.52));
                    b.line_to(p(0.28, 0.52));
                    b.line_to(p(0.4, 0.18));
                    b.line_to(p(0.58, 0.84));
                    b.line_to(p(0.72, 0.52));
                    b.line_to(p(0.92, 0.52));
                    stroke(&mut b, window);
                }
                IconKind::Policy => {
                    // Forked routing arrows
                    b.move_to(p(0.14, 0.5));
                    b.line_to(p(0.46, 0.5));
                    b.line_to(p(0.82, 0.24));
                    b.move_to(p(0.46, 0.5));
                    b.line_to(p(0.82, 0.76));
                    b.move_to(p(0.66, 0.22));
                    b.line_to(p(0.84, 0.22));
                    b.line_to(p(0.84, 0.4));
                    b.move_to(p(0.66, 0.78));
                    b.line_to(p(0.84, 0.78));
                    b.line_to(p(0.84, 0.6));
                    stroke(&mut b, window);
                }
                IconKind::Apps => {
                    // 2x2 rounded app grid
                    add_rect(&mut b, x + 0.14 * w, y + 0.14 * h, 0.28 * w, 0.28 * h);
                    add_rect(&mut b, x + 0.58 * w, y + 0.14 * h, 0.28 * w, 0.28 * h);
                    add_rect(&mut b, x + 0.14 * w, y + 0.58 * h, 0.28 * w, 0.28 * h);
                    add_rect(&mut b, x + 0.58 * w, y + 0.58 * h, 0.28 * w, 0.28 * h);
                    stroke(&mut b, window);
                }
                IconKind::Rules => {
                    // Ordered rule lines
                    b.move_to(p(0.16, 0.26));
                    b.line_to(p(0.84, 0.26));
                    b.move_to(p(0.16, 0.5));
                    b.line_to(p(0.68, 0.5));
                    b.move_to(p(0.16, 0.74));
                    b.line_to(p(0.84, 0.74));
                    stroke(&mut b, window);
                }
                IconKind::Modules => {
                    // Cube / module box
                    b.move_to(p(0.5, 0.12));
                    b.line_to(p(0.86, 0.32));
                    b.line_to(p(0.86, 0.68));
                    b.line_to(p(0.5, 0.88));
                    b.line_to(p(0.14, 0.68));
                    b.line_to(p(0.14, 0.32));
                    b.close();
                    b.move_to(p(0.14, 0.32));
                    b.line_to(p(0.5, 0.52));
                    b.line_to(p(0.86, 0.32));
                    b.move_to(p(0.5, 0.52));
                    b.line_to(p(0.5, 0.88));
                    stroke(&mut b, window);
                }
                IconKind::Capture => {
                    // Bug / inspector diamond with side legs
                    b.move_to(p(0.5, 0.14));
                    b.line_to(p(0.8, 0.5));
                    b.line_to(p(0.5, 0.86));
                    b.line_to(p(0.2, 0.5));
                    b.close();
                    b.move_to(p(0.1, 0.32));
                    b.line_to(p(0.28, 0.4));
                    b.move_to(p(0.9, 0.32));
                    b.line_to(p(0.72, 0.4));
                    b.move_to(p(0.1, 0.68));
                    b.line_to(p(0.28, 0.6));
                    b.move_to(p(0.9, 0.68));
                    b.line_to(p(0.72, 0.6));
                    stroke(&mut b, window);
                }
                IconKind::Dns => {
                    // Globe wireframe
                    add_circle_approx(&mut b, x + 0.5 * w, y + 0.5 * h, 0.36 * w);
                    b.move_to(p(0.14, 0.5));
                    b.line_to(p(0.86, 0.5));
                    b.move_to(p(0.5, 0.14));
                    b.curve_to(p(0.5, 0.86), p(0.26, 0.5));
                    b.move_to(p(0.5, 0.14));
                    b.curve_to(p(0.5, 0.86), p(0.74, 0.5));
                    stroke(&mut b, window);
                }
                IconKind::Shield => {
                    b.move_to(p(0.5, 0.12));
                    b.line_to(p(0.84, 0.26));
                    b.line_to(p(0.78, 0.64));
                    b.line_to(p(0.5, 0.88));
                    b.line_to(p(0.22, 0.64));
                    b.line_to(p(0.16, 0.26));
                    b.close();
                    stroke(&mut b, window);
                }
                IconKind::Search => {
                    add_circle_approx(&mut b, x + 0.44 * w, y + 0.44 * h, 0.26 * w);
                    b.move_to(p(0.64, 0.64));
                    b.line_to(p(0.86, 0.86));
                    stroke(&mut b, window);
                }
                IconKind::Zap => {
                    b.move_to(p(0.56, 0.1));
                    b.line_to(p(0.22, 0.54));
                    b.line_to(p(0.5, 0.54));
                    b.line_to(p(0.42, 0.9));
                    b.line_to(p(0.78, 0.44));
                    b.line_to(p(0.5, 0.44));
                    b.close();
                    stroke(&mut b, window);
                }
                IconKind::Copy => {
                    add_rect(&mut b, x + 0.32 * w, y + 0.32 * h, 0.52 * w, 0.52 * h);
                    b.move_to(p(0.28, 0.68));
                    b.line_to(p(0.16, 0.68));
                    b.line_to(p(0.16, 0.16));
                    b.line_to(p(0.68, 0.16));
                    b.line_to(p(0.68, 0.28));
                    stroke(&mut b, window);
                }
                IconKind::Play => {
                    b.move_to(p(0.26, 0.18));
                    b.line_to(p(0.82, 0.5));
                    b.line_to(p(0.26, 0.82));
                    b.close();
                    stroke(&mut b, window);
                }
                IconKind::Pause => {
                    b.move_to(p(0.32, 0.2));
                    b.line_to(p(0.32, 0.8));
                    b.move_to(p(0.68, 0.2));
                    b.line_to(p(0.68, 0.8));
                    stroke(&mut b, window);
                }
                IconKind::Plus => {
                    b.move_to(p(0.5, 0.18));
                    b.line_to(p(0.5, 0.82));
                    b.move_to(p(0.18, 0.5));
                    b.line_to(p(0.82, 0.5));
                    stroke(&mut b, window);
                }
                IconKind::ChevronDown => {
                    b.move_to(p(0.22, 0.36));
                    b.line_to(p(0.5, 0.66));
                    b.line_to(p(0.78, 0.36));
                    stroke(&mut b, window);
                }
                IconKind::Check => {
                    b.move_to(p(0.18, 0.52));
                    b.line_to(p(0.4, 0.76));
                    b.line_to(p(0.84, 0.24));
                    stroke(&mut b, window);
                }
                IconKind::Trash => {
                    b.move_to(p(0.18, 0.26));
                    b.line_to(p(0.82, 0.26));
                    b.move_to(p(0.38, 0.26));
                    b.line_to(p(0.38, 0.14));
                    b.line_to(p(0.62, 0.14));
                    b.line_to(p(0.62, 0.26));
                    b.move_to(p(0.26, 0.26));
                    b.line_to(p(0.3, 0.86));
                    b.line_to(p(0.7, 0.86));
                    b.line_to(p(0.74, 0.26));
                    stroke(&mut b, window);
                }
                IconKind::Logs => {
                    add_rect(&mut b, x + 0.1 * w, y + 0.16 * h, 0.8 * w, 0.68 * h);
                    b.move_to(p(0.26, 0.4));
                    b.line_to(p(0.42, 0.52));
                    b.line_to(p(0.26, 0.64));
                    b.move_to(p(0.5, 0.64));
                    b.line_to(p(0.72, 0.64));
                    stroke(&mut b, window);
                }
                IconKind::Sun => {
                    add_circle_approx(&mut b, x + 0.5 * w, y + 0.5 * h, 0.2 * w);
                    for i in 0..8 {
                        let a = (i as f32) * std::f32::consts::FRAC_PI_4;
                        b.move_to(p(0.5 + 0.31 * a.cos(), 0.5 + 0.31 * a.sin()));
                        b.line_to(p(0.5 + 0.42 * a.cos(), 0.5 + 0.42 * a.sin()));
                    }
                    stroke(&mut b, window);
                }
                IconKind::Moon => {
                    b.move_to(p(0.68, 0.2));
                    b.curve_to(p(0.36, 0.78), p(0.14, 0.28));
                    b.curve_to(p(0.84, 0.62), p(0.6, 0.88));
                    b.curve_to(p(0.68, 0.2), p(0.46, 0.56));
                    stroke(&mut b, window);
                }
                IconKind::Folder => {
                    b.move_to(p(0.12, 0.26));
                    b.line_to(p(0.4, 0.26));
                    b.line_to(p(0.5, 0.38));
                    b.line_to(p(0.88, 0.38));
                    b.line_to(p(0.88, 0.8));
                    b.line_to(p(0.12, 0.8));
                    b.close();
                    stroke(&mut b, window);
                }
                IconKind::Toolkit => {
                    // Clean Swiss-knife wrench / terminal diamond icon
                    add_rect(&mut b, x + 0.14 * w, y + 0.18 * h, 0.72 * w, 0.64 * h);
                    b.move_to(p(0.28, 0.42));
                    b.line_to(p(0.42, 0.54));
                    b.line_to(p(0.28, 0.66));
                    b.move_to(p(0.52, 0.66));
                    b.line_to(p(0.72, 0.66));
                    b.move_to(p(0.58, 0.36));
                    b.line_to(p(0.72, 0.36));
                    stroke(&mut b, window);
                }
                IconKind::Command => {
                    // Compact macOS Command glyph approximation
                    add_rect(&mut b, x + 0.34 * w, y + 0.34 * h, 0.32 * w, 0.32 * h);
                    add_rect(&mut b, x + 0.14 * w, y + 0.14 * h, 0.2 * w, 0.2 * h);
                    add_rect(&mut b, x + 0.66 * w, y + 0.14 * h, 0.2 * w, 0.2 * h);
                    add_rect(&mut b, x + 0.14 * w, y + 0.66 * h, 0.2 * w, 0.2 * h);
                    add_rect(&mut b, x + 0.66 * w, y + 0.66 * h, 0.2 * w, 0.2 * h);
                    stroke(&mut b, window);
                }
                IconKind::Palette => {
                    add_circle_approx(&mut b, x + 0.5 * w, y + 0.5 * h, 0.38 * w);
                    add_circle_approx(&mut b, x + 0.36 * w, y + 0.36 * h, 0.06 * w);
                    add_circle_approx(&mut b, x + 0.58 * w, y + 0.32 * h, 0.06 * w);
                    add_circle_approx(&mut b, x + 0.68 * w, y + 0.52 * h, 0.06 * w);
                    add_circle_approx(&mut b, x + 0.36 * w, y + 0.6 * h, 0.06 * w);
                    stroke(&mut b, window);
                }
                IconKind::SidebarToggle => {
                    add_rect(&mut b, x + 0.12 * w, y + 0.16 * h, 0.76 * w, 0.68 * h);
                    b.move_to(p(0.36, 0.16));
                    b.line_to(p(0.36, 0.84));
                    stroke(&mut b, window);
                }
                IconKind::Image => {
                    add_rect(&mut b, x + 0.12 * w, y + 0.18 * h, 0.76 * w, 0.64 * h);
                    add_circle_approx(&mut b, x + 0.32 * w, y + 0.38 * h, 0.07 * w);
                    b.move_to(p(0.16, 0.76));
                    b.line_to(p(0.42, 0.5));
                    b.line_to(p(0.6, 0.66));
                    b.line_to(p(0.74, 0.52));
                    b.line_to(p(0.86, 0.74));
                    stroke(&mut b, window);
                }
                IconKind::Sparkles => {
                    b.move_to(p(0.5, 0.12));
                    b.line_to(p(0.58, 0.42));
                    b.line_to(p(0.88, 0.5));
                    b.line_to(p(0.58, 0.58));
                    b.line_to(p(0.5, 0.88));
                    b.line_to(p(0.42, 0.58));
                    b.line_to(p(0.12, 0.5));
                    b.line_to(p(0.42, 0.42));
                    b.close();
                    stroke(&mut b, window);
                }
                IconKind::ArrowUp => {
                    b.move_to(p(0.5, 0.82));
                    b.line_to(p(0.5, 0.2));
                    b.move_to(p(0.24, 0.46));
                    b.line_to(p(0.5, 0.2));
                    b.line_to(p(0.76, 0.46));
                    stroke(&mut b, window);
                }
                IconKind::ArrowDown => {
                    b.move_to(p(0.5, 0.18));
                    b.line_to(p(0.5, 0.8));
                    b.move_to(p(0.24, 0.54));
                    b.line_to(p(0.5, 0.8));
                    b.line_to(p(0.76, 0.54));
                    stroke(&mut b, window);
                }
            }
        },
    )
    .w(sz)
    .h(sz)
    .flex_shrink_0()
}

fn add_rect(b: &mut PathBuilder, x: f32, y: f32, w: f32, h: f32) {
    b.move_to(point(px(x), px(y)));
    b.line_to(point(px(x + w), px(y)));
    b.line_to(point(px(x + w), px(y + h)));
    b.line_to(point(px(x), px(y + h)));
    b.close();
}

fn add_circle_approx(b: &mut PathBuilder, cx: f32, cy: f32, r: f32) {
    let segs = 12;
    for i in 0..segs {
        let a = (i as f32) / (segs as f32) * std::f32::consts::TAU;
        let pt = point(px(cx + r * a.cos()), px(cy + r * a.sin()));
        if i == 0 {
            b.move_to(pt);
        } else {
            b.line_to(pt);
        }
    }
    b.close();
}

#[allow(dead_code)]
fn _unused(_p: Pixels) {}
