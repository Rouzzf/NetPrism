use crate::icons::{IconKind, icon};
use crate::theme;
use gpui::{
    App, Bounds, ClickEvent, ClipboardItem, Context, ElementInputHandler, EntityInputHandler,
    FocusHandle, Focusable, FontWeight, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Pixels, Point, Render, Rgba, SharedString, StatefulInteractiveElement, Styled,
    UTF16Selection, Window, canvas, div, px, rgb,
};
use std::ops::Range;

pub fn mono_font() -> &'static str {
    if cfg!(target_os = "windows") {
        "Consolas"
    } else {
        "Menlo"
    }
}

type SubmitHandler = Box<dyn Fn(&str, &mut Window, &mut App) + 'static>;

/// Native GPUI editable single-line text field with full **macOS / Windows CJK IME support**
/// (`EntityInputHandler`), UTF-8/UTF-16 safe offsets, focus ring, clipboard copy/paste, and submit.
pub struct TextField {
    value: String,
    placeholder: SharedString,
    focus_handle: FocusHandle,
    cursor_byte: usize,
    marked_range: Option<Range<usize>>,
    on_submit: Option<SubmitHandler>,
}

impl TextField {
    pub fn new(
        placeholder: impl Into<SharedString>,
        initial: impl Into<String>,
        cx: &mut Context<Self>,
    ) -> Self {
        let value = initial.into();
        let cursor_byte = value.len();
        Self {
            value,
            placeholder: placeholder.into(),
            focus_handle: cx.focus_handle(),
            cursor_byte,
            marked_range: None,
            on_submit: None,
        }
    }

    #[allow(dead_code)]
    pub fn with_submit(
        mut self,
        handler: impl Fn(&str, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_submit = Some(Box::new(handler));
        self
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.value.clear();
        self.cursor_byte = 0;
        self.marked_range = None;
        cx.notify();
    }

    pub fn set_value(&mut self, value: impl Into<String>, cx: &mut Context<Self>) {
        self.value = value.into();
        self.cursor_byte = self.value.len();
        self.marked_range = None;
        cx.notify();
    }

    fn clamp_cursor(&mut self) {
        if self.cursor_byte > self.value.len() {
            self.cursor_byte = self.value.len();
        }
        while !self.value.is_char_boundary(self.cursor_byte) && self.cursor_byte > 0 {
            self.cursor_byte -= 1;
        }
    }

    fn insert_text(&mut self, text: &str) {
        self.clamp_cursor();
        let clean: String = text.chars().filter(|c| *c != '\n' && *c != '\r').collect();
        self.value.insert_str(self.cursor_byte, &clean);
        self.cursor_byte += clean.len();
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;
        let mods = &ks.modifiers;
        let cmd_or_ctrl = mods.platform || mods.control;
        let key = ks.key.as_str();

        self.clamp_cursor();

        if cmd_or_ctrl {
            match key {
                "v" => {
                    if let Some(item) = cx.read_from_clipboard() {
                        if let Some(text) = item.text() {
                            self.insert_text(&text);
                            self.marked_range = None;
                            cx.notify();
                        }
                    }
                    return;
                }
                "c" => {
                    cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                    return;
                }
                "x" => {
                    cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                    self.value.clear();
                    self.cursor_byte = 0;
                    self.marked_range = None;
                    cx.notify();
                    return;
                }
                "a" => {
                    self.cursor_byte = self.value.len();
                    cx.notify();
                    return;
                }
                "backspace" => {
                    self.value.clear();
                    self.cursor_byte = 0;
                    self.marked_range = None;
                    cx.notify();
                    return;
                }
                _ => return,
            }
        }

        // Ignore raw character keys while IME composition is active (handled via EntityInputHandler).
        if self.marked_range.is_some() && !matches!(key, "escape" | "enter") {
            return;
        }

        match key {
            "backspace" => {
                if self.cursor_byte > 0 {
                    let prev = prev_char_boundary(&self.value, self.cursor_byte);
                    self.value.replace_range(prev..self.cursor_byte, "");
                    self.cursor_byte = prev;
                    cx.notify();
                }
            }
            "delete" => {
                if self.cursor_byte < self.value.len() {
                    let next = next_char_boundary(&self.value, self.cursor_byte);
                    self.value.replace_range(self.cursor_byte..next, "");
                    cx.notify();
                }
            }
            "left" => {
                if self.cursor_byte > 0 {
                    self.cursor_byte = prev_char_boundary(&self.value, self.cursor_byte);
                    cx.notify();
                }
            }
            "right" => {
                if self.cursor_byte < self.value.len() {
                    self.cursor_byte = next_char_boundary(&self.value, self.cursor_byte);
                    cx.notify();
                }
            }
            "home" => {
                self.cursor_byte = 0;
                cx.notify();
            }
            "end" => {
                self.cursor_byte = self.value.len();
                cx.notify();
            }
            "enter" => {
                self.marked_range = None;
                if let Some(handler) = self.on_submit.take() {
                    let val = self.value.clone();
                    handler(&val, window, cx);
                    self.on_submit = Some(handler);
                }
            }
            "escape" => {
                self.marked_range = None;
                window.blur(cx);
                cx.notify();
            }
            "space" => {
                self.insert_text(" ");
                cx.notify();
            }
            _ => {
                if let Some(ch) = &ks.key_char {
                    if !ch.is_empty() && ch.chars().all(|c| !c.is_control()) {
                        self.insert_text(ch);
                        cx.notify();
                    }
                } else if key.chars().count() == 1 && key.chars().all(|c| !c.is_control()) {
                    let ch = if mods.shift {
                        key.to_uppercase()
                    } else {
                        key.to_string()
                    };
                    self.insert_text(&ch);
                    cx.notify();
                }
            }
        }
    }
}

impl EntityInputHandler for TextField {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let start = utf16_to_utf8(&self.value, range_utf16.start);
        let end = utf16_to_utf8(&self.value, range_utf16.end).max(start);
        *adjusted_range = Some(utf8_to_utf16(&self.value, start)..utf8_to_utf16(&self.value, end));
        Some(self.value[start..end].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let pos = utf8_to_utf16(&self.value, self.cursor_byte);
        Some(UTF16Selection {
            range: pos..pos,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|r| utf8_to_utf16(&self.value, r.start)..utf8_to_utf16(&self.value, r.end))
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let replace_range = if let Some(r16) = range_utf16 {
            let s = utf16_to_utf8(&self.value, r16.start);
            let e = utf16_to_utf8(&self.value, r16.end).max(s);
            s..e
        } else if let Some(marked) = self.marked_range.take() {
            marked
        } else {
            self.clamp_cursor();
            self.cursor_byte..self.cursor_byte
        };

        let clean: String = text.chars().filter(|c| *c != '\n' && *c != '\r').collect();
        self.value.replace_range(replace_range.clone(), &clean);
        self.cursor_byte = replace_range.start + clean.len();
        self.marked_range = None;
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let replace_range = if let Some(r16) = range_utf16 {
            let s = utf16_to_utf8(&self.value, r16.start);
            let e = utf16_to_utf8(&self.value, r16.end).max(s);
            s..e
        } else if let Some(marked) = self.marked_range.take() {
            marked
        } else {
            self.clamp_cursor();
            self.cursor_byte..self.cursor_byte
        };

        let clean: String = new_text
            .chars()
            .filter(|c| *c != '\n' && *c != '\r')
            .collect();
        self.value.replace_range(replace_range.clone(), &clean);
        let mark_start = replace_range.start;
        let mark_end = mark_start + clean.len();
        self.marked_range = if clean.is_empty() {
            None
        } else {
            Some(mark_start..mark_end)
        };
        if let Some(sel) = new_selected_range_utf16 {
            self.cursor_byte = utf16_to_utf8(&self.value[mark_start..], sel.end) + mark_start;
        } else {
            self.cursor_byte = mark_end;
        }
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(element_bounds)
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(utf8_to_utf16(&self.value, self.cursor_byte))
    }
}

fn utf8_to_utf16(s: &str, byte_idx: usize) -> usize {
    let clamped = byte_idx.min(s.len());
    let mut end = clamped;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].encode_utf16().count()
}

fn utf16_to_utf8(s: &str, utf16_idx: usize) -> usize {
    let mut units = 0;
    for (byte_idx, ch) in s.char_indices() {
        if units >= utf16_idx {
            return byte_idx;
        }
        units += ch.len_utf16();
    }
    s.len()
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.saturating_sub(1);
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = (idx + 1).min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

impl Focusable for TextField {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus_handle.is_focused(window);
        self.clamp_cursor();
        let entity = cx.entity().clone();
        let focus_handle_for_input = self.focus_handle.clone();

        let content = if self.value.is_empty() {
            div()
                .flex()
                .flex_row()
                .items_center()
                .when_el(focused, |el| {
                    el.child(
                        div()
                            .w(px(1.5))
                            .h(px(14.0))
                            .mr(px(1.0))
                            .bg(theme::sys_blue()),
                    )
                })
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(self.placeholder.clone()),
                )
        } else if focused {
            let before = self.value[..self.cursor_byte].to_string();
            let after = self.value[self.cursor_byte..].to_string();
            let has_mark = self.marked_range.is_some();
            div()
                .flex()
                .flex_row()
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .text_color(if has_mark {
                            theme::sys_teal()
                        } else {
                            theme::text_primary()
                        })
                        .child(before),
                )
                .child(div().w(px(1.5)).h(px(14.0)).bg(theme::sys_blue()))
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_primary())
                        .child(after),
                )
        } else {
            div()
                .flex()
                .flex_row()
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_primary())
                        .child(self.value.clone()),
                )
        };

        div()
            .id(SharedString::from(format!("tf-{}", self.placeholder)))
            .relative()
            .track_focus(&self.focus_handle)
            .w_full()
            .h(px(30.0))
            .px_2p5()
            .rounded_md()
            .bg(theme::bg_input())
            .border_1()
            .border_color(if focused {
                theme::border_focus()
            } else {
                theme::border_hairline()
            })
            .flex()
            .flex_row()
            .items_center()
            .cursor_text()
            .on_click(cx.listener(|this, _, window, cx| {
                window.focus(&this.focus_handle, cx);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        window.handle_input(
                            &focus_handle_for_input,
                            ElementInputHandler::new(bounds, entity),
                            cx,
                        );
                    },
                )
                .absolute()
                .inset_0(),
            )
            .child(content)
    }
}

trait WhenEl: Sized {
    fn when_el(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
}
impl<T> WhenEl for T {}

/// Surge / macOS Sonoma-Sequoia pill toggle switch (38×22).
pub fn toggle_switch(
    id: impl Into<SharedString>,
    checked: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let id = id.into();
    div()
        .id(id)
        .w(px(38.0))
        .h(px(22.0))
        .rounded_full()
        .p(px(2.0))
        .bg(if checked {
            theme::sys_green()
        } else {
            theme::bg_switch_off()
        })
        .flex()
        .flex_row()
        .items_center()
        .justify_end()
        .when_el(!checked, |el| el.justify_start())
        .cursor_pointer()
        .flex_shrink_0()
        .on_click(on_click)
        .child(
            div()
                .w(px(18.0))
                .h(px(18.0))
                .rounded_full()
                .bg(rgb(0xffffff))
                .shadow_sm(),
        )
}

/// Surge for Mac 5 / macOS Control Center signature tile:
/// circular filled icon badge, clean active tint, crisp status indicator, full-card click target.
#[allow(clippy::too_many_arguments)]
pub fn control_center_tile(
    id: impl Into<SharedString>,
    ico: IconKind,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    active: bool,
    accent: Rgba,
    active_tint: Rgba,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .flex_1()
        .min_h(px(92.0))
        .p_3p5()
        .rounded_xl()
        .bg(if active {
            active_tint
        } else {
            theme::bg_group()
        })
        .hover(|s| {
            s.bg(if active {
                active_tint
            } else {
                theme::bg_row_hover()
            })
        })
        .border_1()
        .border_color(if active {
            theme::tile_border(accent)
        } else {
            theme::border_hairline()
        })
        .when_el(theme::is_comic_mode(), |el| {
            el.border_2()
                .border_b_4()
                .border_r_2()
                .border_color(theme::comic_ink())
        })
        .when_el(theme::is_light_theme() && !active && !theme::is_comic_mode(), |el| el.shadow_xs())
        .flex()
        .flex_col()
        .justify_between()
        .gap_2p5()
        .cursor_pointer()
        .on_click(on_click)
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .w(px(34.0))
                        .h(px(34.0))
                        .rounded_full()
                        .bg(if active { accent } else { theme::bg_pill() })
                        .when_el(theme::is_comic_mode(), |el| {
                            el.border_2().border_color(theme::comic_ink())
                        })
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(
                            ico,
                            17.0,
                            if active {
                                rgb(0xffffff)
                            } else {
                                theme::text_secondary()
                            },
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .w(px(6.0))
                                .h(px(6.0))
                                .rounded_full()
                                .bg(if active {
                                    accent
                                } else {
                                    theme::text_tertiary()
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(if active {
                                    accent
                                } else {
                                    theme::text_tertiary()
                                })
                                .child(if active { "已开启" } else { "已关闭" }),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_primary())
                        .child(title.into()),
                )
                .child(
                    div()
                        .text_xs()
                        .truncate()
                        .text_color(theme::text_secondary())
                        .child(subtitle.into()),
                ),
        )
}

/// Surge-style clickable outbound selector pill with vector chevron (opens searchable picker).
pub fn outbound_selector_pill(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    accent: Rgba,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .h(px(26.0))
        .px_2p5()
        .rounded_md()
        .bg(theme::bg_pill())
        .hover(|s| s.bg(theme::bg_pill_hover()))
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_row()
        .items_center()
        .gap_1p5()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(accent)
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
        .child(icon(IconKind::ChevronDown, 12.0, theme::text_tertiary()))
}

/// Surge / macOS Settings inset grouped card container.
pub fn inset_group(
    title: impl Into<SharedString>,
    subtitle: Option<SharedString>,
    body: impl IntoElement,
) -> impl IntoElement {
    let title = title.into();
    div()
        .flex()
        .flex_col()
        .gap_1p5()
        .child(
            div()
                .px_1()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .child(title),
                )
                .when_el(subtitle.is_some(), |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(theme::text_tertiary())
                            .child(subtitle.unwrap_or_default()),
                    )
                }),
        )
        .child(
            div()
                .rounded_2xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .when_el(theme::is_comic_mode(), |el| {
                    el.border_2()
                        .border_b_4()
                        .border_r_2()
                        .border_color(theme::comic_ink())
                })
                .when_el(theme::is_light_theme() && !theme::is_comic_mode(), |el| el.shadow_xs())
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(body),
        )
}

/// Single aligned row inside an `inset_group`.
pub fn setting_row(
    title: impl Into<SharedString>,
    desc: Option<SharedString>,
    trailing: impl IntoElement,
    show_divider: bool,
) -> impl IntoElement {
    let title = title.into();
    div()
        .px_3p5()
        .py_2p5()
        .when_el(show_divider, |el| {
            el.border_b_1().border_color(theme::border_hairline())
        })
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .flex_1()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme::text_primary())
                        .child(title),
                )
                .when_el(desc.is_some(), |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(theme::text_tertiary())
                            .child(desc.unwrap_or_default()),
                    )
                }),
        )
        .child(trailing)
}

pub fn pill_badge(label: impl Into<SharedString>, fg: Rgba, bg: Rgba) -> impl IntoElement {
    div()
        .px_2()
        .py(px(2.0))
        .rounded_full()
        .bg(bg)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .child(label.into())
}

pub fn button_primary(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .h(px(32.0))
        .px_3p5()
        .rounded_lg()
        .bg(theme::sys_blue())
        .hover(|s| s.bg(theme::sys_blue_hover()))
        .when_el(theme::is_comic_mode(), |el| {
            el.border_2()
                .border_b_3()
                .border_color(theme::comic_ink())
        })
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme::text_on_accent())
        .cursor_pointer()
        .flex_shrink_0()
        .on_click(on_click)
        .child(label.into())
}

pub fn button_subtle(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .h(px(32.0))
        .px_3()
        .rounded_lg()
        .bg(theme::bg_pill())
        .hover(|s| s.bg(theme::bg_pill_hover()))
        .border_1()
        .border_color(theme::border_hairline())
        .when_el(theme::is_comic_mode(), |el| {
            el.border_2()
                .border_b_3()
                .border_color(theme::comic_ink())
        })
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme::text_primary())
        .cursor_pointer()
        .flex_shrink_0()
        .on_click(on_click)
        .child(label.into())
}

pub fn button_danger_ghost(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .h(px(26.0))
        .px_2()
        .rounded_md()
        .hover(|s| s.bg(theme::bg_danger_hover()))
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .text_xs()
        .text_color(theme::sys_red())
        .cursor_pointer()
        .flex_shrink_0()
        .on_click(on_click)
        .child(label.into())
}
