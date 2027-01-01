use crate::icons::{IconKind, icon};
use crate::theme;
use gpui::{
    App, Bounds, ClickEvent, ClipboardItem, Context, ElementInputHandler, EntityInputHandler,
    FocusHandle, Focusable, FontWeight, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Pixels, Point, Render, Rgba, SharedString, StatefulInteractiveElement, Styled,
    UTF16Selection, Window, actions, canvas, div, px, rgb,
};
use std::ops::Range;

actions!(
    netprism_edit,
    [
        EditUndo,
        EditRedo,
        EditCut,
        EditCopy,
        EditPaste,
        EditSelectAll,
    ]
);

pub fn mono_font() -> &'static str {
    if cfg!(target_os = "windows") {
        "Consolas"
    } else {
        "Menlo"
    }
}

type SubmitHandler = Box<dyn Fn(&str, &mut Window, &mut App) + 'static>;

/// UTF-8 / UTF-16 safe editable text buffer with full selection, undo & redo semantics.
#[derive(Debug, Clone)]
pub(crate) struct TextBuffer {
    pub value: String,
    pub cursor_byte: usize,
    pub selection_anchor: Option<usize>,
    undo_stack: Vec<(String, usize)>,
    redo_stack: Vec<(String, usize)>,
    multiline_paste: bool,
}

const MAX_UNDO_STEPS: usize = 32;

impl TextBuffer {
    pub fn new(initial: String) -> Self {
        let len = initial.len();
        Self {
            value: initial,
            cursor_byte: len,
            selection_anchor: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            multiline_paste: false,
        }
    }

    pub fn set_multiline_paste(&mut self, allow: bool) {
        self.multiline_paste = allow;
    }

    fn push_undo(&mut self) {
        if let Some((last_val, _)) = self.undo_stack.last() {
            if *last_val == self.value {
                return;
            }
        }
        self.undo_stack.push((self.value.clone(), self.cursor_byte));
        self.redo_stack.clear();
        if self.undo_stack.len() > MAX_UNDO_STEPS {
            self.undo_stack.remove(0);
        }
    }

    pub fn undo(&mut self) -> bool {
        if let Some((prev_val, prev_cursor)) = self.undo_stack.pop() {
            self.redo_stack.push((self.value.clone(), self.cursor_byte));
            self.value = prev_val;
            self.cursor_byte = prev_cursor;
            self.selection_anchor = None;
            self.clamp_cursor();
            true
        } else {
            false
        }
    }

    pub fn redo(&mut self) -> bool {
        if let Some((next_val, next_cursor)) = self.redo_stack.pop() {
            self.undo_stack.push((self.value.clone(), self.cursor_byte));
            self.value = next_val;
            self.cursor_byte = next_cursor;
            self.selection_anchor = None;
            self.clamp_cursor();
            true
        } else {
            false
        }
    }

    pub fn clamp_cursor(&mut self) {
        if self.cursor_byte > self.value.len() {
            self.cursor_byte = self.value.len();
        }
        while !self.value.is_char_boundary(self.cursor_byte) && self.cursor_byte > 0 {
            self.cursor_byte -= 1;
        }
        if let Some(a) = self.selection_anchor {
            let mut clamped = a.min(self.value.len());
            while !self.value.is_char_boundary(clamped) && clamped > 0 {
                clamped -= 1;
            }
            self.selection_anchor = Some(clamped);
        }
    }

    pub fn selection_range(&self) -> Option<Range<usize>> {
        let anchor = self.selection_anchor?;
        if anchor == self.cursor_byte {
            None
        } else {
            let s = anchor.min(self.cursor_byte).min(self.value.len());
            let e = anchor.max(self.cursor_byte).min(self.value.len());
            Some(s..e)
        }
    }

    pub fn select_all(&mut self) {
        if self.value.is_empty() {
            self.selection_anchor = None;
            self.cursor_byte = 0;
        } else {
            self.selection_anchor = Some(0);
            self.cursor_byte = self.value.len();
        }
    }

    pub fn clear_selection(&mut self) {
        self.selection_anchor = None;
    }

    pub fn clear(&mut self) {
        if !self.value.is_empty() {
            self.push_undo();
        }
        self.value.clear();
        self.cursor_byte = 0;
        self.selection_anchor = None;
    }

    pub fn set_value(&mut self, value: String) {
        self.value = value;
        self.cursor_byte = self.value.len();
        self.selection_anchor = None;
        self.undo_stack.clear();
    }

    pub fn delete_selection(&mut self) -> bool {
        self.clamp_cursor();
        if let Some(range) = self.selection_range() {
            self.push_undo();
            self.value.replace_range(range.clone(), "");
            self.cursor_byte = range.start;
            self.selection_anchor = None;
            true
        } else {
            false
        }
    }

    pub fn insert_text(&mut self, text: &str) {
        self.push_undo();
        if let Some(range) = self.selection_range() {
            self.value.replace_range(range.clone(), "");
            self.cursor_byte = range.start;
            self.selection_anchor = None;
        }
        self.clamp_cursor();
        let clean: String = if self.multiline_paste {
            text.chars().filter(|c| *c != '\r').collect()
        } else {
            text.chars().filter(|c| *c != '\n' && *c != '\r').collect()
        };
        self.value.insert_str(self.cursor_byte, &clean);
        self.cursor_byte += clean.len();
        self.selection_anchor = None;
    }

    pub fn backspace(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.cursor_byte > 0 {
            self.push_undo();
            let prev = prev_char_boundary(&self.value, self.cursor_byte);
            self.value.replace_range(prev..self.cursor_byte, "");
            self.cursor_byte = prev;
            return true;
        }
        false
    }

    pub fn delete(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.cursor_byte < self.value.len() {
            self.push_undo();
            let next = next_char_boundary(&self.value, self.cursor_byte);
            self.value.replace_range(self.cursor_byte..next, "");
            return true;
        }
        false
    }

    pub fn delete_to_start(&mut self) {
        if self.delete_selection() {
            return;
        }
        if self.cursor_byte > 0 {
            self.push_undo();
            self.value.replace_range(0..self.cursor_byte, "");
            self.cursor_byte = 0;
        }
    }

    pub fn delete_word_back(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.cursor_byte == 0 {
            return false;
        }
        self.push_undo();
        let target = prev_word_boundary(&self.value, self.cursor_byte);
        self.value.replace_range(target..self.cursor_byte, "");
        self.cursor_byte = target;
        true
    }

    pub fn move_word_left(&mut self, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor_byte);
            }
        } else {
            self.selection_anchor = None;
        }
        self.cursor_byte = prev_word_boundary(&self.value, self.cursor_byte);
    }

    pub fn move_word_right(&mut self, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor_byte);
            }
        } else {
            self.selection_anchor = None;
        }
        self.cursor_byte = next_word_boundary(&self.value, self.cursor_byte);
    }

    pub fn move_left(&mut self, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor_byte);
            }
            if self.cursor_byte > 0 {
                self.cursor_byte = prev_char_boundary(&self.value, self.cursor_byte);
            }
        } else if let Some(range) = self.selection_range() {
            self.cursor_byte = range.start;
            self.selection_anchor = None;
        } else if self.cursor_byte > 0 {
            self.cursor_byte = prev_char_boundary(&self.value, self.cursor_byte);
        }
    }

    pub fn move_right(&mut self, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor_byte);
            }
            if self.cursor_byte < self.value.len() {
                self.cursor_byte = next_char_boundary(&self.value, self.cursor_byte);
            }
        } else if let Some(range) = self.selection_range() {
            self.cursor_byte = range.end;
            self.selection_anchor = None;
        } else if self.cursor_byte < self.value.len() {
            self.cursor_byte = next_char_boundary(&self.value, self.cursor_byte);
        }
    }

    pub fn move_home(&mut self, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor_byte);
            }
        } else {
            self.selection_anchor = None;
        }
        self.cursor_byte = 0;
    }

    pub fn move_end(&mut self, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor_byte);
            }
        } else {
            self.selection_anchor = None;
        }
        self.cursor_byte = self.value.len();
    }

    pub fn selected_or_all_text(&self) -> String {
        if let Some(r) = self.selection_range() {
            self.value[r].to_string()
        } else {
            self.value.clone()
        }
    }

    pub fn cut_selected_or_all(&mut self) -> String {
        if let Some(r) = self.selection_range() {
            self.push_undo();
            let text = self.value[r.clone()].to_string();
            self.value.replace_range(r.clone(), "");
            self.cursor_byte = r.start;
            self.selection_anchor = None;
            text
        } else {
            let text = self.value.clone();
            self.clear();
            text
        }
    }
}

/// Native GPUI editable single-line text field with full **macOS / Windows CJK IME support**,
/// real text selection (`Cmd+A`, `Shift+Arrows`, double-click), clipboard copy/cut/paste, and submit.
pub struct TextField {
    buf: TextBuffer,
    placeholder: SharedString,
    focus_handle: FocusHandle,
    marked_range: Option<Range<usize>>,
    on_submit: Option<SubmitHandler>,
}

impl TextField {
    pub fn new(
        placeholder: impl Into<SharedString>,
        initial: impl Into<String>,
        cx: &mut Context<Self>,
    ) -> Self {
        Self {
            buf: TextBuffer::new(initial.into()),
            placeholder: placeholder.into(),
            focus_handle: cx.focus_handle(),
            marked_range: None,
            on_submit: None,
        }
    }

    pub fn multiline_paste(mut self, allow: bool) -> Self {
        self.buf.set_multiline_paste(allow);
        self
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
        &self.buf.value
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.buf.clear();
        self.marked_range = None;
        cx.notify();
    }

    pub fn set_value(&mut self, value: impl Into<String>, cx: &mut Context<Self>) {
        self.buf.set_value(value.into());
        self.marked_range = None;
        cx.notify();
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
        let key_lower = ks.key.to_ascii_lowercase();
        let key = key_lower.as_str();

        self.buf.clamp_cursor();

        if cmd_or_ctrl {
            match key {
                "a" => {
                    self.buf.select_all();
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "v" => {
                    if let Some(item) = cx.read_from_clipboard() {
                        if let Some(text) = item.text() {
                            self.buf.insert_text(&text);
                            self.marked_range = None;
                            cx.notify();
                        }
                    }
                    cx.stop_propagation();
                    return;
                }
                "c" => {
                    let copied = self.buf.selected_or_all_text();
                    cx.write_to_clipboard(ClipboardItem::new_string(copied));
                    cx.stop_propagation();
                    return;
                }
                "x" => {
                    let cut = self.buf.cut_selected_or_all();
                    cx.write_to_clipboard(ClipboardItem::new_string(cut));
                    self.marked_range = None;
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "z" => {
                    let ok = if mods.shift {
                        self.buf.redo()
                    } else {
                        self.buf.undo()
                    };
                    if ok {
                        self.marked_range = None;
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                "backspace" => {
                    self.buf.delete_to_start();
                    self.marked_range = None;
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "left" => {
                    self.buf.move_home(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "right" => {
                    self.buf.move_end(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                // Let app-level Cmd+K / Cmd+F propagate to main window listener.
                _ => return,
            }
        }

        if mods.alt {
            match key {
                "left" => {
                    self.buf.move_word_left(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "right" => {
                    self.buf.move_word_right(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "backspace" => {
                    if self.buf.delete_word_back() {
                        self.marked_range = None;
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                _ => {}
            }
        }

        // Ignore raw character keys while IME composition is active (handled via EntityInputHandler).
        if self.marked_range.is_some() && !matches!(key, "escape" | "enter") {
            return;
        }

        match key {
            "backspace" => {
                if self.buf.backspace() {
                    cx.notify();
                }
                cx.stop_propagation();
            }
            "delete" => {
                if self.buf.delete() {
                    cx.notify();
                }
                cx.stop_propagation();
            }
            "left" => {
                self.buf.move_left(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "right" => {
                self.buf.move_right(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "home" => {
                self.buf.move_home(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "end" => {
                self.buf.move_end(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "enter" => {
                self.marked_range = None;
                if let Some(handler) = self.on_submit.take() {
                    let val = self.buf.value.clone();
                    handler(&val, window, cx);
                    self.on_submit = Some(handler);
                    cx.stop_propagation();
                }
            }
            "escape" => {
                let had_marked = self.marked_range.take().is_some();
                self.buf.clear_selection();
                if had_marked {
                    cx.stop_propagation();
                } else {
                    window.blur(cx);
                }
                cx.notify();
            }
            "space" => {
                self.buf.insert_text(" ");
                cx.stop_propagation();
                cx.notify();
            }
            _ => {
                if let Some(ch) = &ks.key_char {
                    if !ch.is_empty() && ch.chars().all(|c| !c.is_control()) {
                        self.buf.insert_text(ch);
                        cx.stop_propagation();
                        cx.notify();
                    }
                } else if ks.key.chars().count() == 1 && ks.key.chars().all(|c| !c.is_control()) {
                    let ch = if mods.shift {
                        ks.key.to_uppercase()
                    } else {
                        ks.key.to_string()
                    };
                    self.buf.insert_text(&ch);
                    cx.stop_propagation();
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
        let start = utf16_to_utf8(&self.buf.value, range_utf16.start);
        let end = utf16_to_utf8(&self.buf.value, range_utf16.end).max(start);
        *adjusted_range = Some(
            utf8_to_utf16(&self.buf.value, start)..utf8_to_utf16(&self.buf.value, end),
        );
        Some(self.buf.value[start..end].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        if let Some(r) = self.buf.selection_range() {
            let s = utf8_to_utf16(&self.buf.value, r.start);
            let e = utf8_to_utf16(&self.buf.value, r.end);
            let reversed = self
                .buf
                .selection_anchor
                .map(|a| self.buf.cursor_byte < a)
                .unwrap_or(false);
            Some(UTF16Selection {
                range: s..e,
                reversed,
            })
        } else {
            let pos = utf8_to_utf16(&self.buf.value, self.buf.cursor_byte);
            Some(UTF16Selection {
                range: pos..pos,
                reversed: false,
            })
        }
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|r| utf8_to_utf16(&self.buf.value, r.start)..utf8_to_utf16(&self.buf.value, r.end))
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
            let s = utf16_to_utf8(&self.buf.value, r16.start);
            let e = utf16_to_utf8(&self.buf.value, r16.end).max(s);
            s..e
        } else if let Some(marked) = self.marked_range.take() {
            marked
        } else if let Some(sel) = self.buf.selection_range() {
            sel
        } else {
            self.buf.clamp_cursor();
            self.buf.cursor_byte..self.buf.cursor_byte
        };

        let clean: String = if self.buf.multiline_paste {
            text.chars().filter(|c| *c != '\r').collect()
        } else {
            text.chars().filter(|c| *c != '\n' && *c != '\r').collect()
        };
        self.buf.push_undo();
        self.buf.value.replace_range(replace_range.clone(), &clean);
        self.buf.cursor_byte = replace_range.start + clean.len();
        self.buf.selection_anchor = None;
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
            let s = utf16_to_utf8(&self.buf.value, r16.start);
            let e = utf16_to_utf8(&self.buf.value, r16.end).max(s);
            s..e
        } else if let Some(marked) = self.marked_range.take() {
            marked
        } else if let Some(sel) = self.buf.selection_range() {
            sel
        } else {
            self.buf.clamp_cursor();
            self.buf.cursor_byte..self.buf.cursor_byte
        };

        let clean: String = new_text
            .chars()
            .filter(|c| *c != '\n' && *c != '\r')
            .collect();
        self.buf.value.replace_range(replace_range.clone(), &clean);
        let mark_start = replace_range.start;
        let mark_end = mark_start + clean.len();
        self.marked_range = if clean.is_empty() {
            None
        } else {
            Some(mark_start..mark_end)
        };
        if let Some(sel) = new_selected_range_utf16 {
            self.buf.cursor_byte =
                utf16_to_utf8(&self.buf.value[mark_start..], sel.end) + mark_start;
        } else {
            self.buf.cursor_byte = mark_end;
        }
        self.buf.selection_anchor = None;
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
        Some(utf8_to_utf16(&self.buf.value, self.buf.cursor_byte))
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

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn prev_word_boundary(s: &str, idx: usize) -> usize {
    let mut chars: Vec<(usize, char)> = s[..idx.min(s.len())].char_indices().collect();
    while let Some(&(_, c)) = chars.last() {
        if !is_word_char(c) {
            chars.pop();
        } else {
            break;
        }
    }
    while let Some(&(bi, c)) = chars.last() {
        if is_word_char(c) {
            chars.pop();
            if chars.is_empty() {
                return 0;
            }
            if !chars.last().map(|&(_, pc)| is_word_char(pc)).unwrap_or(false) {
                return bi;
            }
        } else {
            return bi;
        }
    }
    0
}

fn next_word_boundary(s: &str, idx: usize) -> usize {
    let start = idx.min(s.len());
    let mut iter = s[start..].char_indices().peekable();
    while let Some(&(_, c)) = iter.peek() {
        if !is_word_char(c) {
            iter.next();
        } else {
            break;
        }
    }
    while let Some((rel, c)) = iter.next() {
        if !is_word_char(c) {
            return start + rel;
        }
    }
    s.len()
}

impl Focusable for TextField {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus_handle.is_focused(window);
        self.buf.clamp_cursor();
        let entity = cx.entity().clone();
        let entity_id = cx.entity_id().as_u64();
        let focus_handle_for_input = self.focus_handle.clone();

        let content = if self.buf.value.is_empty() {
            div()
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .flex()
                .flex_row()
                .items_center()
                .whitespace_nowrap()
                .when_el(focused, |el| {
                    el.child(
                        div()
                            .w(px(1.5))
                            .h(px(14.0))
                            .mr(px(1.0))
                            .flex_shrink_0()
                            .bg(theme::sys_blue()),
                    )
                })
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::tr(&self.placeholder)),
                )
        } else if focused {
            if let Some(sel) = self.buf.selection_range() {
                let pre = self.buf.value[..sel.start].to_string();
                let mid = self.buf.value[sel.start..sel.end].to_string();
                let post = self.buf.value[sel.end..].to_string();
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .children((!pre.is_empty()).then(|| {
                        div()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(pre)
                    }))
                    .child(
                        div()
                            .px(px(1.0))
                            .rounded_xs()
                            .bg(theme::sys_blue())
                            .text_xs()
                            .text_color(theme::text_on_accent())
                            .child(mid),
                    )
                    .children((!post.is_empty()).then(|| {
                        div()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(post)
                    }))
            } else {
                let before = self.buf.value[..self.buf.cursor_byte].to_string();
                let after = self.buf.value[self.buf.cursor_byte..].to_string();
                let has_mark = self.marked_range.is_some();
                let tail_align = after.is_empty() && before.chars().count() > 38;
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .when_el(tail_align, |el| el.justify_end())
                    .overflow_hidden()
                    .whitespace_nowrap()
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
                    .child(div().w(px(1.5)).h(px(14.0)).flex_shrink_0().bg(theme::sys_blue()))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(after),
                    )
            }
        } else {
            div()
                .w_full()
                .flex()
                .flex_row()
                .items_center()
                .overflow_hidden()
                .whitespace_nowrap()
                .child(
                    div()
                        .text_xs()
                        .truncate()
                        .text_color(theme::text_primary())
                        .child(self.buf.value.clone()),
                )
        };

        div()
            .id(SharedString::from(format!("tf-{}", entity_id)))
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
            .on_click(cx.listener(|this, ev: &ClickEvent, window, cx| {
                window.focus(&this.focus_handle, cx);
                if ev.click_count() >= 2 {
                    this.buf.select_all();
                } else {
                    this.buf.clear_selection();
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &EditUndo, _, cx| {
                if this.buf.undo() {
                    this.marked_range = None;
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &EditRedo, _, cx| {
                if this.buf.redo() {
                    this.marked_range = None;
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &EditCut, _, cx| {
                let cut = this.buf.cut_selected_or_all();
                cx.write_to_clipboard(ClipboardItem::new_string(cut));
                this.marked_range = None;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &EditCopy, _, cx| {
                let copied = this.buf.selected_or_all_text();
                cx.write_to_clipboard(ClipboardItem::new_string(copied));
            }))
            .on_action(cx.listener(|this, _: &EditPaste, _, cx| {
                if let Some(item) = cx.read_from_clipboard() {
                    if let Some(text) = item.text() {
                        this.buf.insert_text(&text);
                        this.marked_range = None;
                        cx.notify();
                    }
                }
            }))
            .on_action(cx.listener(|this, _: &EditSelectAll, _, cx| {
                this.buf.select_all();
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
                                theme::text_on_color(accent)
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
                                .child(if active {
                                    crate::i18n::t("已开启")
                                } else {
                                    crate::i18n::t("已关闭")
                                }),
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
                        .child(SharedString::from(crate::i18n::tr(title.into().as_ref()))),
                )
                .child(
                    div()
                        .text_xs()
                        .truncate()
                        .text_color(theme::text_secondary())
                        .child(SharedString::from(crate::i18n::tr(subtitle.into().as_ref()))),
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
        .max_w(px(260.0))
        .min_w_0()
        .flex_shrink_0()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(accent)
        .cursor_pointer()
        .on_click(on_click)
        .child(div().min_w_0().truncate().child(label.into()))
        .child(
            div()
                .flex_shrink_0()
                .child(icon(IconKind::ChevronDown, 12.0, theme::text_tertiary())),
        )
}

/// Surge / macOS Settings inset grouped card container.
pub fn inset_group(
    title: impl Into<SharedString>,
    subtitle: Option<SharedString>,
    body: impl IntoElement,
) -> impl IntoElement {
    let title = SharedString::from(crate::i18n::tr(title.into().as_ref()));
    let subtitle = subtitle.map(|s| SharedString::from(crate::i18n::tr(s.as_ref())));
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
                .gap_3()
                .overflow_hidden()
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .child(title),
                )
                .when_el(subtitle.is_some(), |el| {
                    el.child(
                        div()
                            .min_w_0()
                            .truncate()
                            .whitespace_nowrap()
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
    let title = SharedString::from(crate::i18n::tr(title.into().as_ref()));
    let desc = desc.map(|s| SharedString::from(crate::i18n::tr(s.as_ref())));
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
                .min_w_0()
                .overflow_hidden()
                .child(
                    div()
                        .truncate()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme::text_primary())
                        .child(title),
                )
                .when_el(desc.is_some(), |el| {
                    el.child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(theme::text_tertiary())
                            .child(desc.unwrap_or_default()),
                    )
                }),
        )
        .child(div().flex_shrink_0().child(trailing))
}

pub fn pill_badge(label: impl Into<SharedString>, fg: Rgba, bg: Rgba) -> impl IntoElement {
    div()
        .px_2()
        .py(px(2.0))
        .rounded_full()
        .flex_shrink_0()
        .whitespace_nowrap()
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
        .whitespace_nowrap()
        .on_click(on_click)
        .child(SharedString::from(crate::i18n::tr(label.into().as_ref())))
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
        .whitespace_nowrap()
        .on_click(on_click)
        .child(SharedString::from(crate::i18n::tr(label.into().as_ref())))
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
        .whitespace_nowrap()
        .on_click(on_click)
        .child(SharedString::from(crate::i18n::tr(label.into().as_ref())))
}

#[cfg(test)]
mod tests {
    use super::TextBuffer;

    #[test]
    fn select_all_replace_backspace_paste_and_cut() {
        let mut buf = TextBuffer::new("https://old.example.com/sub".into());
        buf.select_all();
        assert_eq!(buf.selection_range(), Some(0..buf.value.len()));
        assert_eq!(buf.selected_or_all_text(), "https://old.example.com/sub");

        // Replace selection via typing / paste
        buf.insert_text("https://new.example.com");
        assert_eq!(buf.value, "https://new.example.com");
        assert_eq!(buf.selection_range(), None);

        // Select all + backspace clears everything
        buf.select_all();
        assert!(buf.backspace());
        assert_eq!(buf.value, "");

        // Cut with no explicit selection cuts all
        buf.insert_text("abc");
        assert_eq!(buf.cut_selected_or_all(), "abc");
        assert_eq!(buf.value, "");
    }

    #[test]
    fn shift_arrows_and_cjk_utf8_safety() {
        let mut buf = TextBuffer::new("你好世界".into());
        buf.move_left(true);
        buf.move_left(true);
        assert_eq!(buf.selected_or_all_text(), "世界");
        assert_eq!(buf.cut_selected_or_all(), "世界");
        assert_eq!(buf.value, "你好");

        buf.move_home(true);
        assert_eq!(buf.selected_or_all_text(), "你好");
        buf.insert_text("订阅");
        assert_eq!(buf.value, "订阅");
    }

    #[test]
    fn word_navigation_word_delete_and_undo() {
        let mut buf = TextBuffer::new("https://sub.example.com/api/v1".into());
        buf.move_word_left(false);
        assert_eq!(buf.cursor_byte, buf.value.len() - 2); // before "v1"
        buf.move_word_left(true);
        assert_eq!(buf.selected_or_all_text(), "api/");
        buf.clear_selection();
        buf.move_word_right(false);
        assert_eq!(buf.cursor_byte, buf.value.len() - 3); // after "api"
        buf.move_word_right(false);
        assert_eq!(buf.cursor_byte, buf.value.len());

        assert!(buf.delete_word_back());
        assert_eq!(buf.value, "https://sub.example.com/api/");
        assert!(buf.undo());
        assert_eq!(buf.value, "https://sub.example.com/api/v1");
        assert!(buf.redo());
        assert_eq!(buf.value, "https://sub.example.com/api/");
    }

    #[test]
    fn multiline_paste_preserves_newlines_only_when_enabled() {
        let mut single = TextBuffer::new(String::new());
        single.insert_text("a\nb\r\nc");
        assert_eq!(single.value, "abc");

        let mut multi = TextBuffer::new(String::new());
        multi.set_multiline_paste(true);
        multi.insert_text("a\nb\r\nc");
        assert_eq!(multi.value, "a\nb\nc");
    }
}
