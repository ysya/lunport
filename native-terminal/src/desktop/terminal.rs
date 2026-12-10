mod search;
#[cfg(feature = "owned-core")]
pub(crate) mod question;
use crate::paint::{Grid, GridBounds, cell_advance, terminal_font};
use gpui::{
    App, Bounds, ClipboardItem, Context, ElementInputHandler, EntityInputHandler, FocusHandle,
    KeyBinding, KeyDownEvent, Keystroke, MouseButton, MouseDownEvent, MouseMoveEvent, Pixels,
    Point, ScrollWheelEvent, TextRun, UTF16Selection, UnderlineStyle, Window, actions, canvas, div,
    fill, prelude::*, px, rgb, size,
};
use lunport_terminal_replay::TerminalScreen;
use std::{cell::Cell, num::NonZeroU16, ops::Range, rc::Rc};

actions!(
    terminal,
    [
        CopySelection,
        PasteClipboard,
        FindTerminal,
        PreviousMatch,
        IncreaseTextSize,
        DecreaseTextSize,
        ResetTextSize
    ]
);
pub struct Reconnect;
impl gpui::EventEmitter<Reconnect> for TerminalView {}

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys(key_bindings());
}

fn key_bindings() -> Vec<KeyBinding> {
    let (copy, paste) = if cfg!(target_os = "macos") {
        ("cmd-c", "cmd-v")
    } else {
        ("ctrl-shift-c", "ctrl-shift-v")
    };
    let modifier = if cfg!(target_os = "macos") { "cmd" } else { "ctrl" };
    vec![
        // The window's root binds Tab to moving focus, and bindings run before key handlers,
        // so a terminal unbinds both keys to let them reach the shell.
        KeyBinding::new("tab", gpui::NoAction {}, Some("Terminal")),
        KeyBinding::new("shift-tab", gpui::NoAction {}, Some("Terminal")),
        KeyBinding::new(
            if cfg!(target_os = "macos") {
                "cmd-f"
            } else {
                "ctrl-f"
            },
            FindTerminal,
            Some("Terminal"),
        ),
        KeyBinding::new("shift-enter", PreviousMatch, Some("TerminalSearch > Input")),
        KeyBinding::new(copy, CopySelection, Some("Terminal")),
        KeyBinding::new(paste, PasteClipboard, Some("Terminal")),
        // The web interface's terminal text size keys.
        KeyBinding::new(&format!("{modifier}-="), IncreaseTextSize, Some("Terminal")),
        KeyBinding::new(&format!("{modifier}-+"), IncreaseTextSize, Some("Terminal")),
        KeyBinding::new(&format!("{modifier}--"), DecreaseTextSize, Some("Terminal")),
        KeyBinding::new(&format!("{modifier}-0"), ResetTextSize, Some("Terminal")),
    ]
}

/// Moves the terminals' text size one pixel up or down, or back to the default size for none.
pub(crate) fn change_text_size(step: Option<i8>, cx: &mut App) {
    let size = step.map(|step| crate::settings::terminal_font_size(cx).saturating_add_signed(step));
    // A size the preferences cannot save leaves the terminals as they are.
    let _ = crate::settings::set_terminal_font_size(size, cx);
}

fn special_key(key: &Keystroke, application: bool) -> Option<Vec<u8>> {
    let mods = key.modifiers;
    if mods.platform || mods.alt {
        return None;
    }
    if mods.control {
        return match key.key.as_bytes() {
            [c @ b'a'..=b'z'] => Some(vec![c - b'a' + 1]),
            [c @ b'['..=b'_'] => Some(vec![c - b'@']),
            b"space" | b"@" => Some(vec![0]),
            b"?" => Some(vec![127]),
            _ => None,
        };
    }
    let arrow = match key.key.as_str() {
        "up" => 'A',
        "down" => 'B',
        "right" => 'C',
        "left" => 'D',
        "home" => 'H',
        "end" => 'F',
        _ => '\0',
    };
    if arrow != '\0' {
        let prefix = if mods.shift {
            "[1;2"
        } else if application {
            "O"
        } else {
            "["
        };
        return Some(format!("\x1b{prefix}{arrow}").into_bytes());
    }
    Some(
        match key.key.as_str() {
            "enter" => b"\r".as_slice(),
            "backspace" => b"\x7f",
            "escape" => b"\x1b",
            "tab" if mods.shift => b"\x1b[Z",
            "tab" => b"\t",
            "delete" => b"\x1b[3~",
            "insert" => b"\x1b[2~",
            "pageup" => b"\x1b[5~",
            "pagedown" => b"\x1b[6~",
            _ => return None,
        }
        .to_vec(),
    )
}

fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    if bracketed {
        // An embedded ESC could end the paste before the user's remaining text.
        format!(
            "\x1b[200~{}\x1b[201~",
            text.replace(['\x1b', '\u{009b}'], "")
        )
        .into_bytes()
    } else {
        text.replace("\r\n", "\r").replace('\n', "\r").into_bytes()
    }
}

#[derive(Default)]
struct Composition {
    text: String,
    selection: Range<usize>,
    marked: Option<Range<usize>>,
    pending_unmark: bool,
}

fn byte_offset(text: &str, offset: usize) -> usize {
    let mut units = 0;
    for (index, ch) in text.char_indices() {
        if units + ch.len_utf16() > offset {
            return index;
        }
        units += ch.len_utf16();
    }
    text.len()
}

impl Composition {
    fn bytes(&self, range: Range<usize>) -> Range<usize> {
        byte_offset(&self.text, range.start)..byte_offset(&self.text, range.end.max(range.start))
    }
    fn replace(&mut self, range: Option<Range<usize>>, text: &str, selected: Option<Range<usize>>) {
        self.pending_unmark = false;
        let range = self.bytes(
            range
                .or_else(|| self.marked.clone())
                .unwrap_or_else(|| self.selection.clone()),
        );
        let start = self.text[..range.start].encode_utf16().count();
        self.text.replace_range(range, text);
        let end = text.encode_utf16().count();
        self.marked = (end > 0).then_some(start..start + end);
        let selected = selected.unwrap_or(end..end);
        let clamp = |i| start + text[..byte_offset(text, i)].encode_utf16().count();
        self.selection = clamp(selected.start)..clamp(selected.end.max(selected.start));
    }
    fn unmark(&mut self) -> bool {
        if self.marked.is_none() || self.pending_unmark {
            return false;
        }
        self.pending_unmark = true;
        true
    }
    fn finish_unmark(&mut self) -> Option<String> {
        self.pending_unmark.then(|| std::mem::take(self).text)
    }
    fn commit(&mut self, range: Option<Range<usize>>, text: &str) -> String {
        self.replace(range, text, None);
        std::mem::take(self).text
    }
}

type TerminalInput = Box<dyn Fn(&[u8])>;

pub struct TerminalView {
    screen: TerminalScreen,
    history_budget: usize,
    search: Option<search::Search>,
    ended: bool,
    reconnect_enter_held: bool,
    input: TerminalInput,
    resize: Box<dyn Fn(u16, u16)>,
    fixed_grid: bool,
    reported: Option<(u16, u16)>,
    focus: FocusHandle,
    geometry: Rc<Cell<Option<GridBounds>>>,
    composition: Composition,
    cursor_visible: bool,
    blink: Option<gpui::Task<()>>,
}

impl TerminalView {
    pub fn new(
        input: impl Fn(&[u8]) + 'static,
        resize: impl Fn(u16, u16) + 'static,
        cx: &mut Context<Self>,
    ) -> Self {
        let history_budget = crate::settings::history_budget(cx);
        Self {
            screen: TerminalScreen::with_history_budget(
                24.try_into().unwrap(),
                80.try_into().unwrap(),
                history_budget,
            ),
            history_budget,
            search: None,
            ended: false,
            reconnect_enter_held: false,
            input: Box::new(input),
            resize: Box::new(resize),
            fixed_grid: false,
            reported: None,
            focus: cx.focus_handle(),
            geometry: Default::default(),
            composition: Default::default(),
            cursor_visible: true,
            blink: None,
        }
    }
    pub fn offer_reconnect(&mut self, cx: &mut Context<Self>) {
        self.ended = true;
        cx.notify();
    }

    pub fn reconnect(
        &mut self,
        input: impl Fn(&[u8]) + 'static,
        resize: impl Fn(u16, u16) + 'static,
        cx: &mut Context<Self>,
    ) {
        self.ended = false;
        self.input = Box::new(input);
        self.resize = Box::new(resize);
        self.composition = Composition::default();
        self.screen.clear_selection();
        self.screen.scroll_lines(-f32::MAX);
        // Reset the remote application's VT modes before appending the new shell to retained history.
        self.output(concat!("\x18\x1b[?1049l\x1b[?1047l\x1b[?47l\x1b[0m\x1b[r\x1b[?6l\x1b[?1l\x1b[?7h\x1b[4l\x1b>",
            "\x1b(B\x1b)B\x0f\x1b[?25h\x1b[?2004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l",
            "\x1b[999B\r\n── Reconnecting ──\r\n").as_bytes(), cx);
    }

    fn show_cursor(&mut self, window: &Window, cx: &mut Context<Self>) -> bool {
        if !crate::settings::cursor_blinks(cx)
            || !window.is_window_active()
            || !self.focus.is_focused(window)
            || self.screen.screen().hide_cursor()
            || self.screen.screen().scrollback() != 0
            || !self.composition.text.is_empty()
        {
            self.blink = None;
            self.cursor_visible = true;
        } else if self.blink.is_none() {
            self.blink = Some(cx.spawn(async |view, cx| {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(500))
                    .await;
                let _ = view.update(cx, |view, cx| {
                    view.blink = None;
                    view.cursor_visible = !view.cursor_visible;
                    cx.notify();
                });
            }));
        }
        self.cursor_visible
    }

    pub fn set_remote_grid(&mut self, cols: u16, rows: u16, cx: &mut Context<Self>) {
        self.fixed_grid = true;
        if let (Some(rows), Some(cols)) = (NonZeroU16::new(rows), NonZeroU16::new(cols)) {
            self.screen.resize(rows, cols);
            self.schedule_search(cx);
        }
        cx.notify();
    }

    pub fn restore(&mut self, bytes: &[u8], cx: &mut Context<Self>) {
        let (rows, cols) = self.screen.screen().size();
        self.screen = TerminalScreen::with_history_budget(rows, cols, self.history_budget);
        self.output(bytes, cx);
    }

    /// Puts the selected text on the clipboard, when there is a selection.
    pub fn copy_selection(&self, cx: &mut App) {
        if let Some(text) = self.screen.selected_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    /// What the terminal's own keys are bound in, so a menu can show them.
    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    pub fn is_focused(&self, window: &Window) -> bool {
        self.focus.is_focused(window)
            || self
                .search
                .as_ref()
                .is_some_and(|s| s.focus.is_focused(window))
    }
    pub fn focus(&self, window: &mut Window) {
        self.search
            .as_ref()
            .map_or(&self.focus, |s| &s.focus)
            .focus(window);
    }
    pub fn output(&mut self, bytes: &[u8], cx: &mut Context<Self>) {
        self.screen.write(bytes);
        self.schedule_search(cx);
        cx.notify();
    }
    fn send(&mut self, bytes: &[u8], cx: &mut Context<Self>) {
        if !bytes.is_empty() {
            self.screen.scroll_lines(-f32::MAX);
            (self.input)(bytes);
        }
        cx.notify();
    }
    fn finish_unmark(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.composition.finish_unmark() {
            self.send(text.as_bytes(), cx);
        }
    }
}

impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        actual: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let bytes = self.composition.bytes(range);
        let text = &self.composition.text;
        *actual = Some(
            text[..bytes.start].encode_utf16().count()..text[..bytes.end].encode_utf16().count(),
        );
        Some(text[bytes].into())
    }
    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.composition.selection.clone(),
            reversed: false,
        })
    }
    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        if self.composition.pending_unmark {
            None
        } else {
            self.composition.marked.clone()
        }
    }
    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        if self.composition.unmark() {
            // AppKit can follow unmarkText with insertText in the same native event.
            // Let the explicit commit supersede the provisional text before sending bytes.
            cx.spawn(async |view, cx| {
                let _ = view.update(cx, |view, cx| view.finish_unmark(cx));
            })
            .detach();
        }
    }
    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = self.composition.commit(range, text);
        self.send(text.as_bytes(), cx);
    }
    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.screen.scroll_lines(-f32::MAX);
        self.composition.replace(range, text, selected);
        cx.notify();
    }
    fn bounds_for_range(
        &mut self,
        range: Range<usize>,
        _: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let cursor = self
            .geometry
            .get()?
            .cursor_bounds(self.screen.screen().cursor_position());
        if self.composition.text.is_empty() {
            return Some(cursor);
        }
        let line = shape_preedit(
            &self.composition.text,
            cursor.size.height / 1.35,
            crate::settings::terminal_style(cx).text,
            window,
        );
        let range = self.composition.bytes(range);
        let left = line.x_for_index(range.start);
        let right = line.x_for_index(range.end);
        Some(Bounds::new(
            gpui::point(cursor.left() + left, cursor.top()),
            size((right - left).max(px(1.)), cursor.size.height),
        ))
    }
    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<usize> {
        let cursor = self
            .geometry
            .get()?
            .cursor_bounds(self.screen.screen().cursor_position());
        let line = shape_preedit(
            &self.composition.text,
            cursor.size.height / 1.35,
            crate::settings::terminal_style(cx).text,
            window,
        );
        let bounds = Bounds::new(cursor.origin, size(line.width, cursor.size.height));
        if !bounds.contains(&point) {
            return None;
        }
        let byte = line.closest_index_for_x(point.x - cursor.left());
        Some(self.composition.text[..byte].encode_utf16().count())
    }
}

fn shape_preedit(marked: &str, size: Pixels, foreground: u32, window: &Window) -> gpui::ShapedLine {
    let color = rgb(foreground).into();
    let run = TextRun {
        len: marked.len(),
        font: terminal_font(),
        color,
        background_color: None,
        underline: Some(UnderlineStyle {
            thickness: px(1.),
            color: Some(color),
            wavy: false,
        }),
        strikethrough: None,
    };
    window
        .text_system()
        .shape_line(marked.to_owned().into(), size, &[run], None)
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let entity = cx.entity();
        let geometry = self.geometry.clone();
        let focus = self.focus.clone();
        let mut style = crate::settings::terminal_style(cx);
        style.cursor_visible = self.show_cursor(window, cx);
        let grid = Grid::from_screen(
            self.screen.screen(),
            self.match_range().or_else(|| self.screen.selection()),
            style,
        );
        let cursor = self.screen.screen().cursor_position();
        let marked = self.composition.text.clone();
        let reported = self.reported;
        let fixed = self.fixed_grid;
        let surface = canvas(
            |_, _, _| (),
            move |bounds, _, window, cx| {
                let rows = ((f32::from(bounds.size.height) / (style.font_size * 1.35)).floor()
                    as u16)
                    .clamp(1, 500);
                let cols = ((f32::from(bounds.size.width) / cell_advance(window, style.font_size))
                    .floor() as u16)
                    .clamp(1, 1000);
                if !fixed
                    && reported != Some((rows, cols))
                    && bounds.size.width > px(0.)
                    && bounds.size.height > px(0.)
                {
                    let entity = entity.clone();
                    cx.defer(move |cx| {
                        entity.update(cx, |view, cx| {
                            if view.reported != Some((rows, cols)) {
                                view.reported = Some((rows, cols));
                                view.screen.resize(
                                    NonZeroU16::new(rows).unwrap(),
                                    NonZeroU16::new(cols).unwrap(),
                                );
                                view.schedule_search(cx);
                                (view.resize)(cols, rows);
                                cx.notify();
                            }
                        })
                    });
                }
                let metrics = grid.paint(bounds, window, cx);
                geometry.set(metrics);
                if let Some(metrics) = metrics
                    && !marked.is_empty()
                {
                    let pos = metrics.cursor_bounds(cursor);
                    let line = shape_preedit(&marked, pos.size.height / 1.35, style.text, window);
                    window.paint_quad(fill(
                        Bounds::new(pos.origin, size(line.width, pos.size.height)),
                        rgb(style.background),
                    ));
                    let _ = line.paint(pos.origin, pos.size.height, window, cx);
                }
                window.handle_input(&focus, ElementInputHandler::new(bounds, entity), cx);
            },
        )
        .size_full();
        let terminal = div()
            .size_full()
            .overflow_hidden()
            .bg(rgb(style.background))
            .track_focus(&self.focus)
            .key_context("Terminal")
            .on_action(
                cx.listener(|view, _: &FindTerminal, window, cx| view.open_search(window, cx)),
            )
            .on_action(cx.listener(|view, _: &CopySelection, _, cx| view.copy_selection(cx)))
            .on_action(|_: &IncreaseTextSize, _, cx| change_text_size(Some(1), cx))
            .on_action(|_: &DecreaseTextSize, _, cx| change_text_size(Some(-1), cx))
            .on_action(|_: &ResetTextSize, _, cx| change_text_size(None, cx))
            .on_action(cx.listener(|view, _: &PasteClipboard, _, cx| {
                if let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    view.send(
                        &paste_bytes(&text, view.screen.screen().bracketed_paste()),
                        cx,
                    );
                }
            }))
            .on_key_down(cx.listener(|view, event: &KeyDownEvent, window, cx| {
                let plain_enter = event.keystroke.key == "enter"
                    && event.keystroke.modifiers == gpui::Modifiers::default();
                if plain_enter
                    && view.composition.text.is_empty()
                    && (view.ended || (view.reconnect_enter_held && event.is_held))
                {
                    if view.ended && !event.is_held {
                        view.reconnect_enter_held = true;
                        cx.emit(Reconnect);
                    }
                    window.prevent_default();
                    cx.stop_propagation();
                    return;
                }
                if !event.is_held {
                    view.reconnect_enter_held = false;
                }
                view.finish_unmark(cx);
                if view.composition.text.is_empty()
                    && let Some(bytes) =
                        special_key(&event.keystroke, view.screen.screen().application_cursor())
                {
                    view.send(&bytes, cx);
                    window.prevent_default();
                    cx.stop_propagation();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|view, event: &MouseDownEvent, window, cx| {
                    view.focus.focus(window);
                    if let Some(metrics) = view.geometry.get() {
                        view.screen
                            .begin_selection(metrics.cell_boundary(event.position));
                        cx.notify();
                    }
                }),
            )
            .on_mouse_move(cx.listener(|view, event: &MouseMoveEvent, _, cx| {
                if event.dragging()
                    && let Some(metrics) = view.geometry.get()
                    && view
                        .screen
                        .extend_selection(metrics.cell_boundary(event.position))
                {
                    cx.notify();
                }
            }))
            .on_scroll_wheel(cx.listener(|view, event: &ScrollWheelEvent, _, cx| {
                if let Some(metrics) = view.geometry.get()
                    && view.screen.scroll_lines(
                        f32::from(event.delta.pixel_delta(metrics.row_height).y)
                            / f32::from(metrics.row_height),
                    )
                {
                    cx.notify();
                }
            }))
            .child(surface);
        div()
            .size_full()
            .relative()
            .overflow_hidden()
            .child(terminal)
            .children(self.search_bar(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys_leave_text_and_platform_chords_to_gpui() {
        let key = |s| Keystroke::parse(s).unwrap();
        assert_eq!(special_key(&key("a"), false), None);
        assert_eq!(special_key(&key("cmd-c"), false), None);
        assert_eq!(special_key(&key("ctrl-c"), false), Some(vec![3]));
        assert_eq!(special_key(&key("up"), true).unwrap(), b"\x1bOA");
        assert_eq!(special_key(&key("up"), false).unwrap(), b"\x1b[A");
        assert_eq!(special_key(&key("enter"), false).unwrap(), b"\r");
        assert_eq!(special_key(&key("tab"), false).unwrap(), b"\t");
        assert_eq!(special_key(&key("shift-tab"), false).unwrap(), b"\x1b[Z");
    }

    gpui::actions!(terminal_tests, [WindowFocusNext]);

    #[test]
    fn tab_reaches_the_shell_instead_of_moving_window_focus() {
        // The window's root binds Tab and Shift-Tab to moving focus between controls.
        let mut keymap = gpui::Keymap::new(vec![
            KeyBinding::new("tab", WindowFocusNext, Some("Root")),
            KeyBinding::new("shift-tab", WindowFocusNext, Some("Root")),
        ]);
        keymap.add_bindings(key_bindings());
        let contexts = |names: &[&str]| -> Vec<gpui::KeyContext> {
            names
                .iter()
                .map(|name| gpui::KeyContext::parse(name).unwrap())
                .collect()
        };
        let in_terminal = contexts(&["Root", "Workspace", "Terminal"]);
        let outside = contexts(&["Root", "Workspace"]);
        for key in ["tab", "shift-tab"] {
            let input = [Keystroke::parse(key).unwrap()];
            let (bound, _) = keymap.bindings_for_input(&input, &in_terminal);
            assert!(
                bound.is_empty(),
                "{key} in a terminal must reach its key handler"
            );
            let (bound, _) = keymap.bindings_for_input(&input, &outside);
            assert_eq!(bound.len(), 1, "{key} outside a terminal still moves focus");
        }
    }
    #[test]
    fn paste_respects_shell_mode_and_rejects_embedded_end_markers() {
        assert_eq!(paste_bytes("one\r\ntwo\n", false), b"one\rtwo\r");
        assert_eq!(
            paste_bytes("a\x1b[201~\nb", true),
            b"\x1b[200~a[201~\nb\x1b[201~"
        );
    }
    #[test]
    fn unmark_and_insert_finalize_the_composition_once_in_either_order() {
        let mut composition = Composition::default();
        composition.replace(None, "候選", None);
        assert!(composition.unmark());
        assert_eq!(composition.finish_unmark().as_deref(), Some("候選"));
        assert!(composition.finish_unmark().is_none());

        composition.replace(None, "候選", None);
        assert!(composition.unmark());
        assert_eq!(composition.commit(None, "選定"), "選定");
        assert!(composition.finish_unmark().is_none());

        composition.replace(None, "候選", None);
        assert_eq!(composition.commit(None, "選定"), "選定");
        assert!(!composition.unmark());

        composition.replace(None, "候選", None);
        composition.replace(None, "", None);
        assert!(!composition.unmark());
    }

    #[test]
    fn marked_replacements_and_selections_use_utf16_offsets() {
        let mut composition = Composition::default();
        composition.replace(None, "🦀中", Some(2..3));
        assert_eq!(composition.selection, 2..3);
        composition.replace(Some(2..3), "中文", Some(2..2));
        assert_eq!(composition.text, "🦀中文");
        assert_eq!(composition.selection, 4..4);
        assert_eq!(&composition.text[composition.bytes(0..2)], "🦀");
    }
}
