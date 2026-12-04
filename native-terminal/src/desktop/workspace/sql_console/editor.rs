//! The console's SQL editor: gpui-component's code editor with a PostgreSQL grammar and completion from the schema the
//! console has read.
use super::completion::{self, Kind};
use gpui::{App, Context, Task, Window};
use gpui_component::{
    ActiveTheme, RopeExt,
    highlighter::{LanguageConfig, LanguageRegistry},
    input::{CompletionProvider, InputState, Rope},
};
use lsp_types::{
    CompletionContext, CompletionItem, CompletionItemKind, CompletionResponse, CompletionTextEdit,
    TextEdit,
};
use lunport_service::desktop_core::sql::SchemaTree;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{Arc, Once},
};

const LANGUAGE: &str = "sql";

/// The grammar's highlight query without its patterns that test a node's text. gpui-component's highlighter gives such a
/// predicate no text, so a pattern with one would match nothing or anything; a numeric literal therefore keeps the
/// colour of every literal.
fn without_predicates(query: &str) -> String {
    let mut kept = String::new();
    let mut pattern = String::new();
    let mut depth = 0usize;
    for line in query.lines() {
        let mut quoted = false;
        let mut escaped = false;
        for c in line.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                ';' if !quoted => break,
                '(' | '[' if !quoted => depth += 1,
                ')' | ']' if !quoted => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        pattern.push_str(line);
        pattern.push('\n');
        if depth == 0 {
            if !pattern.contains("(#") {
                kept.push_str(&pattern);
            }
            pattern.clear();
        }
    }
    kept
}

/// The grammar's highlight query under the capture names gpui-component's themes colour.
fn highlights() -> String {
    [
        ("@conditional", "@keyword"),
        ("@storageclass", "@keyword"),
        ("@field", "@property"),
        ("@parameter", "@variable.special"),
    ]
    .iter()
    .fold(
        without_predicates(tree_sitter_sequel::HIGHLIGHTS_QUERY),
        |query, (from, to)| query.replace(from, to),
    )
}

fn register_language() {
    static REGISTERED: Once = Once::new();
    REGISTERED.call_once(|| {
        LanguageRegistry::singleton().register(
            LANGUAGE,
            &LanguageConfig::new(
                LANGUAGE,
                tree_sitter_sequel::LANGUAGE.into(),
                Vec::new(),
                &highlights(),
                "",
                "",
            ),
        );
    });
}

/// Gives the code editor the web console's colours: its text and line numbers on the card colour, the line holding the cursor on a
/// 7% tint of the primary colour. gpui-component paints a code editor's ground, gutter and current line from the highlight theme
/// whatever ground the input is given, and the console's editor is the only code editor, so the console sets them there. It reads
/// before it writes, since a write tells every observer of the theme, this one included.
pub(super) fn match_theme(cx: &mut App) {
    let theme = cx.theme();
    let ground = theme.group_box;
    let current = theme.primary.opacity(0.07);
    let style = &theme.highlight_theme.style;
    if style.editor_background == Some(ground) && style.editor_active_line == Some(current) {
        return;
    }
    let mut highlight = (*theme.highlight_theme).clone();
    highlight.style.editor_background = Some(ground);
    highlight.style.editor_active_line = Some(current);
    cx.global_mut::<gpui_component::Theme>().highlight_theme = Arc::new(highlight);
}

/// The schema completion reads, shared with the console that loads it.
#[derive(Clone, Default)]
pub(super) struct SchemaNames(Rc<RefCell<Option<SchemaTree>>>);

impl SchemaNames {
    pub(super) fn set(&self, schema: Option<SchemaTree>) {
        *self.0.borrow_mut() = schema;
    }
}

struct Completions(SchemaNames);

impl CompletionProvider for Completions {
    fn completions(
        &self,
        text: &Rope,
        offset: usize,
        _: CompletionContext,
        _: &mut Window,
        _: &mut Context<InputState>,
    ) -> Task<gpui::Result<CompletionResponse>> {
        let document = text.to_string();
        let schema = self.0.0.borrow();
        let items = completion::suggest(&document, offset, schema.as_ref())
            .map(|(range, found)| {
                let range = lsp_types::Range {
                    start: text.offset_to_position(range.start),
                    end: text.offset_to_position(range.end),
                };
                found
                    .into_iter()
                    .map(|suggestion| CompletionItem {
                        // The list marks the start of each label that was typed.
                        filter_text: Some(suggestion.label[..suggestion.matched].to_owned()),
                        label: suggestion.label,
                        detail: suggestion.detail,
                        kind: Some(match suggestion.kind {
                            Kind::Keyword => CompletionItemKind::KEYWORD,
                            Kind::Schema => CompletionItemKind::MODULE,
                            Kind::Relation => CompletionItemKind::CLASS,
                            Kind::Column => CompletionItemKind::FIELD,
                        }),
                        text_edit: Some(CompletionTextEdit::Edit(TextEdit {
                            range,
                            new_text: suggestion.insert,
                        })),
                        ..Default::default()
                    })
                    .collect()
            })
            .unwrap_or_default();
        Task::ready(Ok(CompletionResponse::Array(items)))
    }

    /// Each typed or deleted character asks again; pasted text and line breaks do not.
    fn is_completion_trigger(&self, _: usize, new_text: &str, _: &mut Context<InputState>) -> bool {
        new_text.chars().count() <= 1 && !new_text.contains('\n')
    }
}

/// The editor's state: PostgreSQL highlighting, and completion that follows `names`.
pub(super) fn state(
    names: &SchemaNames,
    window: &mut Window,
    cx: &mut Context<InputState>,
) -> InputState {
    register_language();
    let mut state = InputState::new(window, cx).code_editor(LANGUAGE).rows(4);
    state.lsp.completion_provider = Some(Rc::new(Completions(names.clone())));
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_component::highlighter::{HighlightTheme, SyntaxHighlighter};

    #[test]
    fn the_registered_grammar_colours_postgresql_keywords_literals_and_comments() {
        register_language();
        let code = "SELECT id, 'paid' AS state, 42 FROM orders -- recent\nWHERE total > 1.5;";
        let mut highlighter = SyntaxHighlighter::new(LANGUAGE);
        highlighter.update(None, &Rope::from(code));
        let theme = HighlightTheme::default_dark();
        let styles = highlighter.styles(&(0..code.len()), &theme);
        let style_of = |text: &str| {
            let at = code.find(text).unwrap();
            styles
                .iter()
                .find(|(range, _)| range.start <= at && at < range.end)
                .map(|(_, style)| *style)
                .unwrap_or_default()
        };
        for (text, name) in [
            ("SELECT", "keyword"),
            ("FROM", "keyword"),
            ("WHERE", "keyword"),
            ("'paid'", "string"),
            ("42", "string"),
            ("1.5", "string"),
            ("-- recent", "comment"),
        ] {
            let expected = theme.style(name).expect("the theme colours this name");
            assert_eq!(style_of(text).color, expected.color, "{text} as {name}");
        }
        assert_ne!(style_of("SELECT").color, style_of("'paid'").color);
        assert_ne!(style_of("-- recent").color, style_of("'paid'").color);
        assert!(style_of("orders").color.is_some() && style_of("total").color.is_some());
    }

    #[test]
    fn captures_the_themes_do_not_know_are_renamed_and_text_predicates_left_out() {
        let query = highlights();
        let captures: Vec<_> = query
            .split(|c: char| !(c.is_ascii_alphanumeric() || "@._".contains(c)))
            .filter_map(|word| word.strip_prefix('@'))
            .collect();
        assert!(captures.contains(&"keyword") && captures.contains(&"property"));
        for unknown in ["float", "conditional", "storageclass", "field", "parameter"] {
            assert!(!captures.contains(&unknown), "@{unknown} has no colour");
        }
        assert!(!query.contains("(#") && query.contains("(literal) @string"));
        assert_eq!(
            without_predicates(
                "(a) @x\n((b) @y\n  (#match? @y \"[(]\"))\n[\n \"(\"\n] @z ; note\n"
            ),
            "(a) @x\n[\n \"(\"\n] @z ; note\n"
        );
    }
}
