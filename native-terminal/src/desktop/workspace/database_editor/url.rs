//! A pasted PostgreSQL connection URL that fills in the server's fields.
use crate::i18n::tr;
use super::{DatabaseEditor, PasswordAction, shown};
use crate::ui;
use gpui::{AnyElement, App, Context, Entity, Focusable, Subscription, Window, div, prelude::*};
use gpui_component::{
    ActiveTheme,
    input::{Input, InputEvent, InputState, Paste},
};
use lunport_service::desktop_core::database_editor::{ConnectionUrl, read_connection_url};

enum Read {
    Idle,
    Reading { text: String },
    Filled(Vec<String>),
    Failed { message: String, text: String },
}

pub(super) struct UrlField {
    input: Entity<InputState>,
    read: Read,
    /// Names the read whose answer is still wanted.
    generation: u64,
    _events: Subscription,
}

impl UrlField {
    pub(super) fn new(
        generation: u64,
        window: &mut Window,
        cx: &mut Context<DatabaseEditor>,
    ) -> Self {
        let input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("postgresql://app@db.example.com:5432/orders")
        });
        let _events = cx.subscribe_in(
            &input,
            window,
            |editor, _, event: &InputEvent, window, cx| match event {
                InputEvent::Change => editor.url_edited(cx),
                InputEvent::PressEnter { .. } | InputEvent::Blur => {
                    editor.read_url(false, window, cx)
                }
                InputEvent::Focus => {}
            },
        );
        Self {
            input,
            read: Read::Idle,
            generation,
            _events,
        }
    }
}

impl DatabaseEditor {
    /// Typing takes back what was said of the earlier text; the text a read was given stands until its answer.
    fn url_edited(&mut self, cx: &mut Context<Self>) {
        let Some(url) = &mut self.url else {
            return;
        };
        let now = url.input.read(cx).value();
        match &url.read {
            Read::Idle => return,
            Read::Reading { text } | Read::Failed { text, .. } if *text == now.as_ref() => return,
            _ => {}
        }
        url.generation += 1;
        url.read = Read::Idle;
        cx.notify();
    }

    /// Read the field's text into the form. A paste is read at once; leaving the field or pressing Enter reads text that was
    /// not just read or refused.
    fn read_url(&mut self, pasted: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(url) = &mut self.url else {
            return;
        };
        if self.busy {
            return;
        }
        let text = url.input.read(cx).value().to_string();
        if text.trim().is_empty() {
            return;
        }
        match &url.read {
            Read::Reading { .. } if !pasted => return,
            Read::Failed { text: refused, .. } if !pasted && *refused == text => return,
            _ => {}
        }
        url.generation += 1;
        let generation = url.generation;
        url.read = Read::Reading { text: text.clone() };
        let given = text.clone();
        let read = cx
            .background_executor()
            .spawn(async move { read_connection_url(given) });
        cx.spawn_in(window, async move |editor, cx| {
            let outcome = read.await;
            let _ = editor.update_in(cx, |editor, window, cx| {
                editor.url_read(generation, text, outcome, window, cx)
            });
        })
        .detach();
        cx.notify();
    }

    fn url_read(
        &mut self,
        generation: u64,
        text: String,
        outcome: Result<ConnectionUrl, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(url) = self.url.as_mut().filter(|u| u.generation == generation) else {
            return;
        };
        match outcome {
            Err(message) => url.read = Read::Failed { message, text },
            Ok(mut parsed) => {
                let focused = url.input.read(cx).focus_handle(cx).is_focused(window);
                if let Some(form) = &mut self.form {
                    form.fill_from_url(&parsed, window, cx);
                }
                // A password the URL carried goes to the password field, to be saved with the database.
                if let Some(password) = parsed.take_password() {
                    self.action = PasswordAction::Save;
                    self.password = cx.new(|cx| {
                        InputState::new(window, cx)
                            .masked(true)
                            .default_value(password)
                    });
                }
                // A new field: the URL, which may hold a password, stays neither on screen nor in an undo history.
                let mut field = UrlField::new(generation, window, cx);
                field.read = Read::Filled(parsed.notes);
                if focused {
                    field.input.read(cx).focus_handle(cx).focus(window);
                }
                self.url = Some(field);
            }
        }
        cx.notify();
    }

    pub(super) fn url_element(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let url = self.url.as_ref()?;
        let danger = cx.theme().danger;
        let note = |text: String, cx: &App| ui::hint(text, cx);
        let field = div()
            .capture_action(cx.listener(|_, _: &Paste, window, cx| {
                // The field takes the paste first; the text it then holds is read.
                cx.defer_in(window, |editor, window, cx| {
                    editor.read_url(true, window, cx)
                });
            }))
            .child(ui::field_size(
                Input::new(&url.input)
                    .disabled(self.busy)
                    .font_family(ui::mono(cx)),
            ));
        let mut view = ui::field(tr("Connection URL"), field);
        view = match &url.read {
            Read::Idle => view.child(note(
                tr("Optional. Paste a postgresql:// URL to fill in the fields below.").into(),
                cx,
            )),
            Read::Reading { .. } => view.child(note(tr("Reading the URL…").into(), cx)),
            Read::Filled(notes) => view
                .child(note(tr("Filled in from the URL.").into(), cx))
                .children(notes.iter().map(|line| note(format!("• {}", shown(line)), cx))),
            Read::Failed { message, .. } => {
                view.child(note(shown(message), cx).text_color(danger))
            }
        };
        Some(view.into_any_element())
    }
}

/// Entry points for the smoke run, which drives the field without a pasteboard.
impl DatabaseEditor {
    pub(super) fn smoke_paste_url(
        &mut self,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(url) = &self.url {
            url.input
                .update(cx, |input, cx| input.set_value(text.to_owned(), window, cx));
        }
        self.read_url(true, window, cx);
    }

    pub(super) fn smoke_url_filled(&self, cx: &gpui::App) -> bool {
        self.url.as_ref().is_some_and(|url| {
            matches!(url.read, Read::Filled(_)) && url.input.read(cx).value().is_empty()
        })
    }
}
