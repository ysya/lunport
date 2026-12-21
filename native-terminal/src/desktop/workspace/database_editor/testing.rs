//! A connection test of the PostgreSQL server as the form holds it. Nothing is saved.
use super::{DatabaseEditor, shown};
use crate::{approval::ApprovalView, ui};
use gpui::{App, Context, Div, Entity, Task, div, prelude::*, px, rems};
use gpui_component::{ActiveTheme, Disableable};
use lunport_service::desktop_core::database_editor::{
    DatabaseKind, SavedDatabase, TestCancel, same_connection, test_draft, test_failure_line,
    test_result_line,
};
use std::{
    hash::{Hash, Hasher},
    sync::Arc,
};

/// What a test was given, to tell whether the form still holds it.
struct Tested {
    draft: SavedDatabase,
    /// Stands for the typed password without keeping another copy of it.
    password: Option<u64>,
    profile: Option<String>,
}

#[derive(Default)]
enum Run {
    #[default]
    Idle,
    Running {
        tested: Tested,
        cancel: TestCancel,
    },
    Passed {
        tested: Tested,
        line: String,
    },
    Failed {
        tested: Tested,
        line: String,
    },
}

#[derive(Default)]
pub(super) struct Test {
    run: Run,
    /// Names the test whose answer and questions are still wanted.
    generation: u64,
    target: Option<String>,
    approval: Option<Entity<ApprovalView>>,
    prompts: Option<Task<()>>,
}

impl Test {
    /// Let go of a result, shown or still to come.
    fn reset(&mut self) {
        if let Run::Running { cancel, .. } = &self.run {
            cancel.cancel();
        }
        self.generation += 1;
        self.run = Run::Idle;
        self.target = None;
        self.approval = None;
        self.prompts = None;
    }
}

impl Drop for Test {
    fn drop(&mut self) {
        if let Run::Running { cancel, .. } = &self.run {
            cancel.cancel();
        }
    }
}

fn fingerprint(password: Option<&str>) -> Option<u64> {
    password.map(|password| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        password.hash(&mut hasher);
        hasher.finish()
    })
}

impl DatabaseEditor {
    /// The draft a test takes and the password typed for it; none leaves a saved database to the password this device holds.
    fn test_input(&self, cx: &App) -> Result<(SavedDatabase, Option<String>, Option<String>), String> {
        let form = self.form.as_ref().ok_or("Choose a database type.")?;
        let draft = test_draft(form.read_for_test(cx)?);
        let profile = form.aws_profile(&draft, cx)?;
        let typed = (!draft.rds().is_some_and(|rds| rds.iam)).then(|| self.password.read(cx).value().to_string())
            .filter(|password| !password.is_empty());
        Ok((draft, typed, profile))
    }

    pub(super) fn start_test(&mut self, cx: &mut Context<Self>) {
        if self.busy || matches!(self.test.run, Run::Running { .. }) {
            return;
        }
        let (draft, password, profile) = match self.test_input(cx) {
            Ok(input) => input,
            Err(error) => {
                self.error = Some(crate::i18n::tr(&error).into());
                cx.notify();
                return;
            }
        };
        if draft.rds().is_some() && crate::workspace::SsmDraft::previewing() {
            self.error = Some(crate::i18n::tr("AWS access is disabled in preview.").into());
            cx.notify();
            return;
        }
        self.error = None;
        self.test.reset();
        let generation = self.test.generation;
        let (events, mut receive) = tokio::sync::watch::channel(None);
        let (approvals, test) = self.core.database_test(Arc::new(move |prompt| {
            events.send_replace(prompt);
        }));
        let approvals = Arc::new(approvals);
        let cancel = test.canceller();
        self.test.prompts = Some(cx.spawn(async move |view, cx| {
            while receive.changed().await.is_ok() {
                let prompt = receive.borrow_and_update().clone();
                let shown = view.update(cx, |this, cx| {
                    if this.test.generation != generation
                        || !matches!(this.test.run, Run::Running { .. })
                    {
                        return;
                    }
                    this.test.target = prompt.as_ref().and_then(|_| approvals.target());
                    this.test.approval = prompt.map(|prompt| {
                        let approvals = approvals.clone();
                        cx.new(move |_| {
                            ApprovalView::new(prompt, move |p, value| approvals.answer(p, value))
                        })
                    });
                    cx.notify();
                });
                if shown.is_err() {
                    break;
                }
            }
        }));
        let tested = Tested {
            draft: draft.clone(),
            profile: profile.clone(),
            password: fingerprint(password.as_deref()),
        };
        let job = self.runtime.spawn(test.run_with_profile(draft, password, profile));
        cx.spawn(async move |view, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = view.update(cx, |this, cx| {
                if this.test.generation != generation {
                    return;
                }
                let Run::Running { tested, .. } = std::mem::take(&mut this.test.run) else {
                    return;
                };
                this.test.target = None;
                this.test.approval = None;
                this.test.prompts = None;
                this.test.run = match result {
                    Ok(test) => Run::Passed {
                        tested,
                        line: test_result_line(&test),
                    },
                    Err(sentence) => Run::Failed {
                        tested,
                        line: test_failure_line(&sentence),
                    },
                };
                cx.notify();
            });
        })
        .detach();
        self.test.run = Run::Running { tested, cancel };
        cx.notify();
    }

    fn cancel_test(&mut self) {
        if let Run::Running { cancel, .. } = &self.test.run {
            cancel.cancel();
        }
    }

    /// A result describes the connection it tested: once the form holds another, or another password, it is dropped and a
    /// test still running is cancelled. The name and the environment leave it.
    pub(super) fn sync_test(&mut self, cx: &App) {
        let tested = match &self.test.run {
            Run::Idle => return,
            Run::Running { tested, .. }
            | Run::Passed { tested, .. }
            | Run::Failed { tested, .. } => tested,
        };
        let same = self.test_input(cx).is_ok_and(|(draft, password, profile)| {
            same_connection(&tested.draft, &draft)
                && tested.password == fingerprint(password.as_deref())
                && tested.profile == profile
        });
        if !same {
            self.test.reset();
        }
    }

    /// The test button of a PostgreSQL server with its result line, for the editor's footer, and the questions of the host it
    /// is reached through, for its body.
    pub(super) fn test_controls(&self, cx: &mut Context<Self>) -> Option<(Div, Option<Div>)> {
        let form = self.form.as_ref()?;
        if form.draft.kind() != DatabaseKind::Postgres {
            return None;
        }
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let line = |text: String, color| {
            div()
                .min_w_0()
                .text_size(rems(0.75))
                .text_color(color)
                .child(text)
        };
        let button = if matches!(self.test.run, Run::Running { .. }) {
            ui::button("cancel-test", None, "Cancel test")
                .outline()
                .on_click(cx.listener(|this, _, _, _| this.cancel_test()))
        } else {
            ui::button("test-connection", None, "Test connection")
                .outline()
                .disabled(self.busy)
                .on_click(cx.listener(|this, _, _, cx| this.start_test(cx)))
        };
        let controls = div().min_w_0().flex().items_center().gap(rems(0.5)).child(button);
        let controls = match &self.test.run {
            Run::Idle => controls,
            Run::Running { .. } => controls.child(line("Testing the connection…".into(), muted)),
            Run::Passed { line: text, .. } => controls.child(line(shown(text), muted)),
            Run::Failed { line: text, .. } => controls.child(line(shown(text), danger)),
        };
        let questions = (self.test.target.is_some() || self.test.approval.is_some()).then(|| {
            div()
                .flex()
                .flex_col()
                .gap(rems(0.5))
                .when_some(self.test.target.clone(), |view, target| {
                    view.child(div().text_size(rems(0.875)).child(target))
                })
                .when_some(self.test.approval.clone(), |view, approval| {
                    view.child(div().h(px(320.)).child(approval))
                })
        });
        Some((controls, questions))
    }
}

/// A test that passed, as the interface preview shows one without reaching a server.
#[cfg(debug_assertions)]
impl DatabaseEditor {
    pub(super) fn preview_test(&mut self, cx: &App) {
        let Ok((draft, password, profile)) = self.test_input(cx) else {
            return;
        };
        self.test.reset();
        self.test.run = Run::Passed {
            tested: Tested {
                draft,
                profile,
                password: fingerprint(password.as_deref()),
            },
            line: "Connected · PostgreSQL 16.4 · TLS · verified · 42 ms".into(),
        };
    }
}

/// What the smoke run reads of a test.
impl DatabaseEditor {
    pub(super) fn smoke_test_failure(&self) -> Option<&str> {
        match &self.test.run {
            Run::Failed { line, .. } => Some(line),
            _ => None,
        }
    }

    pub(super) fn smoke_test_idle(&self) -> bool {
        matches!(self.test.run, Run::Idle)
    }
}
