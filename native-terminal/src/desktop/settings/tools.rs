//! Native preference transfer, product information and local diagnostics.
mod activity;
mod ai_access;
mod known_hosts;
use super::{Settings, preferences};
use gpui::{Context, PathPromptOptions, PromptLevel, Window, div, prelude::*};
use gpui_component::{Disableable, button::Button};
use lunport_service::{desktop_core::system, identity_migration as migration};

pub(super) fn smoke_ai_access(
    core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
    window: &mut Window,
    cx: &mut gpui::App,
) -> gpui::AnyView {
    cx.new(|cx| ai_access::AiAccess::smoke(core, window, cx)).into()
}

pub(super) fn activity_page(window: &mut Window, cx: &mut gpui::App) -> gpui::AnyView {
    cx.new(|cx| activity::Activity::new(window, cx)).into()
}

pub(super) struct Tools {
    busy: bool,
    status: Option<String>,
    terminals: Vec<system::TerminalInfo>,
    activity: Option<gpui::Entity<activity::Activity>>,
    access: Option<gpui::Entity<ai_access::AiAccess>>,
    identities: Option<gpui::Entity<known_hosts::KnownHosts>>,
}

impl Tools {
    pub(super) fn new(_: &mut Context<Self>) -> Self {
        Self {
            busy: false,
            status: None,
            terminals: system::detect_terminals(),
            identities: None,
            activity: None,
            access: None,
        }
    }

    fn import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status = None;
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import preferences".into()),
        });
        cx.spawn_in(window, async move |view, cx| {
            let result: Result<Option<String>, String> = async {
                let Some(paths) = picked
                    .await
                    .map_err(|_| "The file picker closed.")?
                    .map_err(|e| e.to_string())?
                else {
                    return Ok(None);
                };
                let Some(path) = paths.into_iter().next() else {
                    return Ok(None);
                };
                let values = cx
                    .background_executor()
                    .spawn(async move {
                        let raw = system::read_settings_export(&path)?;
                        preferences::read_transfer(&raw)
                    })
                    .await?;
                let answer = cx
                    .update(|window, cx| {
                        window.prompt(
                            PromptLevel::Warning,
                            "Replace all preferences?",
                            Some(
                                "Apply the appearance, terminal and desktop settings in this file.",
                            ),
                            &["Cancel", "Replace"],
                            cx,
                        )
                    })
                    .map_err(|e| e.to_string())?;
                if answer.await.ok() != Some(1) {
                    return Ok(None);
                }
                // Ignore a closed Settings window even if the OS picker or prompt returns late.
                view.update(cx, |_, cx| preferences::replace(values, cx))
                    .map_err(|e| e.to_string())??;
                Ok(Some("Preferences imported.".into()))
            }
            .await;
            let _ = view.update(cx, |this, cx| this.finish(result, cx));
        })
        .detach();
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(core) = cx.global::<Settings>().owner.clone() else {
            return;
        };
        let json = match preferences::transfer_json(cx) {
            Ok(json) => json,
            Err(e) => {
                self.finish(Err(e), cx);
                return;
            }
        };
        self.busy = true;
        self.status = None;
        let owner = core.clone();
        let directory = cx
            .background_executor()
            .spawn(async move { owner.export_directory() });
        cx.spawn_in(window, async move |view, cx| {
            let result: Result<Option<String>, String> = async {
                let directory = directory.await?;
                let picked = cx
                    .update(|_, cx| {
                        cx.prompt_for_new_path(&directory, Some("lunport-settings.json"))
                    })
                    .map_err(|e| e.to_string())?;
                let Some(path) = picked
                    .await
                    .map_err(|_| "The save dialog closed.")?
                    .map_err(|e| e.to_string())?
                else {
                    return Ok(None);
                };
                let owner = core.clone();
                let target = cx
                    .background_executor()
                    .spawn(async move { owner.review_export_target(&path) })
                    .await?;
                if target.exists() {
                    let name = target
                        .path()
                        .display()
                        .to_string()
                        .escape_debug()
                        .to_string();
                    let answer = cx
                        .update(|window, cx| {
                            window.prompt(
                                PromptLevel::Warning,
                                "Replace this preferences export?",
                                Some(&name),
                                &["Cancel", "Replace"],
                                cx,
                            )
                        })
                        .map_err(|e| e.to_string())?;
                    if answer.await.ok() != Some(1) {
                        return Ok(None);
                    }
                }
                cx.background_executor()
                    .spawn(async move { core.save_settings_export(&json, target) })
                    .await?;
                Ok(Some("Preferences exported.".into()))
            }
            .await;
            let _ = view.update(cx, |this, cx| this.finish(result, cx));
        })
        .detach();
        cx.notify();
    }

    fn review_credentials(&mut self, allow: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let report = migration::identity_migration_status();
        let prompt = allow.then(|| {
            let detail = format!("macOS can ask for permission for each of the {} saved items. You can finish open sessions before restarting Lunport.", report.credentials_need_permission);
            window.prompt(PromptLevel::Info, "Move saved credentials to this installation?", Some(&detail), &["Cancel", "Continue"], cx)
        });
        self.busy = true;
        cx.spawn(async move |view, cx| {
            let accepted = match prompt {
                Some(prompt) => prompt.await.ok() == Some(1),
                None => true,
            };
            let result = if accepted {
                cx.background_executor()
                    .spawn(async move {
                        let (_, restart, stopped) =
                            migration::review_credentials(allow).map_err(|e| e.to_string())?;
                        let mut message =
                            stopped.unwrap_or_else(|| "Checked saved credentials.".to_owned());
                        if restart {
                            message
                                .push_str(" Quit and reopen Lunport to use the moved credentials.");
                        }
                        Ok(Some(message))
                    })
                    .await
            } else {
                Ok(None)
            };
            let _ = view.update(cx, |this, cx| this.finish(result, cx));
        })
        .detach();
        cx.notify();
    }

    fn credential_controls(&self, cx: &mut Context<Self>) -> gpui::Div {
        let status = migration::identity_migration_status();
        let mut row = div().flex().flex_col().items_start().gap_2();
        if status.credentials_need_permission > 0 || status.credentials_retry_helps {
            row = row
                .child("Credentials from the earlier installation")
                .when_some(status.detail, |el, detail| {
                    el.child(detail.escape_debug().to_string())
                });
            if status.credentials_need_permission > 0 {
                row = row.child(
                    Button::new("allow-migration")
                        .label("Review credential permissions…")
                        .disabled(self.busy)
                        .on_click(cx.listener(|v, _, w, cx| v.review_credentials(true, w, cx))),
                );
            }
            if status.credentials_retry_helps {
                row = row.child(
                    Button::new("retry-credentials")
                        .label("Retry credential migration")
                        .disabled(self.busy)
                        .on_click(cx.listener(|v, _, w, cx| v.review_credentials(false, w, cx))),
                );
            }
        }
        row
    }

    fn terminal_choices(&self, cx: &mut Context<Self>) -> gpui::Div {
        let current = cx
            .global::<Settings>()
            .document
            .values
            .terminal_id
            .clone()
            .unwrap_or_else(|| Some("lunport".into()));
        let new_tab = cx
            .global::<Settings>()
            .document
            .values
            .new_tab_connect
            .unwrap_or(false);
        let mut row = div().flex().flex_wrap().gap_2();
        let items = [
            ("Lunport (in app)".to_owned(), Some("lunport".to_owned())),
            ("System default".to_owned(), None),
        ]
        .into_iter()
        .chain(
            self.terminals
                .iter()
                .map(|t| (t.label.clone(), Some(t.id.clone()))),
        );
        for (label, id) in items {
            let selected = current == id;
            let key = gpui::SharedString::from(format!(
                "terminal-choice-{}",
                id.as_deref().unwrap_or("default")
            ));
            row = row.child(Button::new(key).label(label).disabled(selected).on_click(
                cx.listener(move |this, _, _, cx| {
                    if let Err(error) =
                        preferences::change(cx, |v| v.terminal_id = Some(id.clone()))
                    {
                        this.status = Some(error);
                        cx.notify();
                    }
                }),
            ));
        }
        let can_tab = match &current {
            Some(id) => self.terminals.iter().find(|t| &t.id == id),
            None => self.terminals.first(),
        }
        .is_some_and(|t| t.supports_new_tab);
        let mut panel = div()
            .flex()
            .flex_col()
            .items_start()
            .gap_2()
            .child("Open SSH connections in")
            .child(row);
        if can_tab {
            panel = panel.child(
                Button::new("new-tab")
                    .label(if new_tab {
                        "Open in a new tab · On"
                    } else {
                        "Open in a new tab · Off"
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(error) =
                            preferences::change(cx, |v| v.new_tab_connect = Some(!new_tab))
                        {
                            this.status = Some(error);
                            cx.notify();
                        }
                    })),
            );
        }
        panel
    }

    fn finish(&mut self, result: Result<Option<String>, String>, cx: &mut Context<Self>) {
        self.busy = false;
        self.status = result.unwrap_or_else(Some);
        cx.notify();
    }
}

impl Render for Tools {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut links = div().flex().flex_wrap().gap_2();
        let product: &serde_json::Value = product();
        for (label, page) in [
            ("Project", ""),
            ("Releases", "/releases"),
            ("Issues", "/issues"),
            ("License", "/blob/main/LICENSE"),
        ] {
            let url = format!("{}{page}", product["repository"].as_str().unwrap());
            links = links.child(
                Button::new(label)
                    .label(label)
                    .on_click(move |_, _, cx| cx.open_url(&url)),
            );
        }
        div()
            .mt_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(self.credential_controls(cx))
            .child(self.terminal_choices(cx))
            .child(
                Button::new("show-identities")
                    .label(if self.identities.is_some() {
                        "Close OpenSSH identities"
                    } else {
                        "Manage OpenSSH identities…"
                    })
                    .on_click(cx.listener(|view, _, window, cx| {
                        if view.identities.take().is_none() {
                            view.identities =
                                Some(cx.new(|cx| known_hosts::KnownHosts::new(window, cx)));
                        }
                        cx.notify();
                    })),
            )
            .when_some(self.identities.clone(), |el, panel| el.child(panel))
            .child(
                Button::new("show-ai-activity")
                    .label(if self.activity.is_some() {
                        "Close AI access and activity"
                    } else {
                        "Manage AI access and activity…"
                    })
                    .on_click(cx.listener(|view, _, window, cx| {
                        if view.activity.take().is_none() {
                            view.access = ai_access::AiAccess::new_entity(window, cx);
                            view.activity = Some(cx.new(|cx| activity::Activity::new(window, cx)));
                        } else {
                            view.access = None;
                        }
                        cx.notify();
                    })),
            )
            .when_some(self.access.clone(), |el, panel| el.child(panel))
            .when_some(self.activity.clone(), |el, panel| el.child(panel))
            .child("Preferences transfer")
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("export-prefs")
                            .label("Export preferences…")
                            .disabled(self.busy)
                            .on_click(cx.listener(|v, _, w, cx| v.export(w, cx))),
                    )
                    .child(
                        Button::new("import-prefs")
                            .label("Import preferences…")
                            .disabled(self.busy)
                            .on_click(cx.listener(|v, _, w, cx| v.import(w, cx))),
                    ),
            )
            .child(
                Button::new("logs")
                    .label("Open diagnostic logs")
                    .on_click(
                        cx.listener(|v, _, _, cx| match system::diagnostics_directory() {
                            Ok(path) => cx.reveal_path(&path.join("app.log")),
                            Err(e) => {
                                v.status = Some(e);
                                cx.notify();
                            }
                        }),
                    ),
            )
            .when_some(self.status.clone(), |el, text| el.child(text))
            .child(links)
    }
}

fn product() -> &'static serde_json::Value {
    static PRODUCT: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    PRODUCT.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../src/brand/product.json"))
            .expect("product metadata")
    })
}
