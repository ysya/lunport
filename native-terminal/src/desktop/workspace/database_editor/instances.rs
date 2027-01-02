//! The Cloud SQL instances of the project the form names, to pick one instead of typing where it is.
use crate::i18n::{message, tr};
use super::super::cloud::IdentityChanged;
use super::{
    DatabaseEditor,
    form::{Form, segmented},
    shown,
};
use crate::ui;
use gpui::{
    AnyElement, Context, ElementId, Focusable, FontWeight, Subscription, Window, div, prelude::*, px,
    rems,
};
use gpui_component::{ActiveTheme, input::InputEvent};
use lunport_service::desktop_core::database_editor::{
    InstanceSummary, ProjectInstances, addresses, instance_problem, is_project_id, sensitive_field,
    version_name,
};
use std::time::Duration;

/// How long typing in the project or account pauses before Google is asked about what was typed.
const LOOKUP_DELAY: Duration = Duration::from_millis(400);

enum Read {
    /// The project field does not hold a project yet.
    Waiting,
    Loading,
    Failed(String),
    Listed {
        project: String,
        found: ProjectInstances,
    },
}

pub(super) struct Instances {
    /// Whether the list is shown and read. A saved database opens at its typed fields until the person asks for the list.
    listing: bool,
    read: Read,
    /// Names the read whose answer is still wanted.
    generation: u64,
    /// The smoke run lists synthetic instances and never asks Google.
    fixture: bool,
    _events: [Subscription; 4],
}

impl Instances {
    /// The list for a Cloud SQL form; none for any other type.
    pub(super) fn new(
        form: &Form,
        listing: bool,
        window: &mut Window,
        cx: &mut Context<DatabaseEditor>,
    ) -> Option<Self> {
        let (project, google) = form.cloud_lookup_inputs()?;
        let project = cx.subscribe_in(&project, window, |editor, _, event: &InputEvent, _, cx| {
            if matches!(event, InputEvent::Change) {
                editor.list_instances(LOOKUP_DELAY, cx);
                editor.suggest_entitlements(LOOKUP_DELAY, cx);
            }
        });
        // Another profile or account may see other instances, so those of the one before go at once.
        let signed_in = cx.subscribe(&google, |editor, _, _: &IdentityChanged, cx| {
            editor.list_instances(LOOKUP_DELAY, cx);
            editor.suggest_entitlements(LOOKUP_DELAY, cx);
        });
        let drawn = cx.observe(&google, |_, _, cx| cx.notify());
        let connection = form.connection_input()?;
        // Only what the person types moves the form: the field is also filled when an instance is picked or the mode changes.
        let typed = cx.subscribe_in(
            &connection,
            window,
            |editor, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change)
                    && input.read(cx).focus_handle(cx).is_focused(window)
                    && let Some(form) = &mut editor.form
                {
                    form.type_connection(window, cx);
                    cx.notify();
                }
            },
        );
        Some(Self {
            listing,
            read: Read::Waiting,
            generation: 0,
            fixture: false,
            _events: [project, signed_in, drawn, typed],
        })
    }
}

impl DatabaseEditor {
    /// Ask Google about the project and account the form holds once `delay` passed without another change.
    fn list_instances(&mut self, delay: Duration, cx: &mut Context<Self>) {
        let (Some(form), Some(list)) = (&self.form, &mut self.instances) else {
            return;
        };
        if !list.listing || list.fixture {
            return;
        }
        list.generation += 1;
        let generation = list.generation;
        let Some((project, who)) = form
            .cloud_lookup(cx)
            .filter(|(project, _)| is_project_id(project))
        else {
            list.read = Read::Waiting;
            cx.notify();
            return;
        };
        list.read = Read::Loading;
        let core = self.core.clone();
        cx.spawn(async move |editor, cx| {
            cx.background_executor().timer(delay).await;
            let wanted = editor.read_with(cx, |editor, _| {
                editor
                    .instances
                    .as_ref()
                    .is_some_and(|list| list.generation == generation)
            });
            if !wanted.unwrap_or(false) {
                return;
            }
            let asked = project.clone();
            let found = cx
                .background_executor()
                .spawn(async move { core.cloud_sql_instances(&who, &asked) })
                .await;
            let _ = editor.update(cx, |editor, cx| {
                let Some(list) = editor
                    .instances
                    .as_mut()
                    .filter(|list| list.generation == generation)
                else {
                    return;
                };
                list.read = match found {
                    Ok(found) => Read::Listed { project, found },
                    Err(message) => Read::Failed(message),
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(super) fn pick_instance(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (
            Some(form),
            Some(Instances {
                read: Read::Listed { found, .. },
                ..
            }),
        ) = (&mut self.form, &self.instances)
        else {
            return;
        };
        if let Some(instance) = found
            .instances
            .get(index)
            .filter(|instance| instance_problem(instance).is_none())
        {
            form.pick_instance(instance, &found.jump_hosts, window, cx);
            cx.notify();
        }
    }

    /// What the list says of the host an instance without a public IP goes through: for the instance the form is at, the
    /// form's own route; for any other, what picking it does.
    fn host_note(
        &self,
        instance: &InstanceSummary,
        chosen: bool,
        route: Option<&Option<String>>,
        jump_hosts: &[String],
    ) -> Option<String> {
        if instance.public_ip {
            return None;
        }
        let via = |id: &String| {
            let alias = self.hosts.iter().find(|host| &host.id == id).map(|host| &host.alias);
            match alias {
                Some(alias) if sensitive_field(alias) => tr("via a hidden host name").to_owned(),
                Some(alias) => message("via {0}", &[&shown(alias)]),
                None => tr("Host unavailable").to_owned(),
            }
        };
        let unchosen = if jump_hosts.is_empty() {
            tr("Needs a jump host")
        } else {
            tr("Choose a host")
        };
        match (chosen, route, jump_hosts) {
            (true, Some(Some(host)), _) => Some(via(host)),
            (true, Some(None), _) => None,
            (false, _, [host]) => Some(via(host)),
            _ => Some(unchosen.to_owned()),
        }
    }

    /// The choice between picking the instance from the project's list and typing where it is.
    pub(super) fn instance_mode(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let list = self.instances.as_ref()?;
        Some(
            segmented(
                "instance-mode",
                &[tr("Pick from Google Cloud"), tr("Enter a connection name")],
                Some(if list.listing { 0 } else { 1 }),
                self.busy,
                |editor, index, window, cx| {
                    let listing = index == 0;
                    let Some(list) = &mut editor.instances else {
                        return;
                    };
                    if list.listing != listing {
                        list.listing = listing;
                        if listing {
                            editor.list_instances(Duration::ZERO, cx);
                        } else if let Some(form) = &mut editor.form {
                            form.show_connection(window, cx);
                        }
                    }
                },
                cx,
            )
            .into_any_element(),
        )
    }

    pub(super) fn instances_element(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (form, list) = (self.form.as_ref()?, self.instances.as_ref()?);
        if !list.listing {
            return None;
        }
        let theme = cx.theme();
        let (muted, danger, warning, border, primary) = (
            theme.muted_foreground,
            theme.danger,
            theme.warning,
            theme.border,
            theme.primary,
        );
        let hover = ui::mix(theme.muted, gpui::transparent_black(), 0.4);
        let chosen_ground = ui::mix(primary, gpui::transparent_black(), 0.05);
        let note = |text: String, cx: &gpui::App| ui::hint(text, cx);
        let legend = match &list.read {
            Read::Waiting => tr("Cloud SQL instances").to_owned(),
            Read::Listed { project, .. } => message("Cloud SQL instances in {0}", &[&project]),
            _ => match form.cloud_lookup(cx).filter(|(project, _)| !project.is_empty()) {
                Some((project, _)) => message("Cloud SQL instances in {0}", &[&project]),
                None => tr("Cloud SQL instances").to_owned(),
            },
        };
        let mut view = div().flex().flex_col().gap(rems(0.5)).child(
            div()
                .text_size(rems(0.875))
                .font_weight(FontWeight::MEDIUM)
                .child(legend),
        );
        view = match &list.read {
            Read::Waiting => view.child(note(
                tr("Enter a project id to list its Cloud SQL instances.").into(),
                cx,
            )),
            Read::Loading => view.child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.375))
                    .child(ui::icon("loader-circle").size(rems(0.75)).text_color(muted))
                    .child(note(tr("Loading instances…").into(), cx)),
            ),
            Read::Failed(message) => view.child(
                div()
                    .text_size(rems(0.875))
                    .text_color(danger)
                    .child(shown(message)),
            ),
            Read::Listed { project, found } if found.instances.is_empty() => {
                view.child(note(message("No PostgreSQL instances in {0}.", &[&project]), cx))
            }
            Read::Listed { found, .. } => {
                let place = form.cloud_place(cx);
                let mut rows = div()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .border_1()
                    .border_color(border)
                    .rounded(rems(0.5));
                let count = found.instances.len();
                for (index, instance) in found.instances.iter().enumerate() {
                    let chosen = place.as_ref().is_some_and(|(region, name, _)| {
                        *region == instance.region && *name == instance.name
                    });
                    let route = place
                        .as_ref()
                        .filter(|_| chosen)
                        .and_then(|(_, _, route)| route.as_ref());
                    let problem = instance_problem(instance);
                    let mut facts = vec![shown(&instance.region), addresses(instance).to_owned()];
                    if problem.is_none() {
                        facts.extend(self.host_note(instance, chosen, route, &found.jump_hosts));
                        facts.push(tr("IAM sign-in on").into());
                    }
                    let pickable = !self.busy && problem.is_none();
                    let radio = div()
                        .mt(px(3.))
                        .size(rems(0.875))
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .border_1()
                        .border_color(if chosen { primary } else { theme.input })
                        .rounded_full()
                        .when(chosen, |ring| {
                            ring.child(div().size(rems(0.45)).rounded_full().bg(primary))
                        });
                    let name = div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(rems(0.375))
                        .font_weight(FontWeight::MEDIUM)
                        .child(shown(&instance.name))
                        .child(ui::badge(
                            shown(&version_name(&instance.database_version)),
                            ui::Tone::Secondary,
                            cx,
                        ));
                    rows = rows.child(
                        div()
                            .id(ElementId::NamedInteger("pick-instance".into(), index as u64))
                            .flex()
                            .items_start()
                            .gap(rems(0.75))
                            .px(rems(0.75))
                            .py(rems(0.625))
                            .text_size(rems(0.875))
                            .when(index + 1 < count, |row| row.border_b_1().border_color(border))
                            .when(chosen, |row| row.bg(chosen_ground))
                            .when(problem.is_some(), |row| row.text_color(muted))
                            .when(pickable, |row| {
                                row.cursor_pointer()
                                    .hover(move |row| row.bg(hover))
                                    .on_click(cx.listener(move |editor, _, window, cx| {
                                        editor.pick_instance(index, window, cx)
                                    }))
                            })
                            .child(radio)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(name)
                                    .child(note(facts.join(" · "), cx))
                                    .children(problem.map(|problem| {
                                        note(problem.into(), cx).text_color(warning)
                                    })),
                            ),
                    );
                }
                view.child(rows).child(note(
                    tr("Listed from the Cloud SQL Admin API with your Google account. Choosing one fills in the settings below.").into(),
                    cx,
                ))
            }
        };
        Some(view.into_any_element())
    }
}

impl Instances {
    /// Whether the instances are picked from the project's list rather than typed.
    pub(super) fn listing(&self) -> bool {
        self.listing
    }
}

impl DatabaseEditor {
    /// Show `found` as the instances of `project`, for the smoke run.
    pub(super) fn smoke_list_instances(&mut self, project: &str, found: ProjectInstances) {
        if let Some(list) = &mut self.instances {
            list.fixture = true;
            list.listing = true;
            list.generation += 1;
            list.read = Read::Listed {
                project: project.to_owned(),
                found,
            };
        }
    }
}
