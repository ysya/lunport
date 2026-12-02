//! The Cloud SQL instances of the project the form names, to pick one instead of typing where it is.
use super::{DatabaseEditor, form::Form, shown};
use gpui::{AnyElement, Context, ElementId, Subscription, Window, div, prelude::*, rgb};
use gpui_component::{Disableable, Selectable, button::Button, input::InputEvent};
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
    _events: [Subscription; 2],
}

impl Instances {
    /// The list for a Cloud SQL form; none for any other type.
    pub(super) fn new(
        form: &Form,
        listing: bool,
        window: &mut Window,
        cx: &mut Context<DatabaseEditor>,
    ) -> Option<Self> {
        let inputs = form.cloud_lookup_inputs()?;
        let _events = inputs.map(|input| {
            cx.subscribe_in(&input, window, |editor, _, event: &InputEvent, _, cx| {
                if matches!(event, InputEvent::Change) {
                    editor.list_instances(LOOKUP_DELAY, cx);
                }
            })
        });
        Some(Self {
            listing,
            read: Read::Waiting,
            generation: 0,
            fixture: false,
            _events,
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
        let Some((project, account)) = form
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
                .spawn(async move { core.cloud_sql_instances(account.as_deref(), &asked) })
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
            let alias = self.hosts.iter().find(|host| &host.0 == id).map(|h| &h.1);
            match alias {
                Some(alias) if sensitive_field(alias) => "via a hidden host name".to_owned(),
                Some(alias) => format!("via {}", shown(alias)),
                None => "Host unavailable".to_owned(),
            }
        };
        let unchosen = if jump_hosts.is_empty() {
            "Needs a jump host"
        } else {
            "Choose a host"
        };
        match (chosen, route, jump_hosts) {
            (true, Some(Some(host)), _) => Some(via(host)),
            (true, Some(None), _) => None,
            (false, _, [host]) => Some(via(host)),
            _ => Some(unchosen.to_owned()),
        }
    }

    pub(super) fn instances_element(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (form, list) = (self.form.as_ref()?, self.instances.as_ref()?);
        let colors = crate::settings::palette(cx);
        if !list.listing {
            let pick = Button::new("list-instances")
                .label("Pick from Google Cloud")
                .disabled(self.busy)
                .on_click(cx.listener(|editor, _, _, cx| {
                    if let Some(list) = &mut editor.instances {
                        list.listing = true;
                    }
                    editor.list_instances(Duration::ZERO, cx);
                }));
            return Some(div().child(pick).into_any_element());
        }
        let note = |text: String| div().text_xs().text_color(rgb(colors.muted)).child(text);
        let legend = match &list.read {
            Read::Waiting => "Cloud SQL instances".to_owned(),
            _ => match form.cloud_lookup(cx) {
                Some((project, _)) => format!("Cloud SQL instances in {project}"),
                None => "Cloud SQL instances".to_owned(),
            },
        };
        let mut view = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(div().text_sm().child(legend));
        view = match &list.read {
            Read::Waiting => view.child(note(
                "Enter a project id to list its Cloud SQL instances.".into(),
            )),
            Read::Loading => view.child(note("Loading instances…".into())),
            Read::Failed(message) => view.child(
                div()
                    .text_sm()
                    .text_color(rgb(colors.error))
                    .child(shown(message)),
            ),
            Read::Listed { project, found } if found.instances.is_empty() => {
                view.child(note(format!("No PostgreSQL instances in {project}.")))
            }
            Read::Listed { found, .. } => {
                let place = form.cloud_place(cx);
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
                        facts.push("IAM sign-in on".into());
                    }
                    view = view
                        .child(
                            div().child(
                                Button::new(ElementId::NamedInteger(
                                    "pick-instance".into(),
                                    index as u64,
                                ))
                                .label(format!(
                                    "{} · {}",
                                    shown(&instance.name),
                                    shown(&version_name(&instance.database_version))
                                ))
                                .selected(chosen)
                                .disabled(self.busy || problem.is_some())
                                .on_click(cx.listener(
                                    move |editor, _, window, cx| {
                                        editor.pick_instance(index, window, cx)
                                    },
                                )),
                            ),
                        )
                        .child(note(facts.join(" · ")))
                        .children(problem.map(|problem| note(problem.into())));
                }
                view.child(note(
                    "Listed from the Cloud SQL Admin API with your Google account. Choosing one fills in the settings below.".into(),
                ))
            }
        };
        Some(view.into_any_element())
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
