use super::super::choices::{Choices, choices};
use gpui::{App, Entity, Window, div, prelude::*};
use gpui_component::{
    input::{Input, InputState},
    select::Select,
};
use lunport_service::desktop_core::tunnels::{ForwardKind, ForwardSpec, TunnelRule};

pub(super) struct Form {
    pub(super) original: Option<TunnelRule>,
    name: Entity<InputState>,
    host: Choices<String>,
    kind: Choices<ForwardKind>,
    bind: Entity<InputState>,
    port: Entity<InputState>,
    destination: Entity<InputState>,
    target_port: Entity<InputState>,
}

pub(super) fn new_rule() -> TunnelRule {
    TunnelRule {
        id: String::new(),
        name: String::new(),
        host_id: String::new(),
        forward: ForwardSpec {
            kind: ForwardKind::Local,
            bind_address: "127.0.0.1".into(),
            port: 15432,
            target_host: "127.0.0.1".into(),
            target_port: 5432,
        },
    }
}
impl Form {
    pub(super) fn new(
        original: Option<TunnelRule>,
        hosts: &[(String, String)],
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let rule = original.clone().unwrap_or_else(new_rule);
        let mut items: Vec<_> = hosts
            .iter()
            .map(|(id, name)| (name.clone(), id.clone()))
            .collect();
        let selected = if original.is_some() {
            Some(rule.host_id.clone())
        } else {
            items.first().map(|(_, id)| id.clone())
        };
        if let Some(id) = &selected
            && !items.iter().any(|(_, source)| source == id)
        {
            items.push(("Saved host unavailable".into(), id.clone()));
        }
        let host = choices(items, selected.as_ref(), window, cx);
        let kind = choices(
            [
                ("Local", ForwardKind::Local),
                ("Remote", ForwardKind::Remote),
                ("Dynamic (SOCKS5)", ForwardKind::Dynamic),
            ],
            Some(&rule.forward.kind),
            window,
            cx,
        );
        let mut input =
            |value: String| cx.new(|cx| InputState::new(window, cx).default_value(value));
        Self {
            original,
            name: input(rule.name),
            host,
            kind,
            bind: input(rule.forward.bind_address),
            port: input(rule.forward.port.to_string()),
            destination: input(rule.forward.target_host),
            target_port: input(rule.forward.target_port.to_string()),
        }
    }

    pub(super) fn read(&self, cx: &App) -> Result<TunnelRule, String> {
        let value = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        let kind = *self
            .kind
            .read(cx)
            .selected_value()
            .ok_or("Choose a forwarding type.")?;
        let dynamic = kind == ForwardKind::Dynamic;
        Ok(TunnelRule {
            id: self
                .original
                .as_ref()
                .map(|r| r.id.clone())
                .unwrap_or_default(),
            name: value(&self.name),
            host_id: self
                .host
                .read(cx)
                .selected_value()
                .cloned()
                .ok_or("Choose a saved SSH host.")?,
            forward: ForwardSpec {
                kind,
                bind_address: value(&self.bind),
                port: value(&self.port)
                    .parse()
                    .map_err(|_| "Enter a listening port from 0 to 65535.")?,
                target_host: if dynamic {
                    String::new()
                } else {
                    value(&self.destination)
                },
                target_port: if dynamic {
                    0
                } else {
                    value(&self.target_port)
                        .parse()
                        .map_err(|_| "Enter a destination port from 1 to 65535.")?
                },
            },
        })
    }

    pub(super) fn render(&self, busy: bool, cx: &App) -> gpui::Div {
        let text = |label: &'static str, input: &Entity<InputState>| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(label)
                .child(Input::new(input).disabled(busy))
        };
        let kind = self.kind.read(cx).selected_value().copied();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(text("Name", &self.name))
            .child("SSH host")
            .child(Select::new(&self.host).disabled(busy))
            .child("Forwarding type")
            .child(Select::new(&self.kind).disabled(busy))
            .child(text(
                if kind == Some(ForwardKind::Remote) {
                    "Listen address on SSH host"
                } else {
                    "Listen address on this computer"
                },
                &self.bind,
            ))
            .child(text("Listen port (0 for automatic)", &self.port))
            .when(kind != Some(ForwardKind::Dynamic), |form| {
                form.child(text("Destination host", &self.destination))
                    .child(text("Destination port", &self.target_port))
            })
    }
    pub(super) fn watch_kind(
        &self,
        cx: &mut gpui::Context<super::TunnelDocument>,
    ) -> gpui::Subscription {
        cx.observe(&self.kind, |_, _, cx| cx.notify())
    }
}
