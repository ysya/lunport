use crate::i18n::tr;
use super::super::choices::{Choices, choices};
use crate::ui;
use gpui::{App, Entity, Window, div, prelude::*, rems};
use gpui_component::{
    ActiveTheme,
    input::{Input, InputState},
    select::Select,
};
use lunport_service::desktop_core::tunnels::{ForwardKind, ForwardSpec, TunnelRule};

pub(super) struct Form {
    pub(super) original: Option<TunnelRule>,
    /// What the fields held when the editor opened.
    baseline: TunnelRule,
    name: Entity<InputState>,
    host: Choices<String>,
    pub(super) kind: Choices<ForwardKind>,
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
        Self::starting(original.clone(), original, hosts, window, cx)
    }

    /// The editor of a new rule that opens holding `draft`, host included.
    pub(super) fn prefilled(
        draft: TunnelRule,
        hosts: &[(String, String)],
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        Self::starting(None, Some(draft), hosts, window, cx)
    }

    fn starting(
        original: Option<TunnelRule>,
        start: Option<TunnelRule>,
        hosts: &[(String, String)],
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let held = start.is_some();
        let mut rule = start.unwrap_or_else(new_rule);
        let mut items: Vec<_> = hosts
            .iter()
            .map(|(id, name)| (name.clone(), id.clone()))
            .collect();
        let selected = if held {
            Some(rule.host_id.clone())
        } else {
            items.first().map(|(_, id)| id.clone())
        };
        if let Some(id) = &selected
            && !items.iter().any(|(_, source)| source == id)
        {
            items.push((tr("Saved host unavailable").into(), id.clone()));
        }
        let host = choices(items, selected.as_ref(), window, cx);
        if let Some(id) = &selected {
            rule.host_id = id.clone();
        }
        let baseline = rule.clone();
        let kind = choices(
            [
                (tr("Local — access a remote service"), ForwardKind::Local),
                (tr("Remote — access a service on this computer"), ForwardKind::Remote),
                (tr("SOCKS5 — proxy through the SSH host"), ForwardKind::Dynamic),
            ],
            Some(&rule.forward.kind),
            window,
            cx,
        );
        let name = cx.new(|cx| {
            crate::i18n::input("Production database", window, cx)
                .default_value(rule.name)
        });
        name.update(cx, |field, cx| field.focus(window, cx));
        let mut input =
            |value: String| cx.new(|cx| InputState::new(window, cx).default_value(value));
        Self {
            original,
            baseline,
            name,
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
            .ok_or(tr("Choose a forwarding type."))?;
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
                .ok_or(tr("Choose a saved SSH host."))?,
            forward: ForwardSpec {
                kind,
                bind_address: value(&self.bind),
                port: value(&self.port)
                    .parse()
                    .map_err(|_| tr("Enter a listening port from 0 to 65535."))?,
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
                        .map_err(|_| tr("Enter a destination port from 1 to 65535."))?
                },
            },
        })
    }

    /// Whether the fields still hold what the editor opened with.
    pub(super) fn unchanged(&self, cx: &App) -> bool {
        self.read(cx).is_ok_and(|rule| rule == self.baseline)
    }

    /// The editor's fields, in the web interface's order.
    pub(super) fn render(&self, busy: bool, cx: &App) -> Vec<gpui::AnyElement> {
        let theme = cx.theme();
        let text = |label: &'static str, input: &Entity<InputState>| {
            ui::field(label, ui::field_size(Input::new(input)).disabled(busy))
        };
        let pair = |first: gpui::Div, second: gpui::Div| {
            div()
                .flex()
                .gap(rems(0.75))
                .child(first.flex_1())
                .child(second.w(rems(7.)).flex_none())
        };
        let kind = self.kind.read(cx).selected_value().copied();
        let remote = kind == Some(ForwardKind::Remote);
        let mut fields = vec![
            text(tr("Name"), &self.name).into_any_element(),
            ui::field(tr("SSH host"), ui::field_size(Select::new(&self.host)).disabled(busy))
                .into_any_element(),
            ui::field(tr("Type"), ui::field_size(Select::new(&self.kind)).disabled(busy))
                .into_any_element(),
            pair(
                text(
                    if remote {
                        tr("Listen address on SSH host")
                    } else {
                        tr("Listen address on this computer")
                    },
                    &self.bind,
                ),
                text(tr("Listen port"), &self.port),
            )
            .into_any_element(),
            ui::hint(
                if remote {
                    tr("127.0.0.1 listens on loopback. Port 0 chooses an available port. The SSH server must permit remote forwarding.")
                } else {
                    tr("127.0.0.1 listens on loopback. Port 0 chooses an available port.")
                },
                cx,
            )
            .into_any_element(),
        ];
        fields.push(if kind == Some(ForwardKind::Dynamic) {
            div()
                .p(rems(0.75))
                .rounded(rems(0.5))
                .bg(ui::mix(theme.muted, gpui::transparent_black(), 0.5))
                .text_size(rems(0.875))
                .line_height(gpui::relative(1.45))
                .text_color(theme.muted_foreground)
                .child(tr("Set your browser or tool to use this SOCKS5 address. Destination names are resolved through the SSH host."))
                .into_any_element()
        } else {
            pair(
                text(
                    if remote {
                        tr("Destination from this computer")
                    } else {
                        tr("Destination from SSH host")
                    },
                    &self.destination,
                ),
                text(tr("Destination port"), &self.target_port),
            )
            .into_any_element()
        });
        fields
    }
    pub(super) fn watch_kind(
        &self,
        cx: &mut gpui::Context<super::TunnelDocument>,
    ) -> gpui::Subscription {
        cx.observe(&self.kind, |_, _, cx| cx.notify())
    }
}
