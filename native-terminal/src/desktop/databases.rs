use gpui::{div, prelude::*, rgb};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
pub struct Database {
    #[cfg(feature = "owned-core")]
    #[serde(skip)]
    pub environment: Option<lunport_service::desktop_core::sql::ports::DatabaseEnvironment>,
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub route: String,
    #[cfg(feature = "owned-core")]
    #[serde(skip)]
    pub supports_console: bool,
}

pub fn details(db: &Database, colors: crate::settings::Palette) -> impl gpui::IntoElement {
    let mut panel = div()
        .flex()
        .flex_col()
        .gap_2()
        .p_4()
        .child(div().text_lg().child(db.name.clone()));
    for (label, value) in [
        ("Type", &db.kind),
        ("Target", &db.target),
        ("Route", &db.route),
    ] {
        panel = panel.child(
            div()
                .flex()
                .gap_3()
                .child(div().text_color(rgb(colors.muted)).child(label))
                .child(value.clone()),
        );
    }
    panel
}

pub fn smoke_database() -> Database {
    Database {
        #[cfg(feature = "owned-core")]
        environment: Some(lunport_service::desktop_core::sql::ports::DatabaseEnvironment::Prod),
        id: "00000000000000d1".into(),
        name: "orders".into(),
        kind: "PostgreSQL".into(),
        target: "web-1:5432".into(),
        route: "Direct".into(),
        #[cfg(feature = "owned-core")]
        supports_console: true,
    }
}
