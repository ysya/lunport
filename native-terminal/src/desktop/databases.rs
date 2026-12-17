use crate::i18n::tr;
#[cfg(feature = "owned-core")]
use crate::i18n::message;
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
        (tr("Type"), &db.kind),
        (tr("Target"), &db.target),
        (tr("Route"), &db.route),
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

/// What is asked before a saved database's password is forgotten, wherever it is asked: the question and what forgetting does.
/// `synced` is whether the password is the library's, which every device holds.
#[cfg(feature = "owned-core")]
pub(crate) fn forget_password_question(name: &str, synced: bool) -> (String, &'static str) {
    let detail = if synced {
        tr("The saved password is removed from all your devices. Lunport asks for it the next time you connect.")
    } else {
        tr("Lunport asks for it the next time you connect.")
    };
    (message("Forget the password of {0}?", &[&name]), detail)
}

/// What is asked before a saved database is deleted, from its details or from its editor: the question and what deleting
/// does. `synced` is whether it is the library's, which the other devices hold too; `cloud_sql` whether it is a Cloud SQL
/// instance, whose local port may be running on another device.
#[cfg(feature = "owned-core")]
pub(crate) fn delete_database_question(name: &str, synced: bool, cloud_sql: bool) -> (String, &'static str) {
    let detail = match (synced, cloud_sql) {
        (true, true) => {
            tr("This removes the saved database from your synced devices. A database already running on another device keeps running there until it is stopped.")
        }
        (true, false) => tr("This removes the saved database from your synced devices."),
        (false, _) => tr("This removes the saved database."),
    };
    (message("Delete {0}?", &[&name]), detail)
}

/// Why a saved database cannot be edited or deleted now, for the line under its Edit and Delete buttons: the library is
/// read-only here, sync waits for a review, or the database's local port is running. None when it can be changed.
#[cfg(feature = "owned-core")]
pub(crate) fn change_block(editable: bool, blocked: bool, port_active: bool) -> Option<&'static str> {
    if !editable {
        Some(tr("Restore this device’s access in Sync to edit this library."))
    } else if blocked {
        Some(tr("Sync needs a review before this database can be changed."))
    } else if port_active {
        Some(tr("Stop this database’s local port before editing or deleting it."))
    } else {
        None
    }
}

#[cfg(all(test, feature = "owned-core"))]
mod tests {
    use super::{change_block, delete_database_question, forget_password_question};

    #[test]
    fn a_database_that_cannot_be_changed_says_why() {
        assert_eq!(change_block(true, false, false), None);
        assert_eq!(
            change_block(true, false, true),
            Some("Stop this database’s local port before editing or deleting it.")
        );
        assert_eq!(
            change_block(true, true, false),
            Some("Sync needs a review before this database can be changed.")
        );
        // A library that cannot be changed here says so first: stopping the port would not help.
        assert_eq!(
            change_block(false, true, true),
            Some("Restore this device’s access in Sync to edit this library.")
        );
    }

    #[test]
    fn deleting_a_database_says_what_happens_on_the_other_devices() {
        assert_eq!(
            delete_database_question("orders", false, true),
            ("Delete orders?".to_owned(), "This removes the saved database.")
        );
        assert_eq!(
            delete_database_question("orders", true, false).1,
            "This removes the saved database from your synced devices."
        );
        assert_eq!(
            delete_database_question("orders", true, true).1,
            "This removes the saved database from your synced devices. A database already running on another device keeps running there until it is stopped."
        );
    }

    #[test]
    fn forgetting_a_password_says_which_devices_lose_it() {
        assert_eq!(
            forget_password_question("orders", true),
            (
                "Forget the password of orders?".to_owned(),
                "The saved password is removed from all your devices. Lunport asks for it the next time you connect."
            )
        );
        assert_eq!(forget_password_question("orders", false).1, "Lunport asks for it the next time you connect.");
    }
}
