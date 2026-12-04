//! A persistent notice about AI tool settings after a profile migration.
use gpui::{AnyElement, App, Global, div, prelude::*, rems};
use lunport_service::identity_migration::{self as migration, mcp_configs::McpNotice};

struct Notice {
    item: Option<McpNotice>,
    preview: bool,
}

impl Global for Notice {}

pub(crate) fn load(cx: &mut App) {
    let read = cx.background_executor().spawn(async { migration::mcp_notice() });
    cx.spawn(async move |cx| {
        let item = read.await;
        if item.is_some() {
            let _ = cx.update(|cx| {
                cx.set_global(Notice { item, preview: false });
                cx.refresh_windows();
            });
        }
    })
    .detach();
}

fn dismiss(cx: &mut App) {
    let notice = cx.global_mut::<Notice>();
    if let Some(item) = notice.item.take().filter(|_| !notice.preview) {
        let seen: Vec<_> = item.failed.iter().map(|failure| failure.client).collect();
        cx.background_executor()
            .spawn(async move {
                if let Err(error) = migration::dismiss_mcp_notice(&seen) {
                    eprintln!("The MCP settings notice's dismissal was not recorded: {error}");
                }
            })
            .detach();
    }
    cx.refresh_windows();
}

/// Identity reminders share a stack so dismissal and actions stay available on both cards.
pub(crate) fn render(cx: &App) -> Option<AnyElement> {
    let mcp = cx.try_global::<Notice>().and_then(|notice| notice.item.as_ref())
        .map(|item| crate::settings::migration_card(item, |_, _, cx| dismiss(cx), true, cx));
    #[cfg(target_os = "macos")]
    let credentials = super::permission::notice(cx);
    #[cfg(not(target_os = "macos"))]
    let credentials: Option<AnyElement> = None;
    if mcp.is_none() && credentials.is_none() {
        return None;
    }
    let toast = div()
        .id("identity-migration-mcp-settings")
        .absolute()
        .right(rems(1.5))
        .bottom(rems(1.5))
        .w(rems(22.25))
        .flex()
        .flex_col()
        .gap(rems(0.5))
        .occlude()
        .children(credentials)
        .children(mcp);
    Some(gpui::deferred(toast).with_priority(2).into_any_element())
}

#[cfg(debug_assertions)]
pub(crate) fn preview(cx: &mut App) {
    use lunport_service::desktop_core::ai::SetupClient;
    cx.set_global(Notice {
        preview: true,
        item: Some(McpNotice {
            updated: vec![SetupClient::Codex],
            failed: vec![],
        }),
    });
    cx.refresh_windows();
}
