//! The Settings categories in the web interface's order and words, and the search over their sections.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Category {
    General,
    Appearance,
    Connections,
    LocalData,
    Ai,
    Updates,
    Diagnostics,
    About,
}

impl Category {
    pub(super) const ALL: [Self; 8] = [
        Self::General,
        Self::Appearance,
        Self::Connections,
        Self::LocalData,
        Self::Ai,
        Self::Updates,
        Self::Diagnostics,
        Self::About,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Appearance => "Appearance",
            Self::Connections => "Connections",
            Self::LocalData => "Local data",
            Self::Ai => "AI access",
            Self::Updates => "Updates",
            Self::Diagnostics => "Diagnostics",
            Self::About => "About",
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::General => "Startup, window behavior and shortcuts.",
            Self::Appearance => "Color themes, light and dark mode, text size and motion.",
            Self::Connections => "Terminal preferences, file transfers and trusted server identities.",
            Self::LocalData => "Your local library, workspace tools and preferences.",
            Self::Ai => "Manage AI resources, approvals and local tools.",
            Self::Updates => "Installed version, release channel and update status.",
            Self::Diagnostics => "Local diagnostic logs and workspace capabilities.",
            Self::About => "Lunport, project links and license.",
        }
    }

    pub(super) fn group(self) -> &'static str {
        match self {
            Self::General | Self::Appearance | Self::Connections => "Application",
            Self::LocalData | Self::Ai => "Workspace",
            Self::Updates | Self::Diagnostics | Self::About => "Maintenance",
        }
    }

    pub(super) fn icon(self) -> &'static str {
        match self {
            Self::General => "settings-2",
            Self::Appearance => "sun-moon",
            Self::Connections => "square-terminal",
            Self::LocalData => "folder-cog",
            Self::Ai => "bot",
            Self::Updates => "refresh-cw",
            Self::Diagnostics => "sliders-horizontal",
            Self::About => "info",
        }
    }

    /// Whether this build has what the category shows: the categories beyond appearance, terminals and the product need the
    /// library's owner.
    pub(super) fn available(self) -> bool {
        cfg!(feature = "owned-core")
            || matches!(self, Self::Appearance | Self::Connections | Self::About)
    }

    /// The category a window opens on when none was chosen before.
    pub(super) fn first() -> Self {
        Self::ALL
            .into_iter()
            .find(|category| category.available())
            .unwrap_or(Self::Appearance)
    }
}

pub(super) const GROUPS: [&str; 3] = ["Application", "Workspace", "Maintenance"];

/// A section the search finds: where it is, its title and the words it is found by.
pub(super) struct Entry {
    pub category: Category,
    pub title: &'static str,
    pub detail: &'static str,
}

const ENTRIES: &[Entry] = &[
    Entry { category: Category::General, title: "Startup & window", detail: "Menu bar, tray icon, close Workspace when the last tab closes and launch at login" },
    Entry { category: Category::General, title: "Quick connect", detail: "Global keyboard hotkey shortcut" },
    Entry { category: Category::General, title: "Language", detail: "Interface language: English" },
    Entry { category: Category::Appearance, title: "Color theme", detail: "Lunport, Nord, Dracula, Catppuccin, Tokyo Night, Solarized, One Dark Pro, GitHub, Gruvbox, Rosé Pine, Everforest, Kanagawa; palette colors; system, light or dark mode" },
    Entry { category: Category::Appearance, title: "Display", detail: "Text and font size; reduced motion" },
    Entry { category: Category::Connections, title: "Terminal", detail: "Default terminal and new tab connections" },
    Entry { category: Category::Connections, title: "In-app terminal", detail: "SSH sessions, terminal font text size, blink cursor, search, keyboard shortcuts and colors" },
    Entry { category: Category::Connections, title: "Known hosts", detail: "Server identities, trusted host fingerprints and OpenSSH known_hosts" },
    Entry { category: Category::LocalData, title: "Library & workspace tools", detail: "Local hosts, Groups and keys, import or export settings, saved workspaces and automatic Sync" },
    Entry { category: Category::LocalData, title: "Preferences transfer", detail: "Export settings to JSON or import and replace preferences" },
    Entry { category: Category::Ai, title: "Allow AI access", detail: "Turn AI access (MCP) on or off; local approval broker status" },
    Entry { category: Category::Ai, title: "AI operation approval", detail: "Ask and Auto-log command and file transfer review" },
    Entry { category: Category::Connections, title: "File transfers", detail: "Adjust the single-file SCP transfer limit" },
    Entry { category: Category::Ai, title: "Connect an AI tool", detail: "Set up Codex, Claude, Cursor, VS Code or other MCP clients" },
    Entry { category: Category::Ai, title: "Resource access", detail: "Allowed hosts, Groups and subgroups; grant or revoke AI permissions" },
    Entry { category: Category::Ai, title: "Database access", detail: "Direct AI SQL grants for Cloud SQL and PostgreSQL databases, and local port permissions" },
    Entry { category: Category::Ai, title: "Activity", detail: "Latest AI activity and the AI activity page with every result" },
    Entry { category: Category::Updates, title: "Software update", detail: "Installed version, check, download, install and restart" },
    Entry { category: Category::Updates, title: "Update preferences", detail: "Stable or Beta release channel and automatic checks" },
    Entry { category: Category::About, title: "About Lunport", detail: "Your SSH workspace, version, GitHub, release notes, support, license and Frank Sung" },
    Entry { category: Category::Diagnostics, title: "Diagnostic logs", detail: "Open local startup and error logs" },
    Entry { category: Category::Diagnostics, title: "Workspace capabilities", detail: "Built-in SSH engine, local data and AI access boundaries" },
];

/// Lower case and without the one accent the sections' words have, so "rose pine" finds Rosé Pine.
fn plain(text: &str) -> String {
    text.to_lowercase().replace('é', "e")
}

/// The sections every word of `query` is found in, by the category's name, the section's title or its words.
pub(super) fn search(query: &str) -> Vec<&'static Entry> {
    let words: Vec<String> = query.split_whitespace().map(plain).collect();
    if words.is_empty() {
        return Vec::new();
    }
    ENTRIES
        .iter()
        .filter(|entry| entry.category.available())
        .filter(|entry| {
            let text =
                plain(&format!("{} {} {}", entry.category.label(), entry.title, entry.detail));
            words.iter().all(|word| text.contains(word))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_needs_every_word_and_reads_the_category_name() {
        assert!(search("  ").is_empty());
        let theme: Vec<_> = search("theme").iter().map(|entry| entry.title).collect();
        assert_eq!(theme, ["Color theme"]);
        let logs: Vec<_> = search("open LOGS").iter().map(|entry| entry.title).collect();
        if Category::Diagnostics.available() {
            assert_eq!(logs, ["Diagnostic logs"]);
        } else {
            // A build without the library's owner hides the category, and its sections with it.
            assert!(logs.is_empty());
        }
        let workspaces: Vec<_> = search("local data saved workspaces")
            .iter()
            .map(|entry| entry.title)
            .collect();
        if Category::LocalData.available() {
            assert_eq!(workspaces, ["Library & workspace tools"]);
        } else {
            assert!(workspaces.is_empty());
        }
        let terminal = search("connections terminal");
        assert!(terminal.iter().all(|entry| entry.category == Category::Connections));
        assert!(search("theme nothing-like-this").is_empty());
    }

    #[test]
    fn every_color_theme_is_found_by_its_name_with_or_without_its_accent() {
        let names = lunport_terminal_replay::colors::presets().map(|(_, theme)| theme.name.as_str());
        for name in names.chain(["rose pine"]) {
            let found: Vec<_> = search(name).iter().map(|entry| entry.title).collect();
            assert!(found.contains(&"Color theme"), "{name}: {found:?}");
        }
    }

    #[test]
    fn ai_access_goes_by_one_name_and_is_still_found_by_its_protocol() {
        // The feature is "AI access" everywhere; MCP is the protocol it speaks, which people still search for.
        assert!(ENTRIES.iter().all(|entry| !entry.title.contains("MCP")));
        // A build without the owned core has no AI access category to search.
        if Category::Ai.available() {
            let found = search("mcp");
            assert!(found.iter().any(|entry| entry.title == "Allow AI access"));
            assert!(found.iter().all(|entry| entry.category == Category::Ai));
        }
    }

    #[test]
    fn the_transfer_limit_is_found_under_connections() {
        // The limit applies to the person's own transfers as well as an AI client's, so it is a connection setting.
        let found = search("transfer limit");
        assert_eq!(found.iter().map(|entry| entry.title).collect::<Vec<_>>(), ["File transfers"]);
        assert!(found.iter().all(|entry| entry.category == Category::Connections));
    }

    #[test]
    fn search_offers_no_setting_for_host_tags() {
        // Tags are shown in a host's details and in the browse column, and no setting hides them.
        assert!(search("tags").is_empty());
        let display: Vec<_> = search("reduced motion").iter().map(|entry| entry.title).collect();
        assert_eq!(display, ["Display"]);
    }

    #[test]
    fn every_category_is_in_one_of_the_groups_in_order() {
        let mut seen = 0;
        for group in GROUPS {
            let members: Vec<_> = Category::ALL.iter().filter(|c| c.group() == group).collect();
            assert!(!members.is_empty());
            seen += members.len();
        }
        assert_eq!(seen, Category::ALL.len());
        assert!(Category::first().available());
    }
}
