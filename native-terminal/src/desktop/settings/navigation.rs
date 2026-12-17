//! The Settings categories, and the search over their sections.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Category {
    General,
    Appearance,
    Terminal,
    Connections,
    LocalData,
    Ai,
    Updates,
    Diagnostics,
    About,
}

impl Category {
    pub(super) const ALL: [Self; 9] = [
        Self::General,
        Self::Appearance,
        Self::Terminal,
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
            Self::Terminal => "Terminal",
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
            Self::General => "Language, startup, window behavior and shortcuts.",
            Self::Appearance => "App appearance, text size and motion.",
            Self::Terminal => "Colors, text size and session behavior for the in-app terminal and tmux.",
            Self::Connections => "Default terminal, file transfers and trusted server identities.",
            Self::LocalData => "Your local library, workspace tools and preferences.",
            Self::Ai => "Manage AI resources, approvals and local tools.",
            Self::Updates => "Installed version, release channel and update status.",
            Self::Diagnostics => "Local diagnostic logs and workspace capabilities.",
            Self::About => "Lunport, project links and license.",
        }
    }

    pub(super) fn group(self) -> &'static str {
        match self {
            Self::General | Self::Appearance | Self::Terminal | Self::Connections => "Application",
            Self::LocalData | Self::Ai => "Workspace",
            Self::Updates | Self::Diagnostics | Self::About => "Maintenance",
        }
    }

    pub(super) fn icon(self) -> &'static str {
        match self {
            Self::General => "settings-2",
            Self::Appearance => "sun-moon",
            Self::Terminal => "square-terminal",
            Self::Connections => "server",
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
            || matches!(self, Self::Appearance | Self::Terminal | Self::About)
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
    Entry { category: Category::General, title: "Startup & window", detail: "Menu bar, tray icon, keep running, close Workspace when the last tab closes and launch at login" },
    Entry { category: Category::General, title: "Quick connect", detail: "Global keyboard hotkey shortcut" },
    Entry { category: if cfg!(feature = "owned-core") { Category::General } else { Category::Appearance }, title: "Language", detail: "Language, English, Japanese, Korean, Traditional Chinese, Simplified Chinese" },
    Entry { category: Category::Terminal, title: "Terminal theme", detail: "Lunport, Nord, Dracula, Catppuccin, Tokyo Night, Solarized, One Dark Pro, GitHub, Gruvbox, Rosé Pine, Everforest, Kanagawa; color palette, ANSI, tmux, font and text size, Follow app, light or dark mode" },
    Entry { category: Category::Appearance, title: "Display", detail: "System, light or dark mode; text and font size; reduced motion" },
    Entry { category: Category::Connections, title: "Terminal", detail: "Default terminal and open connections in a new tab" },
    Entry { category: Category::Terminal, title: "Sessions", detail: "SSH sessions, blink cursor, scrollback, close confirmation, automatically reconnect, search and keyboard shortcuts" },
    Entry { category: Category::Connections, title: "Known hosts", detail: "Server identities, trusted host fingerprints and OpenSSH known_hosts" },
    Entry { category: Category::LocalData, title: "Hosts and Groups", detail: "Local hosts, Groups and keys, import or export settings and saved workspaces" },
    Entry { category: Category::LocalData, title: "Automatic sync", detail: "Account, devices and encrypted sync" },
    Entry { category: Category::LocalData, title: "App preferences", detail: "Export settings to JSON or import and replace preferences" },
    Entry { category: Category::Ai, title: "Enable AI access", detail: "Turn AI access (MCP) on or off; local approval broker status" },
    Entry { category: Category::Ai, title: "AI operation approval", detail: "Ask and Auto-log command and file transfer review" },
    Entry { category: Category::Connections, title: "File transfers", detail: "Adjust the single-file SCP transfer limit" },
    Entry { category: Category::Ai, title: "Connect an AI tool", detail: "Set up Codex, Claude, Cursor, VS Code or other MCP clients" },
    Entry { category: Category::Ai, title: "Resource access", detail: "Allowed hosts, Groups and subgroups; grant or revoke AI permissions" },
    Entry { category: Category::Ai, title: "Database access", detail: "Direct AI SQL grants for Cloud SQL and PostgreSQL databases, and local port permissions" },
    Entry { category: Category::Ai, title: "Activity", detail: "Latest AI activity and the AI activity page with every result" },
    Entry { category: Category::Updates, title: "Software update", detail: "Installed version, check, download, install and restart" },
    Entry { category: Category::Updates, title: "Update preferences", detail: "Stable or Beta release channel and automatic checks" },
    Entry { category: Category::About, title: "About Lunport", detail: "Your SSH workspace, version, GitHub, release notes, support, report an issue, license and Frank Sung" },
    Entry { category: Category::Diagnostics, title: "Diagnostic logs", detail: "Open local startup and error logs" },
    Entry { category: Category::Diagnostics, title: "Workspace capabilities", detail: "Built-in SSH engine, local data and AI access boundaries" },
];

/// Lower case and without the one accent the sections' words have, so "rose pine" finds Rosé Pine.
fn plain(text: &str) -> String {
    text.to_lowercase().replace('é', "e")
}

/// English keys stay stable across language changes and identify the controls to focus.
fn row_names(entry: &Entry) -> &'static [&'static str] {
    match entry.title {
        "Display" => &["Text size", "Motion", "Color mode"],
        "Sessions" => &["Scrollback per new terminal", "Automatically reconnect", "Confirm before closing a terminal", "Blink cursor"],
        "Startup & window" => &["Launch at login", "Keep running after closing Connections and Workspace", "Close Workspace when the last tab closes", "Show menu bar icon", "Show system tray icon"],
        "Language" => &["Interface language"],
        "Quick connect" => &["Global quick-connect hotkey"],
        "Known hosts" => &["Saved server identities"],
        "Terminal" => &["Open connections in a new tab", "Default terminal"],
        "File transfers" => &["Single-file transfer limit"],
        "Database access" => &["Resource access"],
        "App preferences" => &["Import app preferences", "Export app preferences"],
        "Hosts and Groups" => &["Import hosts and Groups", "Export hosts and Groups"],
        "Update preferences" => &["Check automatically", "Release channel"],
        "About Lunport" => &["Report an issue", "License", "Release notes", "Project"],
        "Terminal theme" => &["Terminal text size", "Color mode"],
        _ => &[],
    }
}

/// Resolve a result to the displayed row, including named terminal palettes.
pub(super) fn target(entry: &Entry, query: &str) -> &'static str {
    let q = plain(query);
    if let Some(row) = row_names(entry).iter().find(|row| {
        let label = plain(crate::i18n::tr(row));
        label == q || (!q.is_ascii() && label.contains(&q))
    }) {
        return row;
    }
    let has = |word: &str| q.split_whitespace().any(|part| part.len() >= 3 && word.contains(part));
    match entry.title {
        "Terminal theme" => {
            let terms: Vec<_> = q.split_whitespace()
                .filter(|word| !matches!(*word, "terminal" | "theme" | "color" | "palette" | "dark" | "light"))
                .collect();
            if !terms.is_empty() {
                for (id, theme) in lunport_terminal_replay::colors::presets() {
                    let name = plain(&theme.name);
                    if terms.iter().all(|word| name.contains(word)) {
                        return id;
                    }
                }
            }
            if has("font text size") { "Terminal text size" } else { "Color mode" }
        }
        "Display" if has("font text size") => "Text size",
        "Display" if has("motion reduced") => "Motion",
        "Display" => "Color mode",
        "Sessions" if has("scrollback") => "Scrollback per new terminal",
        "Sessions" if has("reconnect automatically") => "Automatically reconnect",
        "Sessions" if has("close confirmation") => "Confirm before closing a terminal",
        "Sessions" => "Blink cursor",
        "Startup & window" if has("launch login") => "Launch at login",
        "Startup & window" if has("keep running") => "Keep running after closing Connections and Workspace",
        "Startup & window" if has("last tab close") => "Close Workspace when the last tab closes",
        "Language" => "Interface language",
        "Quick connect" => "Global quick-connect hotkey",
        "Known hosts" => "Saved server identities",
        "Terminal" if has("new tab") => "Open connections in a new tab",
        "Terminal" => "Default terminal",
        "File transfers" => "Single-file transfer limit",
        "Database access" => "Resource access",
        "App preferences" if has("import replace") => "Import app preferences",
        "App preferences" if has("export") => "Export app preferences",
        "Hosts and Groups" if has("import") => "Import hosts and Groups",
        "Hosts and Groups" if has("export saved workspaces") => "Export hosts and Groups",
        "Update preferences" if has("automatic") => "Check automatically",
        "Update preferences" => "Release channel",
        "About Lunport" if has("support issue") => "Report an issue",
        "About Lunport" if has("license") => "License",
        "About Lunport" if has("release notes") => "Release notes",
        "About Lunport" => "Project",
        title => title,
    }
}

/// The sections every word of `query` is found in, by the category's name, the section's title or its words.
pub(super) fn search(query: &str) -> Vec<&'static Entry> {
    search_in(query, crate::i18n::Language::current())
}

fn search_in(query: &str, lang: crate::i18n::Language) -> Vec<&'static Entry> {
    let words: Vec<String> = query.split_whitespace().map(plain).collect();
    if words.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<_> = ENTRIES
        .iter()
        .filter(|entry| entry.category.available())
        .filter(|entry| {
            let label = entry.category.label();
            let mut text = plain(&format!(
                "{label} {} {} {} {} {}", entry.title, entry.detail, lang.translate(label),
                lang.translate(entry.title), lang.translate(entry.detail),
            ));
            for row in row_names(entry) {
                text.push(' ');
                text.push_str(&plain(row));
                text.push(' ');
                text.push_str(&plain(lang.translate(row)));
            }
            if entry.title == "Language" {
                text.push_str(" 日本語 한국어 繁體中文 简体中文 語言 语言 言語 언어");
            }
            words.iter().all(|word| text.contains(word))
        })
        .collect();
    let query = plain(query.trim());
    results.sort_by_key(|entry| {
        !std::iter::once(entry.title).chain(row_names(entry).iter().copied())
            .any(|key| plain(key) == query || plain(lang.translate(key)) == query)
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_languages_even_when_the_current_language_is_unfamiliar() {
        for lang in crate::i18n::Language::ALL {
            for query in ["language", "日本語", "한국어", "繁體中文", "简体中文", "語言", "语言", "言語", "언어"] {
                let entry = search_in(query, lang)[0];
                assert_eq!(entry.title, "Language", "{query}");
                assert_eq!(target(entry, query), "Interface language");
            }
            assert_eq!(search_in(lang.translate("Text size"), lang)[0].category, Category::Appearance);
            assert_eq!(search_in("scrollback", lang)[0].title, "Sessions");
        }
    }

    #[test]
    fn search_targets_a_row_or_palette_without_selecting_it() {
        for (query, row) in [
            ("scrollback", "Scrollback per new terminal"),
            ("Nord", "nord"),
            ("terminal rose pine", "rose-pine"),
            ("terminal font size", "Terminal text size"),
            ("reconnect", "Automatically reconnect"),
        ] {
            assert_eq!(target(search(query)[0], query), row);
        }
        if Category::Connections.available() {
            for (query, row) in [
                ("known hosts", "Saved server identities"),
                ("new tab", "Open connections in a new tab"),
                ("keep running", "Keep running after closing Connections and Workspace"),
                ("export preferences", "Export app preferences"),
                ("import hosts", "Import hosts and Groups"),
                ("transfer limit", "Single-file transfer limit"),
            ] {
                assert_eq!(target(search(query)[0], query), row, "{query}");
            }
        }
    }

    #[test]
    fn search_needs_every_word_and_reads_the_category_name() {
        assert!(search("  ").is_empty());
        let theme: Vec<_> = search("theme").iter().map(|entry| entry.title).collect();
        assert_eq!(theme, ["Terminal theme"]);
        assert_eq!(search("appearance dark")[0].category, Category::Appearance);
        assert_eq!(search("terminal dark")[0].category.label(), "Terminal");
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
            assert_eq!(workspaces, ["Hosts and Groups"]);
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
            assert!(found.contains(&"Terminal theme"), "{name}: {found:?}");
        }
    }

    #[test]
    fn ai_access_goes_by_one_name_and_is_still_found_by_its_protocol() {
        // The feature is "AI access" everywhere; MCP is the protocol it speaks, which people still search for.
        assert!(ENTRIES.iter().all(|entry| !entry.title.contains("MCP")));
        // A build without the owned core has no AI access category to search.
        if Category::Ai.available() {
            let found = search("mcp");
            assert!(found.iter().any(|entry| entry.title == "Enable AI access"));
            assert!(found.iter().all(|entry| entry.category == Category::Ai));
        }
    }

    #[test]
    fn the_transfer_limit_is_found_under_connections() {
        // The limit applies to the person's own transfers as well as an AI client's, so it is a connection setting.
        let found = search("transfer limit");
        if !Category::Connections.available() {
            assert!(found.is_empty());
            return;
        }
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
