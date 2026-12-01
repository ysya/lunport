import { ArrowUpRight, Library, Search, Settings } from "lucide-react";
import { BrandMark } from "@/components/app/BrandMark";
import { SettingsPage } from "@/components/SettingsPage";
import { UpdateIndicator } from "@/components/UpdatesPane";
import { Button } from "@/components/ui/button";
import { listDatabases } from "@/lib/databases";
import { showConnections, useDesktopActions, type LibraryPage } from "@/lib/desktop-windows";
import { useGlobalHotkey } from "@/lib/global-hotkey";
import { usePlatform, useTerminals } from "@/lib/queries";
import { fetchRecordsStatus, type RecordOverview } from "@/lib/records";
import { effectiveNewTab } from "@/lib/settings-logic";
import { cn } from "@/lib/utils";
import { useSettingsStore } from "@/stores/settings";
import { useTerminalStore } from "@/stores/terminals";
import { useUiStore } from "@/stores/ui";
import { RecordsCommandPalette } from "./CommandPalette";
import { openDatabaseConsole } from "./DatabasesPanel";
import { connectSavedHost } from "./operations";
import { TerminalWorkspace } from "./TerminalWorkspace";
import "./library.css";

export function WorkspaceWindow({ overview }: { overview: RecordOverview }) {
  useGlobalHotkey();
  const platform = usePlatform();
  const terminals = useTerminals();
  const terminalId = useSettingsStore((state) => state.terminalId);
  const preferNewTab = useSettingsStore((state) => state.newTabConnect);
  const active = useTerminalStore((state) => state.activeId);
  const settingsOpen = useUiStore((state) => state.settingsOpen);
  const setSettingsOpen = useUiStore((state) => state.setSettingsOpen);
  const setSettingsCategory = useUiStore((state) => state.setSettingsCategory);
  const setPaletteOpen = useUiStore((state) => state.setPaletteOpen);
  const newTab = effectiveNewTab(preferNewTab, terminalId, terminals.data ?? []);
  const mac = platform.data === "macos";
  const shortcut = mac ? "⌘ K" : active ? "Ctrl Shift K" : "Ctrl K";
  const openSettings = (ai = false) => {
    setSettingsCategory(ai ? "ai" : "general");
    setSettingsOpen(true);
  };
  useDesktopActions(true, async (action) => {
    if (action.kind === "quick_connect") setPaletteOpen(true);
    if (action.kind === "settings") {
      if (action.database_id) useUiStore.getState().openDatabaseAiSettings(action.database_id);
      else openSettings(action.ai);
    }
    if (action.kind === "host") {
      const { overview: current } = await fetchRecordsStatus();
      if (!current) throw new Error("The connection library is unavailable.");
      await connectSavedHost(current, action.id, terminalId, newTab, action.tmux ? {} : undefined, "workspace");
    }
    if (action.kind === "database") {
      const database = (await listDatabases()).find((row) => row.database.id === action.id && !row.removed);
      if (!database) throw new Error("This database is no longer in Connections.");
      openDatabaseConsole(database, { reuse: true });
    }
  });
  const openPage = (page: LibraryPage) => {
    setSettingsOpen(false);
    showConnections({ kind: "page", page });
  };
  return <div className={cn("app-shell library-shell session-window flex h-screen flex-col overflow-hidden", mac && "is-macos")}>
    <div className="flex min-h-0 flex-1 flex-col" inert={settingsOpen} aria-hidden={settingsOpen || undefined}>
      <TerminalWorkspace overview={overview} sessionWindow openKeys={() => showConnections({ kind: "page", page: "keys" })}
        renderHeader={(tabs) => <>
          <header className="library-titlebar session-window-header" data-tauri-drag-region>
            <div className="library-app-name mr-auto" data-tauri-drag-region><BrandMark className="size-5" /><span data-tauri-drag-region>Workspace</span></div>
            <button type="button" className="library-quick-connect" onClick={() => setPaletteOpen(true)}>
              <Search className="size-3.5" /><span>Quick connect</span><kbd>{shortcut}</kbd>
            </button>
            <Button variant="outline" size="sm" onClick={() => showConnections()}><Library />Connections<ArrowUpRight /></Button>
            <UpdateIndicator />
            <Button type="button" variant="ghost" size="icon-sm" aria-label="Settings" title="Settings" onClick={() => openSettings()}><Settings className="size-4" /></Button>
          </header>
          {tabs}
        </>}>
        <main className="grid flex-1 place-content-center justify-items-center gap-4 px-6 text-center">
          <Library className="size-8 text-primary" aria-hidden="true" />
          <div className="space-y-1">
            <h1 className="text-lg font-semibold">No open sessions</h1>
            <p className="text-sm text-muted-foreground">Open a saved host or database to start working.</p>
          </div>
          <Button onClick={() => setPaletteOpen(true)}><Search />Quick connect</Button>
        </main>
      </TerminalWorkspace>
    </div>
    <RecordsCommandPalette overview={overview} terminalId={terminalId} newTab={newTab} editorBusy={false} workspaceOnly
      edit={(id) => showConnections({ kind: "edit_host", id })}
      create={() => showConnections({ kind: "new_host" })} />
    <SettingsPage recordOverview={overview}
      onOpenDataTools={() => openPage("transfer")} onOpenImport={() => openPage("import")}
      onOpenSync={() => openPage("account")} onOpenActivity={() => openPage("activity")} />
  </div>;
}
