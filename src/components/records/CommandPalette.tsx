import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { useQuery } from "@tanstack/react-query";
import { databaseKind, databasesQuery } from "@/lib/databases";
import { ArrowUpRight, Database, PanelBottom, Server, SquareTerminal, Terminal } from "lucide-react";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command";
import { useUiStore } from "@/stores/ui";
import { revealHidden } from "@/lib/reveal-hidden";
import type { RecordHostView, RecordOverview } from "@/lib/records";
import { readTmuxWorkspace, type TmuxWorkspaceLocation } from "@/lib/tmux-workspace-state";
import { selectHost } from "./editor";
import { connectSavedHost } from "./operations";
import { EnvironmentBadge } from "./DatabaseBadges";
import { openDatabaseConsole } from "./DatabasesPanel";
import { readinessLabel } from "./HostList";
import { recordHostSearchText } from "./group-tree";
import { useSettingsStore } from "@/stores/settings";
import { recentHostKey } from "./library-view";
import { isImeKey } from "@/lib/ime";
import { useTerminalStore, type DatabaseTab, type TerminalTab } from "@/stores/terminals";

export function RecordsCommandPalette({
  overview,
  terminalId,
  newTab,
  editorBusy,
  edit,
  create,
  hostsOnly = false,
  workspaceOnly = false,
  onClose,
}: {
  overview: RecordOverview;
  terminalId: string | null;
  newTab: boolean;
  editorBusy: boolean;
  edit: (id: string) => void;
  create: () => void;
  /** The Hosts picker: hosts and open SSH sessions only. A host chosen while a database tab is active opens docked under it. */
  hostsOnly?: boolean;
  workspaceOnly?: boolean;
  onClose?: () => void;
}) {
  const open = useUiStore((state) => state.paletteOpen);
  const setOpen = useUiStore((state) => state.setPaletteOpen);
  const changeOpen = useCallback((next: boolean) => {
    setOpen(next);
    if (!next) onClose?.();
  }, [onClose, setOpen]);
  const tabs = useTerminalStore((state) => state.tabs);
  const activeId = useTerminalStore((state) => state.activeId);
  const databaseActive = tabs.some((tab) => tab.id === activeId && tab.kind === "database");
  const dock = hostsOnly && databaseActive;
  const canDock = workspaceOnly && databaseActive;
  const liveSessions = hostsOnly || workspaceOnly ? tabs.filter((tab): tab is TerminalTab => tab.kind === "terminal" && (tab.state === "open" || tab.state === "connecting")) : [];
  const consoles = workspaceOnly ? tabs.filter((tab): tab is DatabaseTab => tab.kind === "database" && (tab.state === "open" || tab.state === "connecting")) : [];
  const { data: databases = [] } = useQuery({ ...databasesQuery, enabled: open && workspaceOnly });
  const savedDatabases = workspaceOnly ? databases.filter((row) => !row.removed
    && ["postgres", "cloud_sql"].includes(databaseKind(row.database))
    && !consoles.some((tab) => tab.databaseId === row.database.id)) : [];
  const setSettingsOpen = useUiStore((state) => state.setSettingsOpen);
  const setSettingsCategory = useUiStore((state) => state.setSettingsCategory);
  const [busy, setBusy] = useState(false);
  const [search, setSearch] = useState("");
  const inFlight = useRef(false);
  const list = useRef<HTMLDivElement>(null);
  const recent = useSettingsStore((state) => state.recentConnections);
  const available = overview.hosts
    .filter((host) => selectHost(overview.hosts, host.id))
    .sort((a, b) => a.payload.alias.localeCompare(b.payload.alias));
  const recentHosts = available
    .filter((host) => recent[recentHostKey(host.id)])
    .sort((a, b) => recent[recentHostKey(b.id)] - recent[recentHostKey(a.id)])
    .slice(0, 5);
  const recentIds = new Set(recentHosts.map((host) => host.id));
  const recentTmux = open ? available.flatMap((host) => {
    if (host.readiness.kind !== "ready" || host.group_error) return [];
    const key = recentHostKey(host.id);
    const workspace = readTmuxWorkspace(key);
    return workspace ? [{ host, workspace, updatedAt: workspace.updatedAt ?? recent[key] ?? 0 }] : [];
  }).sort((a, b) => b.updatedAt - a.updatedAt) : [];
  useEffect(() => {
    const keydown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || (useTerminalStore.getState().activeId && event.ctrlKey && !event.metaKey && !event.shiftKey)) return;
      if (
        (event.metaKey || event.ctrlKey) &&
        event.key.toLowerCase() === "k" &&
        !event.altKey
      ) {
        event.preventDefault();
        changeOpen(!useUiStore.getState().paletteOpen);
      }
    };
    window.addEventListener("keydown", keydown);
    return () => window.removeEventListener("keydown", keydown);
  }, [changeOpen]);
  const connect = async (id: string, tmux?: { resume?: TmuxWorkspaceLocation }, below = dock) => {
    if (inFlight.current || editorBusy) return;
    inFlight.current = true;
    setBusy(true);
    try {
      await connectSavedHost(overview, id, terminalId, newTab, tmux, below ? "dock" : workspaceOnly ? "workspace" : undefined);
      changeOpen(false);
    } catch (error) {
      toast.error("Could not connect", {
        description: revealHidden(String(error)),
      });
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };
  const hostGroup = (heading: string, hosts: RecordHostView[]) => hosts.length > 0 && (
    <CommandGroup heading={heading}>
      {hosts.map((host) => {
        const ready = host.readiness.kind === "ready" && !host.group_error;
        return (
          <CommandItem
            key={host.id}
            data-host-id={host.id}
            data-tmux-ready={ready}
            value={recordHostSearchText(overview, host)}
            disabled={busy || editorBusy}
            onSelect={() => {
              if (ready) void connect(host.id);
              else {
                changeOpen(false);
                edit(host.id);
              }
            }}
          >
            <Server className="size-4 shrink-0 text-muted-foreground" />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{revealHidden(host.payload.alias)}</span>
              <span className="block truncate font-mono text-xs text-muted-foreground">
                {revealHidden(host.effective_payload.user)}@{revealHidden(host.effective_payload.hostname)}:{host.effective_payload.port}
              </span>
            </span>
            <span className="text-xs text-muted-foreground">
              {host.group_error ? "Needs review" : host.readiness.kind !== "ready" ? readinessLabel[host.readiness.kind] : <ArrowUpRight className="size-3.5" />}
            </span>
          </CommandItem>
        );
      })}
    </CommandGroup>
  );
  return (
    <CommandDialog
      open={open}
      onOpenChange={changeOpen}
      title={hostsOnly ? "Hosts" : "Quick connect"}
      description={workspaceOnly
        ? "Press Enter to open a connection or switch to an open session. Alt Enter opens SSH below the current database."
        : hostsOnly
          ? "Press Enter to connect or open a running session. Shift Enter opens the tmux picker for a host. Command or Control Enter edits the host."
          : "Press Enter to connect or resume a tmux workspace. Shift Enter opens the tmux picker for a host. Command or Control Enter edits the host."}
    >
      <Command
        onKeyDownCapture={(event) => {
          if (isImeKey(event) || event.key !== "Enter" || busy || editorBusy) return;
          const editHost = event.metaKey || event.ctrlKey;
          const openTmux = event.shiftKey && !event.altKey && !editHost;
          const openBelow = canDock && event.altKey && !event.shiftKey && !editHost;
          if (!editHost && !openTmux && !openBelow) return;
          const selected = list.current?.querySelector<HTMLElement>(
            '[cmdk-item][aria-selected="true"]',
          );
          const id = selected?.dataset.hostId;
          const sessionId = selected?.dataset.sshSession;
          if (openBelow && (sessionId || (id && selected?.dataset.tmuxReady === "true"))) {
            event.preventDefault();
            event.stopPropagation();
            if (sessionId) {
              useTerminalStore.getState().showDock(sessionId);
              changeOpen(false);
            } else if (id) void connect(id, undefined, true);
            return;
          }
          if (!id || openBelow) return;
          if (openTmux && selected?.dataset.tmuxResume === "true") return;
          event.preventDefault();
          event.stopPropagation();
          if (openTmux) {
            if (selected?.dataset.tmuxReady === "true") void connect(id, {});
            return;
          }
          changeOpen(false);
          edit(id);
        }}
      >
        <CommandInput onValueChange={setSearch} placeholder={workspaceOnly ? "Search hosts, databases, or open sessions…" : hostsOnly ? "Search hosts or SSH sessions…" : "Search hosts, tmux sessions, or settings…"} />
        <CommandList ref={list}>
          <CommandEmpty>{workspaceOnly ? "No matching connections or commands." : hostsOnly ? "No matching hosts or SSH sessions." : "No matching hosts, tmux workspaces, or commands."}</CommandEmpty>
          {liveSessions.length > 0 && <CommandGroup heading="Open SSH sessions">
            {liveSessions.map((tab) => {
              const host = "id" in tab.host ? selectHost(overview.hosts, tab.host.id) : null;
              const label = tab.tmuxSession ? `${tab.name} / ${tab.tmuxSession.name}` : tab.name;
              return <CommandItem
                key={tab.id}
                data-host-id={host?.id}
                data-ssh-session={tab.id}
                data-tmux-ready={host?.readiness.kind === "ready" && !host.group_error}
                data-tmux-resume={tab.mode === "tmux" || undefined}
                value={`${label} ${tab.address} SSH ${tab.mode ?? ""} ${tab.id}`}
                keywords={host ? [recordHostSearchText(overview, host)] : undefined}
                disabled={busy || editorBusy}
                onSelect={() => {
                  const sessions = useTerminalStore.getState();
                  if (dock) sessions.showDock(tab.id);
                  else sessions.activate(tab.id);
                  changeOpen(false);
                }}
              >
                {tab.mode === "tmux" ? <SquareTerminal /> : <Terminal />}
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{revealHidden(label)}</span>
                  <span className="block truncate font-mono text-xs text-muted-foreground">{revealHidden(tab.address)}</span>
                </span>
                <span className="text-xs text-muted-foreground">{tab.state === "open" ? "Connected" : "Connecting…"}</span>
              </CommandItem>;
            })}
          </CommandGroup>}
          {consoles.length > 0 && <CommandGroup heading="Open databases">
            {consoles.map((tab) => <CommandItem key={tab.id} value={`${tab.name} ${tab.address} ${tab.environment} ${tab.id}`}
              onSelect={() => { useTerminalStore.getState().activate(tab.id); changeOpen(false); }}>
              <Database />
              <span className="min-w-0 flex-1 truncate font-medium">{revealHidden(tab.name)}</span>
              <EnvironmentBadge environment={tab.environment} />
            </CommandItem>)}
          </CommandGroup>}
          {hostGroup("Recent", recentHosts)}
          {recentTmux.length > 0 && <CommandGroup heading="Recent tmux workspaces">
            {recentTmux.map(({ host, workspace }) => {
              const label = `${host.payload.alias} / ${workspace.session.name}`;
              return <CommandItem
                key={host.id}
                data-host-id={host.id}
                data-tmux-resume="true"
                value={`${label} tmux ${host.id}`}
                keywords={[recordHostSearchText(overview, host)]}
                disabled={busy || editorBusy}
                onSelect={() => void connect(host.id, { resume: workspace })}
              >
                <SquareTerminal className="size-4 shrink-0 text-muted-foreground" />
                <span className="min-w-0 flex-1 truncate font-medium" title={revealHidden(label)}>{revealHidden(label)}</span>
                <ArrowUpRight className="size-3.5 text-muted-foreground" />
              </CommandItem>;
            })}
          </CommandGroup>}
          {hostGroup("All hosts", available.filter((host) => !recentIds.has(host.id)))}
          {savedDatabases.length > 0 && <CommandGroup heading="Saved databases">
            {savedDatabases.map((row) => {
              const database = row.database;
              return <CommandItem key={database.id} value={`${database.name} ${database.server?.host ?? ""} ${database.instance} ${database.project} ${row.environment} ${database.id}`}
                onSelect={() => { if (openDatabaseConsole(row, { reuse: true })) changeOpen(false); }}>
                <Database />
                <span className="min-w-0 flex-1 truncate font-medium">{revealHidden(database.name)}</span>
                <EnvironmentBadge environment={row.environment} />
              </CommandItem>;
            })}
          </CommandGroup>}
          {canDock && search.trim() && <CommandGroup heading="Open below the database">
            {available.filter((host) => host.readiness.kind === "ready" && !host.group_error).map((host) => <CommandItem key={host.id}
              value={`Open ${host.payload.alias} below · ${recordHostSearchText(overview, host)}`}
              onSelect={() => void connect(host.id, undefined, true)} disabled={busy || editorBusy}>
              <PanelBottom /><span>Open {revealHidden(host.payload.alias)} below</span>
            </CommandItem>)}
          </CommandGroup>}
          <CommandGroup heading="Workspace">
            <CommandItem
              disabled={busy || editorBusy}
              onSelect={() => {
                changeOpen(false);
                create();
              }}
            >
              New host
            </CommandItem>
            {!hostsOnly && <>
              <CommandItem
                onSelect={() => {
                  changeOpen(false);
                  setSettingsCategory("general");
                  setSettingsOpen(true);
                }}
              >
                Settings
              </CommandItem>
              <CommandItem
                onSelect={() => {
                  changeOpen(false);
                  setSettingsCategory("ai");
                  setSettingsOpen(true);
                }}
              >
                AI access (MCP)
              </CommandItem>
            </>}
          </CommandGroup>
        </CommandList>
        <p className="flex flex-wrap gap-x-4 border-t px-3 py-2 text-xs text-muted-foreground">
          <span><kbd>Shift</kbd> + <kbd>Enter</kbd> to connect with tmux</span>
          {canDock && <span><kbd>Alt</kbd> + <kbd>Enter</kbd> to open SSH below</span>}
        </p>
      </Command>
    </CommandDialog>
  );
}
