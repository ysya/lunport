import "./database-console.css";
import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type MutableRefObject, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { save } from "@tauri-apps/plugin-dialog";
import type { EditorView } from "@codemirror/view";
import { LoaderCircle, LockKeyhole, Play, Square } from "lucide-react";
import type { DatabaseEnvironment } from "@/bindings/DatabaseEnvironment";
import type { ExportFormat } from "@/bindings/ExportFormat";
import type { ReadOnlyMode } from "@/bindings/ReadOnlyMode";
import { Button } from "@/components/ui/button";
import { exportResult } from "@/lib/database-console";
import { ConsoleSession, type ConsoleState, type ResultTab } from "@/lib/database-console-session";
import { databaseGrantLine, databasePamStatusQuery, databasesQuery, routeSummary, type SavedDatabase, type TlsState } from "@/lib/databases";
import { useRecordsStatus } from "@/lib/records";
import { revealHidden } from "@/lib/reveal-hidden";
import { statementsToRun } from "@/lib/sql-statements";
import { useNow } from "@/lib/use-now";
import { errorMessage } from "@/lib/utils";
import { useTerminalStore, type DatabaseTab, type TerminalState } from "@/stores/terminals";
import { ConsoleStatusBar, readOnlyLabel, readOnlyTitle, settingsChanged } from "./ConsoleStatusBar";
import { ResultTabs } from "./ResultTabs";
import { SchemaTree } from "./SchemaTree";
import { SqlEditor } from "./SqlEditor";

const LOCK_OFFER = "You can open it read-only without the lock: Lunport sets default_transaction_read_only, which a statement in the session could turn off.";

/** The tab state the workspace shows for each console status. */
const TAB_STATES: Record<ConsoleState["status"], TerminalState> = {
  opening: "connecting",
  open: "open",
  ended: "ended",
  error: "error",
  lock_unsupported: "error",
};

export type ConsoleActions = {
  run: (all: boolean) => void;
  cancel: () => void;
  reconnect: () => void;
  openNotLocked: () => void;
  close: () => void;
  refreshSchema: () => void;
  showResult: (key: string) => void;
  showPage: (key: string, offset: number) => void;
  exportResult: (result: ResultTab, index: number, format: ExportFormat) => void;
};

/**
 * What the console says above the editor when it is not open. Opening without Cloud SQL's lock is offered only to a Cloud SQL console: a
 * server's console never holds that lock, so one that is refused offers to reconnect as any failed open does.
 */
function Banner({ tab, state, actions }: { tab: DatabaseTab; state: ConsoleState; actions: ConsoleActions }) {
  if (state.status === "lock_unsupported" && tab.readOnly !== "transaction") {
    return <div className="console-banner" role="alert">
      {state.message && <p>{revealHidden(state.message)}</p>}
      <p>{LOCK_OFFER}</p>
      <div className="console-banner-actions">
        <Button size="sm" onClick={actions.openNotLocked}>Open read-only (not locked)</Button>
        <Button size="sm" variant="outline" onClick={actions.close}>Close</Button>
      </div>
    </div>;
  }
  if (state.status === "ended" || state.status === "error" || state.status === "lock_unsupported") {
    return <div className="console-banner" role="alert">
      {state.message && <p>{revealHidden(state.message)}</p>}
      <div className="console-banner-actions">
        <Button size="sm" onClick={actions.reconnect}>Reconnect</Button>
      </div>
    </div>;
  }
  return null;
}

/**
 * A console as its state draws it: the schema on the left, the toolbar and editor on top, the results below, and `statusBar` under
 * everything. The editor stays whatever the status, so its text survives an ended session and a Reconnect.
 */
export function ConsoleView({ tab, state, mac, notice, viewRef, statusBar, actions }: {
  tab: DatabaseTab;
  state: ConsoleState;
  /** Whether the keys read as macOS keys. */
  mac: boolean;
  /** Why the last Run or Export did nothing. */
  notice: string | null;
  viewRef: MutableRefObject<EditorView | null>;
  statusBar: ReactNode;
  actions: ConsoleActions;
}) {
  const open = state.status === "open";
  const canRun = open && !state.running;
  const mode = state.opened?.read_only ?? tab.readOnly;
  return <div className="console-pane">
    <div className="console-body">
      <SchemaTree tree={state.schema} error={state.schemaError} canRefresh={open} onRefresh={actions.refreshSchema} />
      <section className="console-main" aria-label="Query">
        <div className="console-toolbar">
          <Button size="sm" disabled={!canRun} onClick={() => actions.run(false)}>
            <Play className="size-3" aria-hidden="true" />Run<kbd>{mac ? "⌘↩" : "Ctrl+↩"}</kbd>
          </Button>
          <Button size="sm" variant="outline" disabled={!canRun} onClick={() => actions.run(true)}>
            Run all<kbd>{mac ? "⇧⌘↩" : "Shift+Ctrl+↩"}</kbd>
          </Button>
          <Button size="sm" variant="outline" disabled={!state.running} onClick={actions.cancel}>
            <Square className="size-3" aria-hidden="true" />Cancel
          </Button>
          {(state.status === "opening" || state.running) && <LoaderCircle className="size-4 text-muted-foreground motion-safe:animate-spin" aria-label={state.running ? "Running" : "Connecting"} />}
          {notice && <span className="console-notice" role="status">{revealHidden(notice)}</span>}
          <span className="console-spacer" />
          <span className="console-read-only" data-mode={mode} title={readOnlyTitle(mode)}><LockKeyhole className="size-3" aria-hidden="true" />{readOnlyLabel(mode)}</span>
        </div>
        <Banner tab={tab} state={state} actions={actions} />
        <SqlEditor viewRef={viewRef} schema={state.schema} running={state.running} onRun={actions.run} onCancel={actions.cancel} />
        <ResultTabs
          results={state.results}
          messages={state.messages}
          activeResult={state.activeResult}
          live={open}
          onSelect={actions.showResult}
          onPage={actions.showPage}
          onExport={actions.exportResult}
        />
      </section>
    </div>
    {statusBar}
  </div>;
}

/**
 * The record a console's status bar describes, and whether to say the record's settings changed. A server's bar describes the record its
 * session was asked to open with (`openedWith`), the one listed now (`current`) until it has one; Cloud SQL's describes the record as listed.
 */
export function statusRecord(openedWith: SavedDatabase | null, current: SavedDatabase | null): { database: SavedDatabase | null; changed: boolean } {
  if (!(openedWith?.server ?? current?.server)) return { database: current, changed: false };
  return { database: openedWith ?? current, changed: settingsChanged(openedWith, current) };
}

/** The status bar with what the library knows of the database: its route, and its grant when it has a grant check. */
function ConsoleFooter({ environment, openedWith, current, iamUser, readOnly, tls }: {
  environment: DatabaseEnvironment;
  /** The record the session was asked to open with; none until the record was listed. */
  openedWith: SavedDatabase | null;
  current: SavedDatabase | null;
  iamUser: string | null;
  readOnly: ReadOnlyMode;
  tls: TlsState | null;
}) {
  const overview = useRecordsStatus().data?.overview ?? null;
  const { database, changed } = statusRecord(openedWith, current);
  const pam = database?.pam ?? null;
  const read = useQuery({ ...databasePamStatusQuery(database?.id ?? ""), enabled: pam !== null });
  const now = useNow(1000);
  const route = database && overview ? routeSummary(overview, database) : { alias: null, iap: false };
  const grant = pam && read.data && !read.isError ? databaseGrantLine(read.data, pam, now) : null;
  return <ConsoleStatusBar environment={environment} database={database} route={route} iamUser={iamUser} readOnly={readOnly} grant={grant} tls={tls} changed={changed} />;
}

/**
 * The console of a database tab. It holds one session for the tab, opened when the pane mounts and closed when it unmounts, and keeps
 * the tab's state in the workspace in step with the session's.
 */
export function DatabaseConsolePane({ tab, active }: { tab: DatabaseTab; active: boolean }) {
  const [session] = useState(() => new ConsoleSession(tab.id, tab.databaseId));
  const subscribe = useCallback((listener: () => void) => session.subscribe(listener), [session]);
  const state = useSyncExternalStore(subscribe, () => session.state);
  const viewRef = useRef<EditorView | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const mac = typeof navigator !== "undefined" && /Mac/.test(navigator.platform);
  const database = useQuery({ ...databasesQuery, select: (rows) => rows.find((row) => row.database.id === tab.databaseId)?.database ?? null }).data ?? null;
  // The record each open of the session goes by, taken when the open is asked for, or once the record is listed if it was not yet.
  const [openedWith, setOpenedWith] = useState<SavedDatabase | null>(null);
  const taking = useRef(true);
  const takeRecord = () => {
    taking.current = database === null;
    if (database !== null) setOpenedWith(database);
  };
  useEffect(() => {
    if (!taking.current || database === null) return;
    taking.current = false;
    setOpenedWith(database);
  }, [database]);

  // The close waits a turn: StrictMode unmounts and mounts a pane again at once, and that mount keeps the session it already opened
  // rather than closing it and opening the same tab id a second time.
  const firstReadOnly = useRef(tab.readOnly);
  const closing = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (closing.current !== null) {
      clearTimeout(closing.current);
      closing.current = null;
    } else {
      void session.open(firstReadOnly.current);
    }
    return () => {
      closing.current = setTimeout(() => {
        closing.current = null;
        void session.close();
      });
    };
  }, [session]);

  useEffect(() => {
    useTerminalStore.getState().updateState(tab.id, TAB_STATES[state.status]);
  }, [tab.id, state.status]);

  useEffect(() => {
    if (!active) return;
    viewRef.current?.requestMeasure();
    viewRef.current?.focus();
  }, [active]);

  // A statement that failed at a position puts the cursor there, once.
  const placed = useRef(new Set<string>());
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    for (const result of state.results) {
      if (result.run?.kind !== "failed" || result.run.position === null || placed.current.has(result.key)) continue;
      placed.current.add(result.key);
      const at = Math.min(Math.max(0, result.statement.from + result.run.position - 1), view.state.doc.length);
      view.dispatch({ selection: { anchor: at }, scrollIntoView: true });
      view.focus();
    }
  }, [state.results]);

  const exportTo = async (result: ResultTab, index: number, format: ExportFormat) => {
    if (result.run?.kind !== "rows") return;
    const resultId = result.run.result_id;
    try {
      // A name holding a path separator would make the default a path into another folder.
      const name = (database?.name ?? tab.name).replace(/[/\\:]/g, "-");
      const path = await save({ defaultPath: `${name}-result-${index + 1}.${format}`, filters: [{ name: format.toUpperCase(), extensions: [format] }] });
      if (!path) return;
      await exportResult(tab.id, resultId, format, path);
      setNotice(null);
    } catch (error) {
      setNotice(errorMessage(error));
    }
  };

  const actions: ConsoleActions = {
    run: (all) => {
      const view = viewRef.current;
      const current = session.state;
      if (!view || current.status !== "open" || current.running) return;
      const found = statementsToRun(view.state.doc.toString(), view.state.selection.main, all);
      if (typeof found === "string") {
        setNotice(found);
        return;
      }
      setNotice(null);
      void session.run(found);
    },
    cancel: () => void session.cancel(),
    reconnect: () => {
      setNotice(null);
      takeRecord();
      void session.reconnect();
    },
    openNotLocked: () => {
      useTerminalStore.getState().setReadOnly(tab.id, "not_locked");
      takeRecord();
      void session.open("not_locked");
    },
    close: () => useTerminalStore.getState().close(tab.id),
    refreshSchema: () => void session.refreshSchema(),
    showResult: (key) => session.showResult(key),
    showPage: (key, offset) => void session.showPage(key, offset),
    exportResult: (result, index, format) => void exportTo(result, index, format),
  };

  const mode = state.opened?.read_only ?? tab.readOnly;
  return <ConsoleView
    tab={tab}
    state={state}
    mac={mac}
    notice={notice}
    viewRef={viewRef}
    actions={actions}
    statusBar={<ConsoleFooter environment={tab.environment} openedWith={openedWith} current={database} iamUser={state.opened?.user ?? null} readOnly={mode} tls={state.opened?.tls ?? null} />}
  />;
}

export default DatabaseConsolePane;
