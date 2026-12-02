import "./database-console.css";
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore, type MutableRefObject, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { save } from "@tauri-apps/plugin-dialog";
import type { EditorView } from "@codemirror/view";
import { Code, LoaderCircle, PanelLeftClose, PanelLeftOpen, Play, RotateCw, Square } from "lucide-react";
import type { DatabaseEnvironment } from "@/bindings/DatabaseEnvironment";
import type { ExportFormat } from "@/bindings/ExportFormat";
import type { ReadOnlyMode } from "@/bindings/ReadOnlyMode";
import { Button } from "@/components/ui/button";
import { exportResult } from "@/lib/database-console";
import { ConsoleSession, type ConsoleState, type ResultTab, type TablePreview } from "@/lib/database-console-session";
import { databaseGrantLine, databasePamStatusQuery, databasesQuery, routeSummary, type SavedDatabase, type TlsState } from "@/lib/databases";
import { useRecordsStatus } from "@/lib/records";
import { revealHidden } from "@/lib/reveal-hidden";
import { statementsToRun } from "@/lib/sql-statements";
import { useNow } from "@/lib/use-now";
import { showWorkspaceDocument, SQL_DOCUMENT, type RelationDocument } from "@/lib/use-database-workspace";
import { errorMessage } from "@/lib/utils";
import { useTerminalStore, type DatabaseTab, type TerminalState } from "@/stores/terminals";
import { ConsoleStatusBar, settingsChanged } from "./ConsoleStatusBar";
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
  browse: (schema: string, relation: string) => void;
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
function Banner({ readOnly, state, actions }: { readOnly: ReadOnlyMode; state: ConsoleState; actions: ConsoleActions }) {
  if (state.status === "lock_unsupported" && readOnly !== "transaction") {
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

function TableColumns({ tree, preview }: { tree: ConsoleState["schema"]; preview: TablePreview }) {
  const schema = tree?.schemas.find((schema) => schema.name === preview.schema);
  const relation = schema?.relations.find((relation) => relation.name === preview.relation);
  if (!relation) return <p className="console-outcome">Column metadata is unavailable.</p>;
  if (relation.columns.length === 0) return <p className="console-outcome">No columns.</p>;
  return <div className="console-grid console-preview-columns">
    <table aria-label="Table columns">
      <thead><tr><th scope="col">Column</th><th scope="col">Type</th><th scope="col">Key</th></tr></thead>
      <tbody>{relation.columns.map((column) => <tr key={column.name}>
        <td>{revealHidden(column.name)}</td>
        <td>{revealHidden(column.type_name)}</td>
        <td>{column.primary_key ? "Primary key" : ""}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

/**
 * What a console in the workspace is told: the table tab it shows, if any, and how to reach its SQL editor. The workspace's database
 * explorer holds its schema and opens its tables in tabs of their own.
 */
export type ConsoleWorkspace = {
  /** The table tab shown; none shows the SQL editor. */
  document?: RelationDocument;
  /** Shows the console's SQL editor tab. */
  openQuery: () => void;
};

/**
 * Whether Escape cancels the run under way while a table loads: only the shown document's run, and only when pressed in this console's
 * own pane, outside the editor and any dialog or menu.
 */
export function escapeCancelsRun(
  event: Pick<KeyboardEvent, "key" | "defaultPrevented" | "repeat" | "isComposing"> & { target: unknown },
  editor: { hasFocus: boolean; dom: { closest: (selector: string) => { contains: (node: never) => boolean } | null } } | null,
  runningHere: boolean,
): boolean {
  if (event.key !== "Escape" || event.defaultPrevented || event.repeat || event.isComposing) return false;
  if (!runningHere || !editor || editor.hasFocus) return false;
  const target = event.target as Partial<Element> | null;
  if (typeof target?.closest !== "function") return false;
  if (target.closest('[role="dialog"], [role="alertdialog"], [role="menu"]')) return false;
  return editor.dom.closest(".console-pane")?.contains(target as never) ?? false;
}

/** The table a shown table tab still has to read its first rows from, once the session is open and idle; none otherwise. */
export function firstRowsToRead(active: boolean, document: RelationDocument | undefined, state: ConsoleState): TablePreview | null {
  if (!active || !document || state.status !== "open" || state.running || state.results.length || state.messages.length) return null;
  if (state.preview?.schema !== document.schema || state.preview.relation !== document.relation) return null;
  return { schema: document.schema, relation: document.relation };
}

/**
 * Puts the editor's cursor, once, where each statement of the SQL editor failed, and gives the editor the focus. A table tab moves
 * nothing.
 */
export function placeFailedStatements(
  view: { state: { doc: { length: number } }; dispatch: (change: { selection: { anchor: number }; scrollIntoView: boolean }) => void; focus: () => void },
  state: Pick<ConsoleState, "preview" | "results">,
  placed: Set<string>,
): void {
  if (state.preview) return;
  for (const result of state.results) {
    if (result.run?.kind !== "failed" || result.run.position === null || placed.has(result.key)) continue;
    placed.add(result.key);
    const at = Math.min(Math.max(0, result.statement.from + result.run.position - 1), view.state.doc.length);
    view.dispatch({ selection: { anchor: at }, scrollIntoView: true });
    view.focus();
  }
}

/** The console keeps the editor mounted when browsing data or reconnecting. */
export function ConsoleView({ readOnly, state, mac, notice, viewRef, connectionStatus, actions, workspace }: {
  /** The read-only mode the tab asked for, which tells the banner whether it may offer to open without the lock. */
  readOnly: ReadOnlyMode;
  state: ConsoleState;
  /** Whether the keys read as macOS keys. */
  mac: boolean;
  /** Why the last Run or Export did nothing. */
  notice: string | null;
  viewRef: MutableRefObject<EditorView | null>;
  connectionStatus: ReactNode;
  actions: ConsoleActions;
  /** The workspace the console is in; `runningHere` says whether the run under way belongs to the shown tab. */
  workspace?: ConsoleWorkspace & { runningHere?: boolean };
}) {
  const [showSqlEditor, setShowSqlEditor] = useState(false);
  const [schemaHidden, setSchemaHidden] = useState(false);
  const schemaId = useId();
  // Data or Columns, as chosen for the table tab shown; another tab starts on Data.
  const [previewView, setPreviewView] = useState<{ id: string | undefined; pane: "data" | "columns" }>({ id: undefined, pane: "data" });
  const previewPane = previewView.id === workspace?.document?.id ? previewView.pane : "data";
  const open = state.status === "open";
  const canRun = open && !state.running;
  const runningHere = state.running && (workspace?.runningHere ?? true);
  const preview = state.preview;
  const editorVisible = !preview || (!workspace && showSqlEditor);
  const previewName = preview ? revealHidden(preview.schema + "." + preview.relation) : null;

  useEffect(() => {
    if (!editorVisible) return;
    viewRef.current?.requestMeasure();
    if (showSqlEditor) viewRef.current?.focus();
  }, [editorVisible, showSqlEditor, viewRef]);

  function browse(schema: string, relation: string) {
    setShowSqlEditor(false);
    setPreviewView({ id: undefined, pane: "data" });
    actions.browse(schema, relation);
  }

  const cancel = runningHere && <Button size="sm" variant="outline" onClick={actions.cancel}>
    <Square className="size-3" aria-hidden="true" />Cancel
  </Button>;
  const runControls = <>
    <Button size="sm" disabled={!canRun} onClick={() => actions.run(false)}>
      <Play className="size-3" aria-hidden="true" />Run<kbd>{mac ? "⌘↩" : "Ctrl+↩"}</kbd>
    </Button>
    <Button size="sm" variant="outline" disabled={!canRun} onClick={() => actions.run(true)}>
      Run all<kbd>{mac ? "⇧⌘↩" : "Shift+Ctrl+↩"}</kbd>
    </Button>
    {cancel}
  </>;

  return <div className="console-pane">
    <div className="console-body">
      {/* In the workspace the database explorer beside the console holds its schema. */}
      {!workspace && <SchemaTree
        id={schemaId}
        hidden={schemaHidden}
        tree={state.schema}
        error={state.schemaError}
        canRefresh={open}
        onRefresh={actions.refreshSchema}
        canBrowse={canRun}
        onBrowse={browse}
        preview={preview}
      />}
      <section className="console-main" aria-label="Query">
        <div className="console-toolbar">
          {!workspace && <button
            type="button"
            className="console-icon-button"
            aria-label={schemaHidden ? "Show schema" : "Hide schema"}
            title={schemaHidden ? "Show schema" : "Hide schema"}
            aria-controls={schemaId}
            aria-expanded={!schemaHidden}
            onClick={() => setSchemaHidden(!schemaHidden)}
          >
            {schemaHidden ? <PanelLeftOpen className="size-4" aria-hidden="true" /> : <PanelLeftClose className="size-4" aria-hidden="true" />}
          </button>}
          {previewName !== null ? <>
            <h2 className="console-preview-title" title={previewName}>{previewName}</h2>
            <div className="console-preview-views" role="group" aria-label="Table view">
              <Button size="sm" variant={previewPane === "data" ? "secondary" : "ghost"} aria-pressed={previewPane === "data"} onClick={() => setPreviewView({ id: workspace?.document?.id, pane: "data" })}>Data</Button>
              <Button size="sm" variant={previewPane === "columns" ? "secondary" : "ghost"} aria-pressed={previewPane === "columns"} onClick={() => setPreviewView({ id: workspace?.document?.id, pane: "columns" })}>Columns</Button>
            </div>
            {workspace && preview && <Button size="sm" variant="ghost" disabled={!canRun} onClick={() => actions.browse(preview.schema, preview.relation)}>
              <RotateCw className="size-3.5" aria-hidden="true" />Refresh data
            </Button>}
            <Button size="sm" variant="outline" aria-expanded={workspace ? undefined : editorVisible} onClick={() => workspace ? workspace.openQuery() : setShowSqlEditor(!editorVisible)}>
              <Code className="size-3.5" aria-hidden="true" />SQL editor
            </Button>
            {!editorVisible && cancel}
          </> : runControls}
          {(state.status === "opening" || state.running) && <LoaderCircle className="size-4 text-muted-foreground motion-safe:animate-spin"
            aria-label={state.running ? runningHere ? "Running" : "Running in another tab" : "Connecting"} />}
          {connectionStatus}
        </div>
        {notice && <p className="console-notice" role="status">{revealHidden(notice)}</p>}
        <Banner readOnly={readOnly} state={state} actions={actions} />
        {preview && editorVisible && <div className="console-run-toolbar">{runControls}</div>}
        <SqlEditor viewRef={viewRef} schema={state.schema} hidden={!editorVisible} running={runningHere} onRun={actions.run} onCancel={actions.cancel} />
        {preview && previewPane === "columns" ? <TableColumns tree={state.schema} preview={preview} /> : <ResultTabs
          key={workspace?.document?.id ?? SQL_DOCUMENT}
          results={state.results}
          messages={state.messages}
          activeResult={state.activeResult}
          live={open}
          preview={preview !== null}
          busy={state.running}
          onSelect={actions.showResult}
          onPage={actions.showPage}
          onExport={actions.exportResult}
        />}
      </section>
    </div>
  </div>;
}

/**
 * The record a console's connection details describe, and whether to say the record's settings changed. A server's details describe the
 * record its session was asked to open with (`openedWith`), the one listed now (`current`) until it has one; Cloud SQL's describe the record
 * as listed.
 */
export function statusRecord(openedWith: SavedDatabase | null, current: SavedDatabase | null): { database: SavedDatabase | null; changed: boolean } {
  if (!(openedWith?.server ?? current?.server)) return { database: current, changed: false };
  return { database: openedWith ?? current, changed: settingsChanged(openedWith, current) };
}

/**
 * Reconnects a console, from its banner or from the changed-settings notice of its connection details: the notice of the last Run goes,
 * the tab takes the record as listed now, so the session opens with its settings and the notice that they changed goes too, and the
 * session opens again.
 */
export function reconnectSession(session: Pick<ConsoleSession, "reconnect">, takeRecord: () => void, clearNotice: () => void): void {
  clearNotice();
  takeRecord();
  void session.reconnect();
}

/** Connection details from the saved database: its route, its current IAM grant when it has a grant check, and a server's encryption. */
function ConsoleConnection({ environment, openedWith, current, iamUser, readOnly, requested, tls, onReconnect }: {
  environment: DatabaseEnvironment;
  /** The record the session was asked to open with; none until the record was listed. */
  openedWith: SavedDatabase | null;
  current: SavedDatabase | null;
  iamUser: string | null;
  readOnly: ReadOnlyMode | null;
  /** The read-only mode the tab asked for. */
  requested: ReadOnlyMode;
  tls: TlsState | null;
  /** Reconnects the session, as the banner's Reconnect does. */
  onReconnect: () => void;
}) {
  const overview = useRecordsStatus().data?.overview ?? null;
  const { database, changed } = statusRecord(openedWith, current);
  const pam = database?.pam ?? null;
  const read = useQuery({ ...databasePamStatusQuery(database?.id ?? ""), enabled: pam !== null });
  const now = useNow(1000);
  const route = database && overview ? routeSummary(overview, database) : { alias: null, iap: false };
  const grant = pam && read.data && !read.isError ? databaseGrantLine(read.data, pam, now) : null;
  return <ConsoleStatusBar environment={environment} database={database} route={route} iamUser={iamUser} readOnly={readOnly} requested={requested} grant={grant} tls={tls} changed={changed} onReconnect={onReconnect} />;
}

/**
 * The console of a database tab. It holds one session for the tab, opened when the pane mounts and closed when it unmounts, and keeps
 * the tab's state in the workspace in step with the session's.
 */
export function DatabaseConsolePane({ tab, active, workspace }: { tab: DatabaseTab; active: boolean; workspace?: ConsoleWorkspace & {
  /** Tells the workspace which session holds the tab's documents, until the returned function is called. */
  register: (id: string, session: ConsoleSession) => () => void;
} }) {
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

  const register = workspace?.register;
  const documentView = workspace?.document;
  const workspaceMode = !!workspace;

  // In the workspace every run goes under a named document, the SQL editor's included, and the pane shows its document before the
  // session opens, so nothing can run under the unnamed one.
  useLayoutEffect(() => {
    if (workspaceMode) showWorkspaceDocument(session, documentView);
  }, [session, workspaceMode, documentView]);
  useEffect(() => register?.(tab.id, session), [register, tab.id, session]);

  // A table tab shown with nothing in it yet reads its first rows.
  useEffect(() => {
    const table = firstRowsToRead(active, documentView, state);
    if (table) void session.browse(table.schema, table.relation);
  }, [active, documentView, session, state]);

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
    if (!active || documentView) return;
    viewRef.current?.requestMeasure();
    viewRef.current?.focus();
  }, [active, documentView]);

  useEffect(() => {
    if (!active || !state.preview || !state.running) return;
    const cancelPreview = (event: KeyboardEvent) => {
      if (!escapeCancelsRun(event, viewRef.current, session.runningHere)) return;
      event.preventDefault();
      void session.cancel();
    };
    window.addEventListener("keydown", cancelPreview);
    return () => window.removeEventListener("keydown", cancelPreview);
  }, [active, session, state.preview, state.running]);

  // A statement that failed at a position puts the cursor there, once.
  const placed = useRef(new Set<string>());
  useEffect(() => {
    const view = viewRef.current;
    if (view) placeFailedStatements(view, { preview: state.preview, results: state.results }, placed.current);
  }, [state.preview, state.results]);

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
    browse: (schema, relation) => {
      setNotice(null);
      void session.browse(schema, relation);
    },
    // Cancel stops only a run of the shown document; another tab's run is canceled from that tab.
    cancel: () => { if (session.runningHere) void session.cancel(); },
    reconnect: () => reconnectSession(session, takeRecord, () => setNotice(null)),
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

  const mode = state.status === "open" ? state.opened?.read_only ?? null : null;
  return <ConsoleView
    readOnly={tab.readOnly}
    state={state}
    mac={mac}
    notice={notice}
    viewRef={viewRef}
    actions={actions}
    workspace={workspace && { ...workspace, runningHere: session.runningHere }}
    connectionStatus={<ConsoleConnection environment={tab.environment} openedWith={openedWith} current={database} iamUser={state.opened?.user ?? null} readOnly={mode} requested={tab.readOnly} tls={state.opened?.tls ?? null} onReconnect={actions.reconnect} />}
  />;
}

export default DatabaseConsolePane;
