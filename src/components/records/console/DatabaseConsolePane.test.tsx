import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { ConsoleState } from "@/lib/database-console-session";
import { DISABLED, buttonTag, text } from "@/components/keychain/test-markup";
import type { ReadOnlyMode } from "@/bindings/ReadOnlyMode";
import type { SavedDatabase } from "@/lib/databases";
import { ConsoleView, escapeCancelsRun, firstRowsToRead, placeFailedStatements, reconnectSession, statusRecord, type ConsoleActions } from "./DatabaseConsolePane";
import { ConnectionDetails, ConsoleStatusBar } from "./ConsoleStatusBar";

const state = (patch: Partial<ConsoleState> = {}): ConsoleState => ({
  status: "open",
  message: null,
  opened: { read_only: "locked", user: "frank@example.com", server_version: "16.3", tls: null },
  running: false,
  results: [],
  messages: [],
  activeResult: null,
  schema: { schemas: [], truncated: false },
  schemaError: null,
  preview: null,
  ...patch,
});
const actions = (): ConsoleActions => ({
  run: vi.fn(),
  browse: vi.fn(),
  cancel: vi.fn(),
  reconnect: vi.fn(),
  openNotLocked: vi.fn(),
  close: vi.fn(),
  refreshSchema: vi.fn(),
  showResult: vi.fn(),
  showPage: vi.fn(),
  exportResult: vi.fn(),
});

function render(current: ConsoleState, { mac = true, notice = null as string | null, readOnly = "locked" as ReadOnlyMode, workspace = undefined as Parameters<typeof ConsoleView>[0]["workspace"] } = {}) {
  return renderToStaticMarkup(
    <ConsoleView readOnly={readOnly} state={current} mac={mac} notice={notice} viewRef={{ current: null }} actions={actions()} workspace={workspace}
      connectionStatus={<ConsoleStatusBar environment="prod" database={null} route={{ alias: null, iap: false }}
        iamUser={current.opened?.user ?? null} readOnly={current.opened?.read_only ?? null} grant={null} tls={current.opened?.tls ?? null} />} />,
  );
}

describe("ConsoleView", () => {
  it("a_session_without_the_lock_offers_to_open_without_it", () => {
    const html = render(state({ status: "lock_unsupported", opened: null, message: "This instance does not support Cloud SQL's read-only lock." }));
    const words = text(html);
    expect(words).toContain("This instance does not support Cloud SQL's read-only lock.");
    expect(words).toContain(
      "You can open it read-only without the lock: Lunport sets default_transaction_read_only, which a statement in the session could turn off.",
    );
    expect(buttonTag(html, "Open read-only (not locked)")).not.toContain(DISABLED);
    expect(buttonTag(html, "Close")).not.toContain(DISABLED);
  });

  it("an_ended_session_offers_to_reconnect_and_keeps_the_editor", () => {
    const html = render(state({ status: "ended", message: "The connection ended. Reconnect to go on." }));
    expect(text(html)).toContain("The connection ended. Reconnect to go on.");
    expect(buttonTag(html, "Reconnect")).not.toContain(DISABLED);
    expect(html).toContain('class="console-editor"');
  });

  it("a_failed_open_offers_to_reconnect", () => {
    const html = render(state({ status: "error", opened: null, message: "Sign-in to Cloud SQL timed out." }));
    expect(text(html)).toContain("Sign-in to Cloud SQL timed out.");
    expect(buttonTag(html, "Reconnect")).not.toContain(DISABLED);
  });

  it("the_toolbar_hides_cancel_until_a_query_runs", () => {
    const html = render(state());
    const words = text(html);
    expect(words).toContain("Run ⌘↩");
    expect(words).toContain("Run all ⇧⌘↩");
    expect(words).toContain("Read-only (locked)");
    expect(words).not.toMatch(/History|Format|Copy/);
    expect(buttonTag(html, "Run ⌘↩")).not.toContain(DISABLED);
    expect(words).not.toContain("Cancel");
  });

  it("off_macos_the_keys_read_ctrl", () => {
    const words = text(render(state(), { mac: false }));
    expect(words).toContain("Run Ctrl+↩");
    expect(words).toContain("Run all Shift+Ctrl+↩");
  });

  it("while_running_only_cancel_is_on", () => {
    const html = render(state({ running: true }));
    expect(buttonTag(html, "Run ⌘↩")).toContain(DISABLED);
    expect(buttonTag(html, "Run all ⇧⌘↩")).toContain(DISABLED);
    expect(buttonTag(html, "Cancel")).not.toContain(DISABLED);
  });

  it("run_waits_for_an_open_session", () => {
    const html = render(state({ status: "opening", opened: null }));
    expect(buttonTag(html, "Run ⌘↩")).toContain(DISABLED);
    expect(buttonTag(html, "Run all ⇧⌘↩")).toContain(DISABLED);
  });

  it("a_not_locked_session_says_so_in_the_pill", () => {
    const html = render(state({ opened: { read_only: "not_locked", user: "frank@example.com", server_version: "16.3", tls: null } }));
    expect(text(html)).toContain("Read-only (not locked)");
  });

  it("gives a table preview the workspace and keeps the SQL editor mounted", () => {
    const html = render(state({
      preview: { schema: "public", relation: "orders" },
    }));
    expect(text(html)).toContain("public.orders");
    expect(buttonTag(html, "Data")).toContain('aria-pressed="true"');
    expect(buttonTag(html, "Columns")).toContain('aria-pressed="false"');
    expect(buttonTag(html, "SQL editor")).toContain('aria-expanded="false"');
    expect(html).toMatch(/class="console-editor" hidden=""/);
    expect(text(html)).toContain("Read-only (locked)");
  });

  it("keeps the schema toggle and table operations on the same toolbar", () => {
    const html = render(state({ preview: { schema: "public", relation: "orders" } }));
    const toolbar = html.slice(html.indexOf('class="console-toolbar"'), html.indexOf('class="console-editor"'));
    expect(toolbar).toContain('aria-label="Hide schema"');
    expect(toolbar).toContain("public.orders");
    expect(toolbar).toContain("Columns");
    expect(toolbar).toContain("SQL editor");
  });

  it("a_notice_shows_why_nothing_ran", () => {
    expect(text(render(state(), { notice: "Place the cursor in a statement." }))).toContain("Place the cursor in a statement.");
  });

  it("a_server_session_never_offers_to_open_without_the_lock", () => {
    const html = render(state({ status: "lock_unsupported", opened: null, message: "The server refused the session." }), { readOnly: "transaction" });
    expect(text(html)).toContain("The server refused the session.");
    expect(text(html)).not.toContain("default_transaction_read_only");
    expect(html).not.toContain("Open read-only (not locked)");
    expect(buttonTag(html, "Reconnect")).not.toContain(DISABLED);
  });

  it("a_server_session_says_what_its_read_only_mode_does", () => {
    // What the console's connection button holds for the session, as the pane hands it the opened session.
    const html = renderToStaticMarkup(<ConnectionDetails environment="dev" database={null} route={{ alias: null, iap: false }} iamUser="app"
      readOnly="transaction" grant={null} tls="verified" />);
    expect(text(html)).toContain("Read-only (not locked)");
    expect(html).toContain('title="Each statement runs in its own read-only transaction.');
    // The console's toolbar says so too, without the popover being open.
    const view = render(state({ opened: { read_only: "transaction", user: "app", server_version: "16.3", tls: "verified" } }), { readOnly: "transaction" });
    expect(text(view)).toContain("Read-only (not locked)");
    expect(view).toContain('title="Each statement runs in its own read-only transaction.');
  });

  it("a_server_session_browsing_a_table_keeps_its_read_only_title_and_never_offers_the_lock", () => {
    const preview = { schema: "public", relation: "orders" };
    const browsing = render(state({ preview, opened: { read_only: "transaction", user: "app", server_version: "16.3", tls: "verified" } }), { readOnly: "transaction" });
    expect(text(browsing)).toContain("public.orders");
    expect(browsing).not.toContain('class="console-banner"');
    const toolbar = browsing.slice(browsing.indexOf('class="console-toolbar"'), browsing.indexOf('class="console-editor"'));
    expect(toolbar).toMatch(/class="console-status-trigger" data-mode="transaction"/);
    expect(toolbar).toMatch(/<span class="console-lock" title="Each statement runs in its own read-only transaction\./);

    const refused = render(state({ preview, status: "lock_unsupported", opened: null, message: "The server refused the session." }), { readOnly: "transaction" });
    expect(text(refused)).not.toContain("default_transaction_read_only");
    expect(refused).not.toContain("Open read-only (not locked)");
  });
});

describe("a table tab of the workspace", () => {
  const table = { id: "view-1", sessionId: "d1", schema: "public", relation: "orders" };
  const workspace = (runningHere = true) => ({ document: table, openQuery: vi.fn(), runningHere });

  it("shows the table's preview with a refresh, and opens the SQL editor in the console's own tab", () => {
    const html = render(state({ preview: { schema: "public", relation: "orders" } }), { workspace: workspace() });
    expect(text(html)).toContain("public.orders");
    expect(buttonTag(html, "Refresh data")).not.toContain(DISABLED);
    expect(buttonTag(html, "SQL editor")).not.toMatch(/ aria-expanded="/);
    expect(html).toMatch(/class="console-editor" hidden=""/);
  });

  it("leaves the schema to the workspace's database explorer, so a table opens only from there", () => {
    const schema = { schemas: [{ name: "public", relations: [{ name: "orders", kind: "table" as const, columns: [] }], functions: [] }], truncated: false };
    for (const html of [
      render(state({ schema, preview: { schema: "public", relation: "orders" } }), { workspace: workspace() }),
      render(state({ schema }), { workspace: { openQuery: vi.fn() } }),
    ]) {
      expect(html).not.toContain('aria-label="Schema"');
      expect(html).not.toContain("Browse data in public.orders");
      expect(html).not.toMatch(/aria-label="(Hide|Show) schema"/);
    }
    // Outside the workspace the console keeps its own schema, and its table's Browse data.
    const alone = render(state({ schema }));
    expect(alone).toContain('aria-label="Schema"');
    expect(alone).toContain('aria-label="Browse data in public.orders"');
  });

  it("offers no Cancel for a run that belongs to another tab of the same console", () => {
    const preview = { schema: "public", relation: "orders" };
    const elsewhere = render(state({ preview, running: true }), { workspace: workspace(false) });
    expect(text(elsewhere)).not.toContain("Cancel");
    expect(elsewhere).toContain('aria-label="Running in another tab"');
    const here = render(state({ preview, running: true }), { workspace: workspace(true) });
    expect(buttonTag(here, "Cancel")).not.toContain(DISABLED);
    expect(here).toContain('aria-label="Running"');
  });
});

describe("Escape while a table loads", () => {
  const press = { key: "Escape", defaultPrevented: false, repeat: false, isComposing: false };
  /** An element of the page, inside a dialog or not, and an editor whose pane holds `inside`. */
  const element = (dialog = false) => ({ closest: (selector: string) => (dialog && selector.includes("dialog") ? {} : null) });
  const editor = (inside: unknown, hasFocus = false) => ({ hasFocus, dom: { closest: () => ({ contains: (node: unknown) => node === inside }) } });

  it("cancels only a run of the shown document, pressed inside its own pane", () => {
    const target = element();
    expect(escapeCancelsRun({ ...press, target }, editor(target), true)).toBe(true);
    expect(escapeCancelsRun({ ...press, target }, editor(target), false)).toBe(false);
    expect(escapeCancelsRun({ ...press, target }, editor(element()), true)).toBe(false);
    expect(escapeCancelsRun({ ...press, target }, null, true)).toBe(false);
    expect(escapeCancelsRun({ ...press, target: null }, editor(null), true)).toBe(false);
  });

  it("leaves Escape to the editor, a dialog, and other keys", () => {
    const target = element();
    expect(escapeCancelsRun({ ...press, target }, editor(target, true), true)).toBe(false);
    const inDialog = element(true);
    expect(escapeCancelsRun({ ...press, target: inDialog }, editor(inDialog), true)).toBe(false);
    for (const change of [{ key: "Enter" }, { repeat: true }, { isComposing: true }, { defaultPrevented: true }]) {
      expect(escapeCancelsRun({ ...press, ...change, target }, editor(target), true), JSON.stringify(change)).toBe(false);
    }
  });
});

describe("a table tab shown with nothing in it yet", () => {
  const table = { id: "view-1", sessionId: "d1", schema: "public", relation: "orders" };
  const shown = state({ preview: { schema: "public", relation: "orders" } });

  it("reads its first rows once the session is open and idle", () => {
    expect(firstRowsToRead(true, table, shown)).toEqual({ schema: "public", relation: "orders" });
  });

  it("waits while hidden, opening, running or already filled, and never reads for the SQL editor", () => {
    expect(firstRowsToRead(false, table, shown)).toBeNull();
    expect(firstRowsToRead(true, undefined, shown)).toBeNull();
    expect(firstRowsToRead(true, table, { ...shown, status: "opening" })).toBeNull();
    expect(firstRowsToRead(true, table, { ...shown, running: true })).toBeNull();
    expect(firstRowsToRead(true, table, { ...shown, messages: ["Preview · Canceled"] })).toBeNull();
    expect(firstRowsToRead(true, table, { ...shown, preview: { schema: "audit", relation: "orders" } })).toBeNull();
  });
});

describe("a statement that failed at a position", () => {
  const failed = (key: string) => ({
    key, title: "Result 1", statement: { from: 10, to: 30, text: "SELECT nope FROM orders;" }, page: [], offset: 0,
    run: { kind: "failed" as const, message: "column does not exist", sqlstate: "42703", position: 8, elapsed_ms: 1 },
  });
  const view = () => ({ state: { doc: { length: 100 } }, dispatch: vi.fn(), focus: vi.fn() });

  it("puts the cursor there once and gives the SQL editor the focus again", () => {
    const editor = view();
    const placed = new Set<string>();
    placeFailedStatements(editor, state({ results: [failed("run-1-1")] }), placed);
    placeFailedStatements(editor, state({ results: [failed("run-1-1")] }), placed);
    expect(editor.dispatch).toHaveBeenCalledExactlyOnceWith({ selection: { anchor: 17 }, scrollIntoView: true });
    expect(editor.focus).toHaveBeenCalledOnce();
  });

  it("moves nothing while a table tab is shown", () => {
    const editor = view();
    placeFailedStatements(editor, state({ results: [failed("run-1-1")], preview: { schema: "public", relation: "orders" } }), new Set());
    expect(editor.dispatch).not.toHaveBeenCalled();
    expect(editor.focus).not.toHaveBeenCalled();
  });
});

describe("the record a console's connection details describe", () => {
  const CLOUD: SavedDatabase = {
    id: "00000000000000a1", name: "Orders", engine: "postgres", project: "acme-prod-123456", region: "asia-east1", instance: "orders-pg",
    environment: "prod", network: "public", account: "frank@example.com", default_database: "postgres", pam: null, local_port: null,
  };
  const SERVER: SavedDatabase = {
    ...CLOUD, id: "00000000000000c1", project: "", region: "", instance: "", account: null, environment: "dev",
    default_database: "orders", server: { host: "db.example.com", port: 5432, user: "app", tls: "verify_full" },
  };

  it("is the one a server session opened with, and says when the record's settings changed since", () => {
    const moved: SavedDatabase = { ...SERVER, server: { ...SERVER.server!, host: "db2.example.com" } };
    expect(statusRecord(SERVER, moved)).toEqual({ database: SERVER, changed: true });
    expect(statusRecord(SERVER, { ...SERVER, name: "Orders (replica)" })).toEqual({ database: SERVER, changed: false });
    // Until the session has a record of its own, the one listed.
    expect(statusRecord(null, SERVER)).toEqual({ database: SERVER, changed: false });
  });

  it("is the record as listed for Cloud SQL", () => {
    const renamed: SavedDatabase = { ...CLOUD, instance: "orders-pg-2" };
    expect(statusRecord(CLOUD, renamed)).toEqual({ database: renamed, changed: false });
    expect(statusRecord(null, null)).toEqual({ database: null, changed: false });
  });
});

describe("Reconnect from the changed-settings notice", () => {
  it("is the banner's reconnect: the tab takes the record as listed now, then the session opens again", () => {
    const calls: string[] = [];
    const session = { reconnect: vi.fn(async () => { calls.push("reconnect"); }) };
    reconnectSession(session, () => calls.push("take the record"), () => calls.push("clear the notice"));
    expect(calls).toEqual(["clear the notice", "take the record", "reconnect"]);
    expect(session.reconnect).toHaveBeenCalledOnce();
  });

  it("once the tab has taken the record, its settings no longer differ, so the notice and its button go", () => {
    const SERVER: SavedDatabase = {
      id: "00000000000000c1", name: "Orders", engine: "postgres", project: "", region: "", instance: "", environment: "dev", network: "public",
      account: null, default_database: "orders", pam: null, local_port: null,
      server: { host: "db.example.com", port: 5432, user: "app", tls: "verify_full" },
    };
    const moved: SavedDatabase = { ...SERVER, server: { ...SERVER.server!, host: "db2.example.com" } };
    const details = (openedWith: SavedDatabase) => {
      const { database, changed } = statusRecord(openedWith, moved);
      return text(renderToStaticMarkup(<ConnectionDetails environment="dev" database={database} route={{ alias: null, iap: false }} iamUser="app"
        readOnly="transaction" grant={null} tls="verified" changed={changed} onReconnect={() => {}} />));
    };
    expect(details(SERVER)).toContain("Reconnect to use them.");
    expect(details(moved)).not.toContain("Reconnect");
  });
});
