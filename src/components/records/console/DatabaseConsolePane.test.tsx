import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { ConsoleState } from "@/lib/database-console-session";
import type { DatabaseTab } from "@/stores/terminals";
import { DISABLED, buttonTag, text } from "@/components/keychain/test-markup";
import type { SavedDatabase } from "@/lib/databases";
import { ConsoleView, statusRecord, type ConsoleActions } from "./DatabaseConsolePane";

const TAB: DatabaseTab = {
  kind: "database",
  id: "tab-1",
  databaseId: "00000000000000a1",
  name: "Orders",
  address: "orders-pg · acme-prod-123456",
  environment: "prod",
  readOnly: "locked",
  state: "open",
};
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

function render(current: ConsoleState, { mac = true, notice = null as string | null, tab = TAB } = {}) {
  return renderToStaticMarkup(
    <ConsoleView tab={tab} state={current} mac={mac} notice={notice} viewRef={{ current: null }} statusBar={null} actions={actions()} />,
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

  it("the_toolbar_has_run_run_all_and_cancel_only", () => {
    const html = render(state());
    const words = text(html);
    expect(words).toContain("Run ⌘↩");
    expect(words).toContain("Run all ⇧⌘↩");
    expect(words).toContain("Read-only (locked)");
    expect(words).not.toMatch(/History|Format|Copy/);
    expect(buttonTag(html, "Run ⌘↩")).not.toContain(DISABLED);
    expect(buttonTag(html, "Cancel")).toContain(DISABLED);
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

  it("a_notice_shows_why_nothing_ran", () => {
    expect(text(render(state(), { notice: "Place the cursor in a statement." }))).toContain("Place the cursor in a statement.");
  });

  it("a_server_session_never_offers_to_open_without_the_lock", () => {
    const server: DatabaseTab = { ...TAB, address: "db.example.com:5432", readOnly: "transaction" };
    const html = render(state({ status: "lock_unsupported", opened: null, message: "The server refused the session." }), { tab: server });
    expect(text(html)).toContain("The server refused the session.");
    expect(text(html)).not.toContain("default_transaction_read_only");
    expect(html).not.toContain("Open read-only (not locked)");
    expect(buttonTag(html, "Reconnect")).not.toContain(DISABLED);
  });

  it("a_server_session_says_what_its_read_only_mode_does", () => {
    const html = render(state({ opened: { read_only: "transaction", user: "app", server_version: "16.3", tls: "verified" } }), { tab: { ...TAB, readOnly: "transaction" } });
    expect(text(html)).toContain("Read-only (not locked)");
    expect(html).toContain('title="Each statement runs in its own read-only transaction.');
  });

  it("a_server_session_browsing_a_table_keeps_its_read_only_title_and_never_offers_the_lock", () => {
    const server: DatabaseTab = { ...TAB, address: "db.example.com:5432", readOnly: "transaction" };
    const preview = { schema: "public", relation: "orders" };
    const browsing = render(state({ preview, opened: { read_only: "transaction", user: "app", server_version: "16.3", tls: "verified" } }), { tab: server });
    expect(text(browsing)).toContain("public.orders");
    expect(browsing).not.toContain('class="console-banner"');
    expect(browsing).toMatch(/class="console-read-only" data-mode="transaction" title="Each statement runs in its own read-only transaction\./);

    const refused = render(state({ preview, status: "lock_unsupported", opened: null, message: "The server refused the session." }), { tab: server });
    expect(text(refused)).not.toContain("default_transaction_read_only");
    expect(refused).not.toContain("Open read-only (not locked)");
    expect(refused).toMatch(/class="console-read-only" data-mode="transaction" title="Each statement runs in its own read-only transaction\./);
  });
});

describe("the record a console's status bar describes", () => {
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
