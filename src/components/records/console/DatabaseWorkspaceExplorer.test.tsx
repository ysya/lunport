import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Cloud, Database } from "lucide-react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { text } from "@/components/keychain/test-markup";
import { databasesQuery, type DatabaseView, type SavedDatabase } from "@/lib/databases";
import type { SchemaTree } from "@/bindings/SchemaTree";
import { useTerminalStore, type DatabaseTab } from "@/stores/terminals";
import { hostView, recordOverview } from "../fixtures";
import {
  DatabaseWorkspaceExplorer, connectSource, explorerSources, filterSource, searchTerms, sourceIcon, sourceTabs, sourceType, toggleSource,
  type ExplorerExpansion,
} from "./DatabaseWorkspaceExplorer";

vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));

const WEB = "00000000000000b1";
const STOPPED: DatabaseView["live"] = { phase: "stopped", port: null, connections: 0, writable_until_ms: null, error: null, step: null, address: null };
const CLOUD: SavedDatabase = {
  id: "00000000000000a1", name: "Orders", engine: "postgres", project: "acme-dev-654321", region: "asia-east1", instance: "orders-pg",
  environment: "dev", network: "public", account: "frank@example.com", default_database: "orders", pam: null, local_port: null,
};
const SERVER: SavedDatabase = {
  ...CLOUD, id: "00000000000000c1", name: "Ledger", project: "", region: "", instance: "", account: null, environment: "prod",
  server: { host: "db.example.com", port: 5432, user: "app", tls: "verify_full" },
};
const THROUGH: SavedDatabase = { ...SERVER, id: "00000000000000c2", name: "Ledger replica", network: "private", via_host: WEB };
const MYSQL: SavedDatabase = { ...SERVER, id: "00000000000000d1", name: "Shop", engine: "mysql", server: { host: "db.example.com", port: 3306, user: "app", tls: "prefer" } };
const SQLITE: SavedDatabase = { ...CLOUD, id: "00000000000000e1", name: "Notes", engine: "sqlite", project: "", region: "", instance: "", file: { path: "/data/notes.db" } };

const view = (database: SavedDatabase, patch: Partial<DatabaseView> = {}): DatabaseView =>
  ({ database, live: STOPPED, synced: true, blocked: false, removed: false, changed: false, environment: database.environment, ...patch });
const ROWS = [
  view(CLOUD),
  view(SERVER),
  view(MYSQL),
  view(SQLITE),
  view({ ...CLOUD, id: "00000000000000a9", name: "Archive" }, { removed: true }),
];
/** The library with the host the replica goes through. */
const WITH_WEB = recordOverview({ hosts: [hostView({ id: WEB })] });
/** The library without it: the host was deleted on another device. */
const WITHOUT_WEB = recordOverview({ hosts: [] });

function render(rows: DatabaseView[], overview = WITH_WEB) {
  const client = new QueryClient();
  client.setQueryData(databasesQuery.queryKey, rows);
  return renderToStaticMarkup(<QueryClientProvider client={client}>
    <DatabaseWorkspaceExplorer activeId={null} overview={overview} sources={new Map()} onBrowse={vi.fn()} onOpenQuery={vi.fn()} />
  </QueryClientProvider>);
}

afterEach(() => useTerminalStore.getState().reset());

describe("the databases the explorer lists", () => {
  it("lists a Cloud SQL database and a PostgreSQL connection side by side, each with its kind", () => {
    const html = render(ROWS);
    expect(text(html)).toMatch(/Orders DEV.*Ledger PROD/);
    expect(html).toContain('title="Orders · Cloud SQL"');
    expect(html).toContain('title="Ledger · PostgreSQL"');
    expect(html.match(/aria-expanded="false"/g)).toHaveLength(2);
    expect(html.match(/aria-label="Filter databases and objects"/g)).toHaveLength(1);
  });

  it("leaves out a MySQL server, a SQLite file and a removed database", () => {
    const words = text(render(ROWS));
    for (const name of ["Shop", "Notes", "Archive"]) expect(words).not.toContain(name);
    expect(explorerSources(ROWS, [], WITH_WEB).map((source) => source.key)).toEqual([CLOUD.id, SERVER.id]);
  });

  it("keys a source by its database's id, and names its kind and icon by that kind", () => {
    const [cloud, server] = explorerSources(ROWS, [], WITH_WEB);
    expect(cloud).toMatchObject({ key: CLOUD.id, name: "Orders", environment: "dev", kind: "cloud_sql", routeUnavailable: false });
    expect(server).toMatchObject({ key: SERVER.id, name: "Ledger", environment: "prod", kind: "postgres", routeUnavailable: false });
    expect(sourceType(cloud)).toBe("Cloud SQL");
    expect(sourceType(server)).toBe("PostgreSQL");
    expect(sourceIcon(cloud.kind)).toBe(Cloud);
    expect(sourceIcon(server.kind)).toBe(Database);
  });

  it("keeps an open console in the tree after its database is gone from the list, with nothing to connect", () => {
    const tab: DatabaseTab = { kind: "database", id: "tab-1", databaseId: "00000000000000a9", name: "Archive", address: "orders-pg · acme-dev-654321", environment: "dev", readOnly: "locked", state: "open" };
    const sources = explorerSources(ROWS, [tab], WITH_WEB);
    expect(sources.map((source) => source.key)).toEqual([CLOUD.id, SERVER.id, "00000000000000a9"]);
    expect(sources[2]).toMatchObject({ kind: "cloud_sql", name: "Archive", routeUnavailable: false });
    expect(sources[2].row).toBeUndefined();
    expect(connectSource(sources[2])).toBeUndefined();
  });
});

describe("expanding a database", () => {
  const collapsed: ExplorerExpansion = { expanded: new Set(), collapsedMatches: new Set() };
  /** What expanding the source keyed `key` does, against the tabs the workspace has now. */
  function expand(current: ExplorerExpansion, key: string, overview = WITH_WEB) {
    const { tabs, activeId } = useTerminalStore.getState();
    const source = explorerSources(ROWS.concat(view(THROUGH)), tabs, overview).find((candidate) => candidate.key === key)!;
    return toggleSource(current, source, sourceTabs(tabs, activeId, {}).get(key), current.expanded.has(key), false);
  }

  it("opens a PostgreSQL connection's console for its id read-only by transaction, and reuses it the second time", () => {
    const opened = expand(collapsed, SERVER.id);
    const [tab] = useTerminalStore.getState().tabs;
    expect(useTerminalStore.getState().tabs).toHaveLength(1);
    expect(tab).toMatchObject({ kind: "database", databaseId: SERVER.id, name: "Ledger", address: "db.example.com:5432", environment: "prod", readOnly: "transaction" });
    expect(useTerminalStore.getState().activeId).toBe(tab.id);
    expect(opened.expanded.has(SERVER.id)).toBe(true);

    const closed = expand(opened, SERVER.id);
    expect(closed.expanded.has(SERVER.id)).toBe(false);
    const again = expand(closed, SERVER.id);
    expect(again.expanded.has(SERVER.id)).toBe(true);
    expect(useTerminalStore.getState().tabs).toEqual([tab]);
  });

  it("opens a Cloud SQL database's console with Cloud SQL's lock", () => {
    expand(collapsed, CLOUD.id);
    expect(useTerminalStore.getState().tabs[0]).toMatchObject({ databaseId: CLOUD.id, address: "orders-pg · acme-dev-654321", readOnly: "locked" });
  });

  it("returns the id of the tab the Databases page's opening made", async () => {
    const { openDatabaseConsole } = await import("../DatabasesPanel");
    const id = openDatabaseConsole(view(SERVER));
    expect(id).toBe(useTerminalStore.getState().tabs[0].id);
  });

  it("collapses a filtered match without closing anything", () => {
    expand(collapsed, SERVER.id);
    const { tabs } = useTerminalStore.getState();
    const source = explorerSources(ROWS, tabs, WITH_WEB).find((candidate) => candidate.key === SERVER.id)!;
    const tab = sourceTabs(tabs, null, {}).get(SERVER.id);
    const next = toggleSource({ expanded: new Set([SERVER.id]), collapsedMatches: new Set() }, source, tab, true, true);
    expect(next.collapsedMatches.has(SERVER.id)).toBe(true);
    expect(next.expanded.has(SERVER.id)).toBe(true);
    expect(useTerminalStore.getState().tabs).toHaveLength(1);
  });

  it("says a connection whose host is gone is unavailable, and does not connect it", () => {
    const [source] = explorerSources([view(THROUGH)], [], WITHOUT_WEB);
    expect(source.routeUnavailable).toBe(true);
    expect(explorerSources([view(THROUGH)], [], WITH_WEB)[0].routeUnavailable).toBe(false);
    expect(expand(collapsed, THROUGH.id, WITHOUT_WEB)).toBe(collapsed);
    expect(useTerminalStore.getState().tabs).toEqual([]);

    const html = render([view(THROUGH)], WITHOUT_WEB);
    const at = html.indexOf('class="console-tree-toggle database-workspace-source"');
    const button = html.slice(at, html.indexOf(">", at));
    // Reachable with the keyboard, and said to be unavailable.
    expect(button).not.toContain('disabled=""');
    expect(button).toContain('aria-disabled="true"');
    expect(button).toContain('title="Ledger replica · PostgreSQL · Host unavailable"');
    // In words under its name, not only in a title.
    const whole = html.slice(at, html.indexOf("</button>", at));
    expect(whole).toMatch(/<span class="console-tree-name">Ledger replica<\/span><span class="database-workspace-source-note">Host unavailable<\/span>/);
    expect(text(whole)).toContain("Host unavailable");
  });

  it("a source whose host is gone says nothing of it once its host is back", () => {
    const html = render([view(THROUGH)], WITH_WEB);
    const at = html.indexOf('class="console-tree-toggle database-workspace-source"');
    const whole = html.slice(at, html.indexOf("</button>", at));
    expect(whole).not.toContain("aria-disabled");
    expect(text(whole)).not.toContain("Host unavailable");
  });

  it("pressing a source whose host is gone does nothing: nothing connects and nothing opens", () => {
    const [source] = explorerSources([view(THROUGH)], [], WITHOUT_WEB);
    const connect = vi.fn(() => "tab-1");
    expect(toggleSource(collapsed, source, undefined, false, false, connect)).toBe(collapsed);
    expect(toggleSource(collapsed, source, undefined, false, true, connect)).toBe(collapsed);
    expect(connect).not.toHaveBeenCalled();
  });
});

describe("the explorer's filter", () => {
  const tree: SchemaTree = {
    truncated: false,
    schemas: [
      { name: "public", relations: [{ name: "orders", kind: "table", columns: [] }, { name: "customers", kind: "table", columns: [] }], functions: [] },
      { name: "audit", relations: [{ name: "order_events", kind: "table", columns: [] }], functions: [{ name: "prune", arguments: "" }] },
    ],
  };
  const [, ledger] = explorerSources(ROWS, [], WITH_WEB);
  const names = (schemas: ReturnType<typeof filterSource>) => schemas?.map((schema) => [schema.name, schema.relations.map((relation) => relation.name)]);

  it("narrows the schemas and tables to those every word matches", () => {
    expect(names(filterSource(tree, searchTerms("  order "), ledger))).toEqual([["public", ["orders"]], ["audit", ["order_events"]]]);
    expect(names(filterSource(tree, searchTerms("public ORD"), ledger))).toEqual([["public", ["orders"]]]);
    expect(names(filterSource(tree, searchTerms("audit"), ledger))).toEqual([["audit", ["order_events"]]]);
    expect(filterSource(tree, searchTerms("invoices"), ledger)).toEqual([]);
  });

  it("matches a database's name, kind and environment, and filters nothing without a word", () => {
    expect(names(filterSource(tree, searchTerms("ledger customers"), ledger))).toEqual([["public", ["customers"]]]);
    expect(names(filterSource(tree, searchTerms("postgresql prod"), ledger))).toEqual([["public", ["orders", "customers"]], ["audit", ["order_events"]]]);
    expect(filterSource(tree, searchTerms("   "), ledger)).toBeUndefined();
  });
});
