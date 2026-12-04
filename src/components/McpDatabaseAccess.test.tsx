import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { McpDatabaseAccess, McpDatabaseAccessRow, databaseAccessMatches } from "./McpDatabaseAccess";
import { Switch } from "@/components/ui/switch";
import { hostPayload, hostView, recordOverview } from "./records/fixtures";
import { elementsOf, text } from "@/components/keychain/test-markup";
import { referenceInvoke } from "@/lib/ipc";
import { renderHook } from "@/lib/test-ipc";
import { useSetMcpDatabaseAllowed } from "@/lib/mcp";
import { databasesKey, type DatabaseView, type SavedDatabase } from "@/lib/databases";
import type { McpStatus } from "@/bindings/McpStatus";

vi.mock("@/lib/ipc", () => ({ referenceInvoke: vi.fn() }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));

const WEB = "0000000000000005";
const CLOUD: SavedDatabase = {
  id: "00000000000000a1", name: "Orders", engine: "postgres", project: "acme-prod-123456", region: "asia-east1", instance: "orders-pg",
  environment: "prod", network: "public", account: "frank@example.com", default_database: "postgres", pam: null, local_port: 6543,
};
const SERVER: SavedDatabase = {
  ...CLOUD, id: "00000000000000c1", name: "Shop", project: "", region: "", instance: "", account: null, local_port: null,
  environment: "dev", default_database: "orders", server: { host: "db.example.com", port: 5432, user: "app", tls: "prefer" },
};
const THROUGH: SavedDatabase = { ...SERVER, id: "00000000000000c2", name: "Shop prod", environment: "prod", network: "private", via_host: WEB };
const MYSQL: SavedDatabase = { ...SERVER, id: "00000000000000c4", name: "Legacy shop", engine: "mysql", server: { ...SERVER.server!, port: 3306 } };
const SQLITE: SavedDatabase = { ...SERVER, id: "00000000000000c3", name: "Local cache", engine: "sqlite", server: undefined, file: { path: "/data/cache.db" } };
const SENTENCE = "Read queries run in read-only transactions. That stops a statement's own writes, but not everything a statement can do, so use a database user that can only read.";
const SHARED = "SQL runs over Lunport's own connection to the server; no password is shared.";

const library = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })] });
const view = (database: SavedDatabase): DatabaseView => ({
  database, live: { phase: "stopped", port: null, connections: 0, writable_until_ms: null, error: null, step: null, address: null },
  synced: true, blocked: false, removed: false, changed: false, environment: database.environment,
});
const ai = (allowed: string[], hosts: string[] = []): McpStatus => ({
  enabled: true, bridge_active: true, approval_mode: "ask", max_transfer_mib: 1024,
  noninteractive_credentials_supported: false, noninteractive_credentials_notice: "", audit_error: null,
  allowed_hosts: hosts, allowed_groups: [], allowed_databases: allowed, pending: [], recent: [], executable: "lunport", last_client_at_ms: null,
});

function render(rows: DatabaseView[], status = ai([]), client = new QueryClient()) {
  if (!client.getQueryState(databasesKey)) client.setQueryData(databasesKey, rows);
  return renderToStaticMarkup(<QueryClientProvider client={client}><McpDatabaseAccess overview={library} status={status} databaseId={null} /></QueryClientProvider>);
}
/** The text of the list item that holds `name`. */
function rowText(html: string, name: string) {
  const item = html.split("<li").find((part) => part.includes(`>${name}<`));
  if (!item) throw new Error(`no ${name} row`);
  return text("<li" + item);
}

const invoke = vi.mocked(referenceInvoke);
beforeEach(() => invoke.mockReset());

describe("database access in Settings", () => {
  it("names the section, its list and its search for every database kind", () => {
    const html = render([view(CLOUD), view(SERVER)]);
    expect(html).toContain('id="settings-database-access"');
    expect(html).toContain('aria-label="Database access"');
    expect(html).toContain('aria-label="Search database access"');
    expect(html).toContain('placeholder="Search databases…"');
    expect(html).not.toContain("Cloud SQL access");
  });

  it("lists a PostgreSQL connection by its address and kind, with no local port", () => {
    const html = render([view(CLOUD), view(SERVER), view(THROUGH)]);
    const server = rowText(html, "Shop");
    expect(server).toContain("db.example.com:5432");
    expect(server).toContain("PostgreSQL");
    expect(server).toContain("Direct SQL Not granted");
    expect(server).not.toContain("Local port");
    expect(server).not.toContain(" · ");
    // One reached through a host needs that host allowed as well.
    expect(rowText(html, "Shop prod")).toContain("Via web-1 · Host access required");
    expect(rowText(render([view(THROUGH)], ai([THROUGH.id], [WEB])), "Shop prod")).toContain("Direct SQL Allowed");
    expect(rowText(render([view(THROUGH)], ai([THROUGH.id])), "Shop prod")).toContain("Direct SQL Blocked by route");
  });

  it("keeps a Cloud SQL row as it was", () => {
    const cloud = rowText(render([view(CLOUD), view(SERVER)]), "Orders");
    expect(cloud).toContain("orders-pg · acme-prod-123456");
    expect(cloud).toContain("Local port Allowed");
    expect(cloud).toContain("Public IP");
    expect(cloud).not.toContain("PostgreSQL");
  });

  it("says what read-only means under a PostgreSQL connection whose grant is on", () => {
    expect(rowText(render([view(SERVER)], ai([SERVER.id])), "Shop")).toContain(SENTENCE);
    expect(rowText(render([view(SERVER)], ai([])), "Shop")).not.toContain(SENTENCE);
    expect(rowText(render([view(CLOUD)], ai([CLOUD.id])), "Orders")).not.toContain(SENTENCE);
  });

  it("tells a PostgreSQL connection's row that no password is shared, whether or not the grant is on", () => {
    expect(rowText(render([view(SERVER)], ai([])), "Shop")).toContain(SHARED);
    expect(rowText(render([view(SERVER)], ai([SERVER.id])), "Shop")).toContain(SHARED);
    expect(rowText(render([view(CLOUD)], ai([CLOUD.id])), "Orders")).not.toContain(SHARED);
  });

  it("leaves out the kinds AI tools cannot run SQL on", () => {
    const html = render([view(CLOUD), view(MYSQL), view(SQLITE)]);
    expect(html).toContain(">Orders<");
    expect(html).not.toContain("Legacy shop");
    expect(html).not.toContain("Local cache");
    expect(text(render([view(MYSQL), view(SQLITE)]))).toContain("No saved databases.");
  });

  it("says when the databases cannot be read", async () => {
    // A failed read is shown as it is, not read again when the list mounts.
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, retryOnMount: false } } });
    await client.prefetchQuery({ queryKey: databasesKey, queryFn: () => Promise.reject(new Error("offline")) });
    expect(text(render([], ai([]), client))).toContain("Could not load databases.");
  });

  it("finds a database by its name, address, project or instance", () => {
    for (const needle of ["shop", "db.example.com", "5432"]) expect(databaseAccessMatches(SERVER, needle), needle).toBe(true);
    for (const needle of ["orders", "acme-prod", "orders-pg"]) expect(databaseAccessMatches(CLOUD, needle), needle).toBe(true);
    expect(databaseAccessMatches(SERVER, "acme")).toBe(false);
  });

  it("the switch of a PostgreSQL connection grants and withdraws its own direct SQL", async () => {
    invoke.mockResolvedValue(ai([SERVER.id]));
    const client = new QueryClient();
    const change = renderHook(client, useSetMcpDatabaseAllowed);
    const draw = (status: McpStatus) => McpDatabaseAccessRow({ row: view(SERVER), overview: library, status, selected: false, busy: false, setAllowed: change.mutate });
    const off = elementsOf(draw(ai([])), Switch)[0].props as { checked: boolean; "aria-label": string; onCheckedChange: (on: boolean) => void };
    expect(off["aria-label"]).toBe("Allow direct AI SQL on Shop");
    expect(off.checked).toBe(false);
    off.onCheckedChange(true);
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledWith("mcp_set_database_allowed", { id: SERVER.id, allowed: true }));
    const on = elementsOf(draw(ai([SERVER.id])), Switch)[0].props as { checked: boolean; onCheckedChange: (on: boolean) => void };
    expect(on.checked).toBe(true);
    on.onCheckedChange(false);
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledWith("mcp_set_database_allowed", { id: SERVER.id, allowed: false }));
  });
});
