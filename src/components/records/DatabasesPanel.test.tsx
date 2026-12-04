import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DatabaseAccess, DatabaseRow, DatabasesPanel, RouteGrant, StopDatabaseDialog, databaseSearchText, openDatabaseConsole, saveWithLogin, shownDatabase } from "./DatabasesPanel";
import { useTerminalStore } from "@/stores/terminals";
import { toast } from "sonner";
import { EnvironmentBadge } from "./DatabaseBadges";
import { ServerDatabaseDetails } from "./ServerDatabaseDetails";
import { ServerDatabaseRow, UnsupportedDatabaseRow, onRow, onRowTwice } from "./ServerDatabaseRow";
import { LibraryNavigation, type WorkspacePanel } from "./LibraryNavigation";
import { hostPayload, hostTransport, hostView, recordOverview } from "./fixtures";
import { DISABLED, buttonTag, buttonsIn, elementsOf, text, textIn } from "@/components/keychain/test-markup";
import { Dialog } from "@/components/ui/dialog";
import { AlertDialog } from "@/components/ui/alert-dialog";
import { PageHeader } from "@/components/app/PageHeader";
import { renderHook } from "@/lib/test-ipc";
import { referenceInvoke } from "@/lib/ipc";
import { useNow } from "@/lib/use-now";
import { mcpStatusKey } from "@/lib/mcp";
import type { McpStatus } from "@/bindings/McpStatus";
import type { RecordOverview } from "@/lib/records";
import { databasesKey, earlierConnectionsNotice, earlierConnectionsQuery, forgetLogin, type DatabasePhase, type DatabaseStep, type DatabaseView, type SavedDatabase } from "@/lib/databases";
import { gcloudAccountsKey, pamStatusQuery, type GcloudAccountsView, type PamStatusView } from "@/lib/transports";

const ui = vi.hoisted(() => ({ librarySidebarCollapsed: false }));
vi.mock("@/lib/ipc", () => ({ referenceInvoke: vi.fn() }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));
vi.mock("@/lib/use-now", () => ({ useNow: vi.fn() }));
vi.mock("@/stores/ui", () => ({ useUiStore: (selector: (state: typeof ui) => unknown) => selector(ui) }));

const SECOND = 1000;
const MINUTE = 60_000;
const AT = new Date(2027, 0, 15, 10, 0).getTime(); // 10:00 on this computer's clock
const PAM = { entitlements: ["prod-operate", "prod-admin"], location: "global", duration_secs: 1800, justification: null };
const ORDERS: SavedDatabase = {
  id: "00000000000000a1",
  name: "Orders",
  engine: "postgres",
  project: "acme-prod-123456",
  region: "asia-east1",
  instance: "orders-pg",
  environment: "prod",
  network: "public",
  account: "frank@example.com",
  default_database: "postgres",
  pam: PAM,
  local_port: 6543,
};
const live = (phase: DatabasePhase, patch: Partial<DatabaseView["live"]> = {}): DatabaseView["live"] => ({ phase, port: phase === "stopped" || phase === "error" ? null : 6543, connections: 0, writable_until_ms: null, error: null, step: null, address: null, ...patch });
/** A saved database as the list shows it: stopped, synced, held by nothing, and shown in the environment it is saved in. */
function row(patch: Partial<DatabaseView> = {}, database: Partial<SavedDatabase> = {}): DatabaseView {
  const saved = { ...ORDERS, ...database };
  return { database: saved, live: live("stopped"), synced: true, blocked: false, removed: false, changed: false, environment: saved.environment, ...patch };
}
const status = (patch: Partial<PamStatusView>): PamStatusView => ({ entitlement: "prod-operate", state: "active", active_until_ms: AT + 30 * MINUTE, message: null, ...patch });
/** What the details of a database on its public IP show of its route: no host, and no IAP. */
const PUBLIC_ROUTE = { alias: null, iap: false };

const invoke = vi.mocked(referenceInvoke);
const lastInvoke = (command: string) => invoke.mock.calls.filter(([name]) => name === command).slice(-1)[0]?.[1] as Record<string, unknown>;
const grantQueries = (client: QueryClient) => client.getQueryCache().findAll({ queryKey: ["gcp", "pam-status", "database"] });

beforeEach(() => {
  vi.spyOn(Date, "now").mockReturnValue(AT);
  invoke.mockReset();
  // The clock the countdowns and the grant lines re-render by; its value is the time of the last tick, which a test may set behind the time now.
  vi.mocked(useNow).mockReset();
  vi.mocked(useNow).mockImplementation(() => Date.now());
});
afterEach(() => vi.restoreAllMocks());

/**
 * The database whose details the tests open: the first one the list of `client` can select, as a click on its name would. A server render
 * cannot click, and the page opens no details by itself.
 */
const opened = (client: QueryClient) => client.getQueryData<DatabaseView[]>(databasesKey)?.find((row) => !row.removed)?.database.id ?? null;

/**
 * The panel over `rows` (none: the list is still loading), as a server render draws it: the grants its rows read are not read yet.
 * `details` is the database whose details are open, the first one unless it is given; null leaves the page as it opens.
 */
function render(rows?: DatabaseView[], overview = recordOverview(), ai?: McpStatus, details?: string | null) {
  const client = new QueryClient();
  if (rows) client.setQueryData(databasesKey, rows);
  if (ai) client.setQueryData(mcpStatusKey, ai);
  return renderToStaticMarkup(<QueryClientProvider client={client}><DatabasesPanel overview={overview} createIapHost={vi.fn()} initialDetailsId={details === undefined ? opened(client) : details} /></QueryClientProvider>);
}

/**
 * The panel once the grants its rows read are answered. A server render never reads them: this draws the panel once, which makes the
 * grant queries its rows hold, runs those through the real fetcher against the mocked command, and draws it again with what they found.
 */
async function renderWithGrants(rows: DatabaseView[], answer: PamStatusView | Error = status({})) {
  invoke.mockImplementation(async (command: string) => {
    if (command !== "databases_pam_status") throw new Error(`unexpected command ${command}`);
    if (answer instanceof Error) throw answer;
    return answer;
  });
  // A mounting row reads again whatever the last read found; this one draws what that read left, even a failure.
  const client = new QueryClient({ defaultOptions: { queries: { retryOnMount: false } } });
  client.setQueryData(databasesKey, rows);
  const draw = () => renderToStaticMarkup(<QueryClientProvider client={client}><DatabasesPanel overview={recordOverview()} createIapHost={vi.fn()} initialDetailsId={opened(client)} /></QueryClientProvider>);
  draw();
  await Promise.all(grantQueries(client).map((query) => query.fetch().catch(() => undefined)));
  return { client, html: draw() };
}

/** A pointer event whose target is inside an element that matches `inside`, or inside none of a row's own controls. */
const clickOn = (inside: string | null) => ({ target: { closest: (selector: string) => inside !== null && selector.split(", ").includes(inside) ? {} : null } });

/** The opening tag of the icon button labelled `label`. */
function iconButton(html: string, label: string): string {
  const tag = html.match(new RegExp(`<button[^>]*aria-label="${label}"[^>]*>`));
  if (!tag) throw new Error(`no ${label} button`);
  return tag[0];
}

/** The opening tag of the grant line of the first row that has one. */
const grantLineTag = (html: string) => html.match(/<span class="mt-1 flex[^"]*"[^>]*>/)?.[0] ?? "";

/** The class names of the first element in `html`. */
const classesOf = (html: string) => new Set((html.match(/class="([^"]*)"/)?.[1] ?? "").split(/\s+/));

describe("the Databases page", () => {
  it("summarizes direct SQL and links to Settings even without a local port", () => {
    const ai: McpStatus = {
      enabled: true, bridge_active: true, approval_mode: "auto_log", max_transfer_mib: 1024,
      noninteractive_credentials_supported: false, noninteractive_credentials_notice: "", audit_error: null,
      allowed_hosts: [], allowed_groups: [], allowed_databases: [ORDERS.id], pending: [], recent: [], executable: "lunport", last_client_at_ms: null,
    };
    const html = render([row({}, { local_port: null, pam: null })], recordOverview(), ai);
    expect(text(html)).toContain("Direct SQL Allowed");
    expect(text(html)).toContain("Local port No port configured");
    expect(text(html)).toContain("Manage AI access");
    expect(html).not.toContain('role="switch"');
    const blocked = text(render([row({ blocked: true }, { pam: null })], recordOverview(), ai));
    expect(blocked).toContain("Direct SQL Allowed");
    expect(blocked).toContain("Local port Needs sync review to start");
  });
  it("shows the selected database in a separate details area", () => {
    const html = render([row({}, { pam: null })]);
    expect(html).toContain('aria-label="Database details"');
    expect(html).toContain('id="database-details-00000000000000a1-panel"');
    expect(buttonTag(html, "Orders")).toContain('aria-pressed="true"');
    expect(buttonTag(html, "Orders")).toContain('aria-controls="database-details-00000000000000a1-panel"');
    expect(text(html)).toContain("Connection URL");
    expect(text(html)).toContain("Copy password");
  });

  it("opens the details of the database the person chose, and of none by itself", () => {
    const [first, second] = [row({}, { pam: null }), row({}, { id: "00000000000000a2", name: "Scratch", pam: null })];
    const id = (shown: DatabaseView | null) => shown?.database.id ?? null;
    expect(shownDatabase([first, second], null)).toBeNull();
    expect(id(shownDatabase([first, second], second.database.id))).toBe(second.database.id);
    // One that is gone or filtered out closes the details: no other database takes its place.
    expect(shownDatabase([first], second.database.id)).toBeNull();
    expect(shownDatabase([], first.database.id)).toBeNull();
    // The page as it opens shows the list alone.
    const html = render([first, second], recordOverview(), undefined, null);
    expect(html).not.toContain('aria-label="Database details"');
    expect(buttonTag(html, "Orders")).toContain('aria-pressed="false"');
    expect(buttonTag(html, "Scratch")).toContain('aria-pressed="false"');
    // A chosen one opens in the pane the Hosts and Keys pages use, after the page it stands over.
    const chosen = render([first, second], recordOverview(), undefined, second.database.id);
    expect(chosen.indexOf('class="library-host-preview')).toBeGreaterThan(chosen.indexOf("</table>"));
    expect(buttonTag(chosen, "Orders")).toContain('aria-pressed="false"');
    expect(buttonTag(chosen, "Scratch")).toContain('aria-pressed="true"');
    expect(chosen).toContain('id="database-details-00000000000000a2-panel"');
  });

  it("keeps grant actions with the selected connection details", () => {
    const html = render([row()]);
    const index = html.indexOf('aria-label="Database details"');
    expect(text(html.slice(0, index))).not.toContain("Checking the grant");
    expect(text(html.slice(index))).toContain("Checking the grant");
  });

  it("guides a saved database from start to copying its connection details", () => {
    const stopped = render([row({}, { pam: null })]);
    const detail = stopped.slice(stopped.indexOf('aria-label="Database details"'));
    expect(text(detail)).toContain("Start this database, then copy its connection URL and password.");
    expect(buttonTag(detail, "Start")).not.toContain(DISABLED);
    const running = render([row({ live: live("running") }, { pam: null })]);
    expect(text(running.slice(running.indexOf('aria-label="Database details"')))).toContain("Copy the connection URL and password to use this database.");
  });

  it("renders_a_prod_database_with_its_badge_route_and_grant_line", async () => {
    const { html } = await renderWithGrants([row()]);
    const shown = text(html);
    expect(shown).toContain("Databases 1");
    expect(shown).toContain("Databases you open in Lunport's console, and Cloud SQL connections Lunport signs in to for your other apps.");
    expect(shown).toMatch(/Orders\s+PROD/);
    expect(shown).toContain("PostgreSQL · acme-prod-123456 · asia-east1 · orders-pg");
    expect(shown).toContain("127.0.0.1:6543");
    // The grant its row needs, read for this database as a host's is read for its route.
    expect(shown).toContain("prod-operate · Active until 10:30");
    expect(lastInvoke("databases_pam_status")).toEqual({ id: ORDERS.id });
    expect(invoke.mock.calls.map(([command]) => command)).toEqual(["databases_pam_status"]);
  });

  it("shows_the_header_the_search_and_the_columns", () => {
    const html = render([row()]);
    expect(html).toContain('id="new-database-button"');
    expect(buttonTag(html, "New database")).not.toContain(DISABLED);
    expect(html).toContain('id="databases-search"');
    expect(html).toContain('placeholder="Search databases…"');
    // One Connection column serves both kinds: there is no column a PostgreSQL connection leaves empty.
    expect(text(html)).toMatch(/Database\s+Connection\s+Actions/);
    expect(text(html)).not.toMatch(/Local address/);
  });

  it("loads_before_it_lists_and_explains_an_empty_list", () => {
    expect(text(render())).toContain("Loading databases…");
    expect(text(render([]))).toContain("Your databases, within reach");
    expect(render([])).toContain('id="new-database-button"');
  });

  it("holds_back_a_new_database_while_the_library_is_paused", () => {
    const paused = recordOverview({ account: { chain_id: "c".repeat(32), device_name: "laptop" }, shared_writes_blocked: true });
    expect(buttonTag(render([row()], paused), "New database")).toContain(DISABLED);
    // Without an account nothing is shared, so nothing is paused.
    expect(buttonTag(render([row()], recordOverview({ shared_writes_blocked: true })), "New database")).not.toContain(DISABLED);
  });

  it("a_database_without_a_local_port_has_no_start_button", () => {
    const html = render([row({}, { local_port: null, pam: null })]);
    expect(text(html)).toContain("Not shared");
    expect(html).not.toContain("127.0.0.1");
    expect(html).not.toMatch(/>(Start|Stop|Retry)<\/button>/);
    // It can still be edited and deleted.
    expect(iconButton(html, "Edit Orders")).not.toContain(DISABLED);
    expect(iconButton(html, "Delete Orders")).not.toContain(DISABLED);
    // The same database with a port can be started.
    expect(render([row({}, { pam: null })])).toContain(">Start</button>");
  });

  it("edit_and_delete_are_disabled_while_running", () => {
    const stopped = render([row({}, { pam: null })]);
    expect(iconButton(stopped, "Edit Orders")).not.toContain(DISABLED);
    expect(iconButton(stopped, "Delete Orders")).not.toContain(DISABLED);
    expect(buttonTag(stopped, "Start")).not.toContain(DISABLED);
    for (const phase of ["starting", "running", "stopping"] as const) {
      const html = render([row({ live: live(phase, { connections: 2 }) }, { pam: null })]);
      expect(iconButton(html, "Edit Orders"), phase).toContain(DISABLED);
      expect(iconButton(html, "Delete Orders"), phase).toContain(DISABLED);
      expect(html, phase).toContain(">Stop</button>");
      expect(html, phase).not.toContain(">Start</button>");
    }
    // A running database is stopped; one that is already stopping cannot be asked again.
    expect(buttonTag(render([row({ live: live("running") }, { pam: null })]), "Stop")).not.toContain(DISABLED);
    expect(buttonTag(render([row({ live: live("stopping") }, { pam: null })]), "Stop")).toContain(DISABLED);
    // A library whose writes are blocked changes no database, a running one or not.
    const blocked = render([row({ blocked: true }, { pam: null })]);
    expect(iconButton(blocked, "Edit Orders")).toContain(DISABLED);
    expect(iconButton(blocked, "Delete Orders")).toContain(DISABLED);
  });

  it("names_start_stop_and_retry_by_their_database", () => {
    const sentence = "Port 6543 is already in use on this computer.";
    expect(buttonTag(render([row({}, { pam: null })]), "Start")).toContain('aria-label="Start Orders"');
    expect(buttonTag(render([row({ live: live("running") }, { pam: null })]), "Stop")).toContain('aria-label="Stop Orders"');
    expect(buttonTag(render([row({ live: live("error", { error: sentence }) }, { pam: null })]), "Retry")).toContain('aria-label="Retry Orders"');
    // A row names its own button among several, and a name's hidden characters show as codes in the label too.
    const two = render([row({}, { pam: null }), row({ live: live("running") }, { id: "00000000000000a2", name: "Ord\u202eers", pam: null })]);
    expect(two).toContain('aria-label="Start Orders"');
    expect(two).toContain('aria-label="Stop Ord⟨U+202E⟩ers"');
    expect(two).not.toContain("\u202e");
    // The removed row's Stop is named too.
    expect(buttonTag(render([row({ live: live("running"), removed: true, blocked: true })]), "Stop")).toContain('aria-label="Stop Orders"');
  });

  it("a_running_database_whose_saved_port_was_cleared_can_still_be_stopped", () => {
    // Another device cleared the port from the record while this computer's port went on running.
    const cleared = { local_port: null, pam: null };
    for (const phase of ["starting", "running"] as const) {
      const html = render([row({ live: live(phase, { connections: 1 }) }, cleared)]);
      expect(buttonTag(html, "Stop"), phase).not.toContain(DISABLED);
      expect(html, phase).not.toMatch(/>(Start|Retry)<\/button>/);
      // The address shown is the port that runs, not the one the record no longer holds.
      expect(text(html), phase).toContain("127.0.0.1:6543");
    }
    // A port that is already stopping waits.
    expect(buttonTag(render([row({ live: live("stopping") }, cleared)]), "Stop")).toContain(DISABLED);
    // Once it has stopped there is no port to offer: neither Start nor Stop, and a failed start has no port to retry on.
    expect(render([row({}, cleared)])).not.toMatch(/>(Start|Stop|Retry)<\/button>/);
    expect(render([row({ live: live("error", { error: "Port 6543 is already in use on this computer." }) }, cleared)])).not.toMatch(/>(Start|Stop|Retry)<\/button>/);
  });

  it("the_library_navigation_lists_databases_after_tunnels", () => {
    const navigation = (panel: WorkspacePanel) => renderToStaticMarkup(
      <LibraryNavigation collapsed={false} overview={recordOverview()} panel={panel} navigate={vi.fn()} changeFilter={vi.fn()} />,
    );
    const html = navigation("hosts");
    const library = html.slice(html.indexOf('aria-label="Workspace sections"'), html.indexOf('aria-label="Cloud providers"'));
    const order = ["Hosts (1)", "Keys (0)", "AI activity", "Tunnels", "Databases"].map((label) => library.indexOf(`aria-label="${label}"`));
    expect(order.every((at) => at >= 0), "every row is there").toBe(true);
    expect(order, "in this order").toEqual([...order].sort((a, b) => a - b));
    // It shows no count, as Tunnels shows none, and is the current page only on its own page.
    expect(html).not.toContain('aria-label="Databases (');
    expect(html).not.toContain('aria-current="page" aria-label="Databases"');
    expect(navigation("databases")).toContain('aria-current="page" aria-label="Databases"');
    expect(navigation("databases")).not.toContain('aria-current="page" aria-label="Tunnels"');
  });

  it("groups tunnels and databases as connections", () => {
    const html = renderToStaticMarkup(
      <LibraryNavigation collapsed={false} overview={recordOverview()} panel="databases" navigate={vi.fn()} changeFilter={vi.fn()} />,
    );
    expect(text(html)).toContain("Connections");
    expect(html).toContain('aria-current="page" aria-label="Databases"');
  });

  it("a_grant_ending_within_five_minutes_warns_without_a_request_button", async () => {
    // Four minutes left: the minutes, in the warning color, and when a new grant can be requested. PAM takes no second request while
    // one is active, so there is no button.
    const ending = await renderWithGrants([row()], status({ active_until_ms: AT + 4 * MINUTE }));
    expect(text(ending.html)).toContain("Grant ends in 4 min");
    expect(text(ending.html)).toContain("You can request a new grant when this one ends.");
    expect(text(ending.html)).not.toContain("Active until");
    expect(grantLineTag(ending.html)).toContain("text-warning");
    expect(ending.html).not.toContain("Request grant");
    // Five minutes exactly still warns.
    const edge = await renderWithGrants([row()], status({ active_until_ms: AT + 5 * MINUTE }));
    expect(text(edge.html)).toContain("Grant ends in 5 min");
    expect(edge.html).not.toContain("Request grant");
    // More than five minutes left: held, in the primary color, with nothing to add and nothing to request.
    const held = await renderWithGrants([row()], status({ active_until_ms: AT + 5 * MINUTE + 1 }));
    expect(text(held.html)).toContain("prod-operate · Active until 10:05");
    expect(text(held.html)).not.toContain("You can request a new grant");
    expect(grantLineTag(held.html)).toContain("text-primary");
    expect(held.html).not.toContain("Request grant");
  });

  it("a_missing_or_ended_grant_offers_request_grant", async () => {
    const none = status({ state: "none", entitlement: null, active_until_ms: null });
    // An end that is now, or has passed some time ago, is an ended grant.
    for (const [what, answer] of [["none", none], ["ended just now", status({ active_until_ms: AT })], ["ended earlier", status({ active_until_ms: AT - 3 * MINUTE })]] as const) {
      const { html } = await renderWithGrants([row()], answer);
      expect(text(html), what).toContain("Needs a grant: prod-operate, prod-admin");
      expect(grantLineTag(html), what).toContain("text-warning");
      expect(buttonTag(html, "Request grant"), what).toContain('aria-label="Request grant for Orders"');
      expect(buttonTag(html, "Request grant"), what).not.toContain(DISABLED);
      expect(text(html), what).not.toContain("You can request a new grant");
    }
    // The selected database has a grant action; the others wait until selected.
    const two = await renderWithGrants([row(), row({}, { id: "00000000000000a2", name: "Analytics" })], none);
    expect(two.html.match(/>Request grant<\/button>/g)).toHaveLength(1);
    expect(two.html).not.toContain('aria-label="Request grant for Analytics"');
  });

  it("a_grant_whose_end_has_passed_reads_as_missing_not_as_a_negative_number", async () => {
    const { html } = await renderWithGrants([row()], status({ active_until_ms: AT - 2 * MINUTE }));
    expect(text(html)).toContain("Needs a grant: prod-operate, prod-admin");
    expect(text(html)).not.toMatch(/ends in -|-\d+ min/);
    expect(html).toContain(">Request grant</button>");
  });

  it("offers_no_request_for_a_grant_that_is_on_its_way_waits_for_its_approver_or_could_not_be_read", async () => {
    const activating = await renderWithGrants([row()], status({ state: "activating", entitlement: "prod-admin", active_until_ms: null }));
    expect(text(activating.html)).toContain("prod-admin · Activating…");
    expect(activating.html).not.toContain("Request grant");
    const awaiting = await renderWithGrants([row()], status({ state: "approval_awaited", entitlement: "prod-admin", active_until_ms: null }));
    expect(text(awaiting.html)).toContain("prod-admin · Awaiting approval");
    expect(awaiting.html).not.toContain("Request grant");
    // The API's own sentence, and the command failing, are said instead of a missing grant.
    const refusal = "Privileged Access Manager refused the request: quota exceeded.";
    const refused = await renderWithGrants([row()], status({ state: "error", entitlement: null, active_until_ms: null, message: refusal }));
    expect(text(refused.html)).toContain(refusal);
    expect(text(refused.html)).not.toContain("Needs a grant");
    expect(refused.html).not.toContain("Request grant");
    const failed = await renderWithGrants([row()], new Error("Google did not answer."));
    expect(text(failed.html)).toContain("Google did not answer.");
    expect(text(failed.html)).not.toContain("Needs a grant");
    expect(failed.html).not.toContain("Request grant");
    // Until the first read is back the line says so.
    expect(text(render([row()]))).toContain("Checking the grant…");
  });

  it("shows_a_grant_line_only_for_a_database_that_asks_for_a_grant", async () => {
    const { client, html } = await renderWithGrants([row({}, { pam: null })]);
    expect(html).not.toContain("grant");
    expect(grantQueries(client)).toHaveLength(0);
    expect(invoke).not.toHaveBeenCalled();
  });

  it("reads_only_the_selected_databases_grant", async () => {
    const other = { id: "00000000000000a2", name: "Analytics", environment: "staging" as const };
    const { client, html } = await renderWithGrants([row(), row({}, other)]);
    expect(grantQueries(client)).toHaveLength(1);
    expect(invoke.mock.calls.map(([command, args]) => [command, args])).toEqual([
      ["databases_pam_status", { id: ORDERS.id }],
    ]);
    expect(text(html).match(/prod-operate · Active until 10:30/g)).toHaveLength(1);
  });

  it("names_each_phase_and_counts_the_connections_of_a_running_database", () => {
    const phases: [DatabasePhase, string][] = [["stopped", "Stopped"], ["starting", "Starting"], ["running", "Running"], ["stopping", "Stopping"], ["error", "Failed"]];
    for (const [phase, label] of phases) expect(text(render([row({ live: live(phase) }, { pam: null })])), phase).toContain(label);
    expect(text(render([row({ live: live("running", { connections: 1 }) }, { pam: null })]))).toContain("1 active connection");
    expect(text(render([row({ live: live("running", { connections: 0 }) }, { pam: null })]))).toContain("0 active connections");
    expect(text(render([row({ live: live("running", { connections: 3 }) }, { pam: null })]))).toContain("3 active connections");
    // A port that is not running has no connections to count.
    expect(text(render([row({ live: live("stopped") }, { pam: null })]))).not.toContain("active connection");
    expect(text(render([row({ live: live("stopping", { connections: 3 }) }, { pam: null })]))).not.toContain("active connection");
  });

  it("a_failed_database_says_why_under_failed_and_can_be_started_again", () => {
    const sentence = "Port 6543 is already in use on this computer.";
    const html = render([row({ live: live("error", { error: sentence }) }, { pam: null })]);
    expect(text(html)).toMatch(/Failed\s+127\.0\.0\.1:6543\s+Port 6543 is already in use on this computer\./);
    expect(html).toContain(">Retry</button>");
    expect(buttonTag(html, "Retry")).not.toContain(DISABLED);
    // It stays editable and deletable: nothing runs.
    expect(iconButton(html, "Edit Orders")).not.toContain(DISABLED);
    expect(iconButton(html, "Delete Orders")).not.toContain(DISABLED);
    // The sentence is shown with its invisible characters as codes.
    expect(text(render([row({ live: live("error", { error: "Port 6543\u202e is in use." }) }, { pam: null })]))).toContain("Port 6543⟨U+202E⟩ is in use.");
  });

  it("a_removed_row_shows_its_name_and_a_stop_button_only", async () => {
    const gone = row({ live: live("running", { connections: 2 }), removed: true, blocked: true, synced: false });
    const { client, html } = await renderWithGrants([gone]);
    const shown = text(html);
    expect(shown).toContain("Orders");
    expect(shown).toContain("Deleted on another device. Stop this running database to remove it here.");
    expect(html).toContain(">Stop</button>");
    expect(buttonTag(html, "Stop")).not.toContain(DISABLED);
    // Nothing else can be done with it, and nothing is asked of Google for a record that is gone.
    expect(html).not.toMatch(/>(Start|Retry|Request grant)<\/button>/);
    expect(html).not.toContain('aria-label="Edit Orders"');
    expect(html).not.toContain('aria-label="Delete Orders"');
    expect(shown).not.toContain("PROD");
    expect(shown).not.toContain("PostgreSQL");
    expect(shown).not.toContain("prod-operate");
    expect(grantQueries(client)).toHaveLength(0);
    expect(invoke).not.toHaveBeenCalled();
    // Once it is stopping the only button waits.
    expect(buttonTag(render([{ ...gone, live: live("stopping") }]), "Stop")).toContain(DISABLED);
  });

  it("marks_a_database_that_needs_a_sync_review_and_one_that_is_kept_on_this_computer", () => {
    const html = text(render([row({ blocked: true }, { pam: null }), row({ synced: false }, { id: "00000000000000a2", name: "Scratch", pam: null })]));
    expect(html).toContain("Sync review needed");
    expect(html).toContain("Synced database");
    expect(html).toContain("On this computer");
  });

  it("shows_a_names_hidden_characters_as_codes", () => {
    const html = render([row({}, { name: "Ord\u202eers", pam: null })]);
    expect(text(html)).toContain("Ord⟨U+202E⟩ers");
    expect(html).not.toContain("\u202e");
  });

  it("never_asks_for_a_port_password_or_keeps_one_in_the_cache", async () => {
    const { client } = await renderWithGrants([row()]);
    expect(invoke.mock.calls.map(([command]) => command).filter((command) => /password/.test(command))).toEqual([]);
    const cached = JSON.stringify(client.getQueryCache().getAll().map((query) => query.state.data));
    expect(cached).not.toMatch(/password/i);
  });
});

describe("the grant of the host a database is reached through", () => {
  const [WEB, JUMP] = ["00000000000000b1", "00000000000000b2"];
  const ROUTE_PAM = { entitlements: ["jump-access"], location: "global", duration_secs: 1800, justification: null };
  const none = status({ state: "none", entitlement: null, active_until_ms: null });
  const host = (id: string, alias: string, jump: string[] = []) => hostView({ id, payload: hostPayload({ alias, jump }) });
  /** The library with the host `web-1`, whose route asks for a grant. */
  const library = (patch: Partial<RecordOverview> = {}) => recordOverview({ hosts: [host(WEB, "web-1")], transports: [hostTransport({ pam: ROUTE_PAM }, WEB)], ...patch });
  /** Orders over its private address through `web-1`; with a grant check of its own unless `pam` is cleared. */
  const through = (database: Partial<SavedDatabase> = {}) => row({}, { network: "private", via_host: WEB, ...database });
  /** The grant lines of the page: the classes of each and the words it says. */
  const grantLines = (html: string) =>
    [...html.matchAll(/<span class="(mt-1 flex[^"]*)"[^>]*><svg[\s\S]*?<\/svg><span class="truncate"[^>]*>([^<]*)<\/span>/g)].map(([, classes, words]) => ({ classes: new Set(classes.split(/\s+/)), words }));

  /**
   * The panel once the grants are answered, a route host's too: `hostGrant` answers the grant of the host's first hop, `databaseGrant`
   * the database's own. A server render never reads them, so this draws the panel once, which makes the queries its rows hold, runs
   * those through the real fetcher against the mocked commands, and draws it again with what they found.
   */
  async function renderThroughHost(rows: DatabaseView[], overview: RecordOverview, hostGrant: PamStatusView | Error, databaseGrant: PamStatusView | Error = status({})) {
    invoke.mockImplementation(async (command: string) => {
      const answer = command === "databases_pam_status" ? databaseGrant : command === "transports_pam_status" ? hostGrant : new Error(`unexpected command ${command}`);
      if (answer instanceof Error) throw answer;
      return answer;
    });
    const client = new QueryClient({ defaultOptions: { queries: { retryOnMount: false } } });
    client.setQueryData(databasesKey, rows);
    const draw = () => renderToStaticMarkup(<QueryClientProvider client={client}><DatabasesPanel overview={overview} createIapHost={vi.fn()} initialDetailsId={opened(client)} /></QueryClientProvider>);
    draw();
    await Promise.all(client.getQueryCache().findAll({ queryKey: ["gcp", "pam-status"] }).map((query) => query.fetch().catch(() => undefined)));
    return { client, html: draw() };
  }

  it("shows_the_hosts_grant_beside_the_databases_own_with_a_request_of_its_own", async () => {
    const { html } = await renderThroughHost([through()], library(), none);
    // The database's own line is as it was; the host's comes second, led by the host's alias, in the warning color.
    const [own, route, ...more] = grantLines(html);
    expect(more).toEqual([]);
    expect(own.words).toBe("prod-operate · Active until 10:30");
    expect(own.classes.has("text-primary")).toBe(true);
    expect(route.words).toBe("web-1: Needs a grant: jump-access");
    expect(route.classes.has("text-warning")).toBe(true);
    // The host's button is named for the host; the database's own grant is held, so that line offers none.
    expect(iconButton(html, "Request grant for web-1")).not.toContain(DISABLED);
    expect(html.match(/>Request grant<\/button>/g)).toHaveLength(1);
    // The grant is read for the host, once, and the database's own is read as before.
    expect(invoke.mock.calls.map(([command, args]) => [command, args])).toEqual([
      ["databases_pam_status", { id: ORDERS.id }],
      ["transports_pam_status", { hostId: WEB }],
    ]);
  });

  it("shows_the_hosts_grant_alone_for_a_database_without_a_grant_check", async () => {
    const { html } = await renderThroughHost([through({ pam: null })], library(), none);
    expect(grantLines(html).map((line) => line.words)).toEqual(["web-1: Needs a grant: jump-access"]);
    expect(invoke.mock.calls.map(([command]) => command)).toEqual(["transports_pam_status"]);
  });

  it("each_line_offers_its_own_request", async () => {
    const { html } = await renderThroughHost([through()], library(), none, none);
    expect(grantLines(html).map((line) => line.words)).toEqual(["Needs a grant: prod-operate, prod-admin", "web-1: Needs a grant: jump-access"]);
    expect(iconButton(html, "Request grant for Orders")).not.toContain(DISABLED);
    expect(iconButton(html, "Request grant for web-1")).not.toContain(DISABLED);
  });

  it("a_database_on_its_public_address_shows_no_host_line", async () => {
    const { client, html } = await renderThroughHost([row()], library(), none);
    expect(grantLines(html).map((line) => line.words)).toEqual(["prod-operate · Active until 10:30"]);
    expect(text(html)).not.toContain("web-1");
    expect(client.getQueryCache().findAll({ queryKey: ["gcp", "pam-status", WEB] })).toHaveLength(0);
    expect(invoke.mock.calls.map(([command]) => command)).toEqual(["databases_pam_status"]);
  });

  it("reads_the_grant_of_the_hosts_first_hop_and_names_the_host_the_database_goes_through", async () => {
    const behind = library({ hosts: [host(WEB, "web-1", [JUMP]), host(JUMP, "jump-1")], transports: [hostTransport({ pam: ROUTE_PAM }, JUMP)] });
    const { html } = await renderThroughHost([through({ pam: null })], behind, none);
    expect(grantLines(html).map((line) => line.words)).toEqual(["web-1: Needs a grant: jump-access"]);
    expect(iconButton(html, "Request grant for web-1")).not.toContain(DISABLED);
    expect(invoke.mock.calls).toEqual([["transports_pam_status", { hostId: JUMP }]]);
  });

  it("shows_no_host_line_for_a_host_whose_first_hop_asks_for_no_grant_or_that_is_not_in_the_library", async () => {
    const without = { transports: [hostTransport({ pam: null }, WEB)] };
    for (const overview of [library(without), library({ transports: [] }), library({ hosts: [] }), library({ hosts: [host(WEB, "web-1", [WEB])] })]) {
      invoke.mockReset();
      const { html } = await renderThroughHost([through({ pam: null })], overview, none);
      expect(grantLines(html)).toEqual([]);
      // The route may name the host; no line is led by it.
      expect(text(html)).not.toContain("web-1:");
      expect(invoke).not.toHaveBeenCalled();
    }
  });

  it("reads_as_the_databases_own_line_does", async () => {
    const lineFor = async (answer: PamStatusView | Error) => {
      const { html } = await renderThroughHost([through({ pam: null })], library(), answer);
      return { html, line: grantLines(html)[0] };
    };
    // Held with time to spare: the primary color and no request.
    const held = await lineFor(status({ entitlement: "jump-access", active_until_ms: AT + 30 * MINUTE }));
    expect(held.line.words).toBe("web-1: jump-access · Active until 10:30");
    expect(held.line.classes.has("text-primary")).toBe(true);
    expect(held.html).not.toContain("Request grant");
    // Ending within five minutes: the warning color, the minutes, the note, and no request.
    const ending = await lineFor(status({ entitlement: "jump-access", active_until_ms: AT + 4 * MINUTE }));
    expect(ending.line.words).toBe("web-1: Grant ends in 4 min");
    expect(ending.line.classes.has("text-warning")).toBe(true);
    expect(text(ending.html)).toContain("You can request a new grant when this one ends.");
    expect(ending.html).not.toContain("Request grant");
    // On its way, waiting for its approver, or could not be read: no request.
    expect((await lineFor(status({ state: "activating", entitlement: "jump-access", active_until_ms: null }))).line.words).toBe("web-1: jump-access · Activating…");
    const awaiting = await lineFor(status({ state: "approval_awaited", entitlement: "jump-access", active_until_ms: null }));
    expect(awaiting.line.words).toBe("web-1: jump-access · Awaiting approval");
    expect(awaiting.html).not.toContain("Request grant");
    const refusal = "Privileged Access Manager refused the request: quota exceeded.";
    const refused = await lineFor(status({ state: "error", entitlement: null, active_until_ms: null, message: refusal }));
    expect(refused.line.words).toBe(`web-1: ${refusal}`);
    expect(refused.html).not.toContain("Request grant");
    const failed = await lineFor(new Error("Google did not answer."));
    expect(failed.line.words).toBe("web-1: Google did not answer.");
    expect(failed.html).not.toContain("Request grant");
  });

  it("says_the_grant_is_being_checked_until_it_is_read", () => {
    const html = render([through({ pam: null })], library());
    expect(grantLines(html).map((line) => line.words)).toEqual(["web-1: Checking the grant…"]);
    expect(html).not.toContain("Request grant");
  });

  it("holds_the_host_button_back_while_a_change_is_under_way_and_shows_hidden_characters_as_codes", () => {
    // The grant was read already, so that a server render draws it.
    const client = new QueryClient();
    client.setQueryData(pamStatusQuery(WEB).queryKey, none);
    const drawn = (busy: boolean) => renderToStaticMarkup(<QueryClientProvider client={client}>
      <RouteGrant hostId={WEB} alias={"web\u202e-1"} pam={ROUTE_PAM} busy={busy} request={vi.fn()} />
    </QueryClientProvider>);
    // The code's plus sign is escaped: the label is matched as a pattern.
    const button = (busy: boolean) => iconButton(drawn(busy), "Request grant for web⟨U\\+202E⟩-1");
    expect(text(drawn(false))).toContain("web⟨U+202E⟩-1: Needs a grant: jump-access");
    expect(button(false)).not.toContain(DISABLED);
    expect(button(true)).toContain(DISABLED);
    expect(drawn(false)).not.toContain("\u202e");
  });

  it("a_row_that_is_only_listed_to_be_stopped_shows_no_host_line", async () => {
    const gone = row({ live: live("running"), removed: true, blocked: true, synced: false }, { network: "private", via_host: WEB });
    const { html } = await renderThroughHost([gone], library(), none);
    expect(grantLines(html)).toEqual([]);
    expect(invoke).not.toHaveBeenCalled();
  });

  it("its_button_asks_for_the_route_grant_of_the_database_and_reads_the_hosts_grant_again", async () => {
    invoke.mockResolvedValue(undefined);
    const client = new QueryClient();
    client.setQueryData(databasesKey, [through()]);
    const tree = renderHook(client, () => DatabasesPanel({ overview: library(), createIapHost: vi.fn(), initialDetailsId: opened(client) }));
    const props = elementsOf(tree, RouteGrant)[0].props as unknown as { hostId: string; alias: string; request: () => void };
    expect(props).toMatchObject({ hostId: WEB, alias: "web-1" });
    const invalidated = vi.spyOn(client, "invalidateQueries");
    props.request();
    // It asks for the host's grant, not the database's own.
    expect(invoke.mock.calls).toEqual([["databases_request_route_grant", { id: ORDERS.id }]]);
    await vi.waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: ["gcp", "pam-status", WEB] }));
    expect(invoke.mock.calls.map(([command]) => command)).not.toContain("databases_request_grant");
  });

  it("a_request_the_backend_refuses_is_said_on_the_page_and_the_hosts_grant_is_read_again", async () => {
    const sentence = "Could not connect through web-1: Connection refused.";
    invoke.mockRejectedValue(sentence);
    const client = new QueryClient();
    client.setQueryData(databasesKey, [through()]);
    const tree = renderHook(client, () => DatabasesPanel({ overview: library(), createIapHost: vi.fn(), initialDetailsId: opened(client) }));
    const props = elementsOf(tree, RouteGrant)[0].props as unknown as { request: () => void };
    const invalidated = vi.spyOn(client, "invalidateQueries");
    props.request();
    await vi.waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: ["gcp", "pam-status", WEB] }));
    expect(invalidated).toHaveBeenCalledWith({ queryKey: databasesKey, refetchType: "all" });
  });
});

describe("the route of a database on its row", () => {
  const [WEB, GONE] = ["00000000000000b1", "00000000000000b9"];
  /** The library with the host web-1, which has an IAP route of its own. */
  const library = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })], transports: [hostTransport({}, WEB)] });
  /** Orders over its private address through `via`, with no grant check of its own. */
  const through = (patch: Partial<DatabaseView> = {}, via = WEB) => row(patch, { network: "private", via_host: via, pam: null });
  const starting = (step: DatabaseStep | null): Partial<DatabaseView> => ({ live: live("starting", { step }) });
  const STEPS = /Requesting grant…|Connecting through|Getting the Cloud SQL certificate…/;

  it("names_the_host_after_where_the_database_is", () => {
    expect(text(render([through()], library))).toContain("PostgreSQL · acme-prod-123456 · asia-east1 · orders-pg · via web-1");
    // A database on its public IP names none.
    const shown = text(render([row({}, { pam: null })], library));
    expect(shown).toContain("PostgreSQL · acme-prod-123456 · asia-east1 · orders-pg");
    expect(shown).not.toContain("· via");
  });

  it("says_the_step_its_start_is_at_while_it_starts", () => {
    const note = (patch: Partial<DatabaseView>) => text(render([through(patch)], library));
    expect(note(starting("connect"))).toContain("Connecting through web-1…");
    expect(note(starting("grant"))).toContain("Requesting grant…");
    expect(note(starting("certificate"))).toContain("Getting the Cloud SQL certificate…");
    // A database on its public IP says its steps too.
    expect(text(render([row(starting("certificate"), { pam: null })], library))).toContain("Getting the Cloud SQL certificate…");
    // A start that has not reached a step says nothing of one; a running database counts its connections; a failed one says why.
    expect(note(starting(null))).not.toMatch(STEPS);
    expect(note({ live: live("running", { connections: 2 }) })).toContain("2 active connections");
    const failed = note({ live: live("error", { step: "connect", error: "Could not connect through web-1: Connection refused." }) });
    expect(failed).toContain("Could not connect through web-1: Connection refused.");
    expect(failed).not.toContain("Connecting through web-1…");
  });

  it("a_host_that_is_not_in_the_library_is_unavailable_in_the_warning_color", () => {
    const html = render([through({}, GONE)], library);
    const line = html.match(/<span class="([^"]*)">Host unavailable<\/span>/);
    expect(line?.[1].split(/\s+/)).toContain("text-warning");
    // The route says where the database is and names no host; a start says it connects through the host.
    expect(text(html)).toContain("PostgreSQL · acme-prod-123456 · asia-east1 · orders-pg");
    expect(text(html)).not.toContain("· via");
    expect(text(render([through(starting("connect"), GONE)], library))).toContain("Connecting through the host…");
    // A host in the library, and a database on its public IP, are not unavailable.
    expect(text(render([through()], library))).not.toContain("Host unavailable");
    expect(text(render([row({}, { pam: null })], recordOverview({ hosts: [] })))).not.toContain("Host unavailable");
    // A row that is only listed to be stopped says nothing of it.
    expect(text(render([through({ live: live("running"), removed: true, blocked: true }, GONE)], library))).not.toContain("Host unavailable");
  });

  it("shows_a_hosts_hidden_characters_as_codes", () => {
    const spoofed = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web‮-1" }) })] });
    const html = render([through(starting("connect"))], spoofed);
    expect(text(html)).toContain("· via web⟨U+202E⟩-1");
    expect(text(html)).toContain("Connecting through web⟨U+202E⟩-1…");
    expect(html).not.toContain("‮");
  });

  it("hands_each_row_the_alias_of_its_host_and_none_for_one_that_is_gone_or_public", () => {
    const client = new QueryClient();
    client.setQueryData(databasesKey, [through(), through({}, GONE), row({}, { id: "00000000000000a2", name: "Analytics", pam: null })]);
    const tree = renderHook(client, () => DatabasesPanel({ overview: library, createIapHost: vi.fn(), initialDetailsId: opened(client) }));
    expect(elementsOf(tree, DatabaseRow).map((element) => (element.props as unknown as { hostAlias: string | null }).hostAlias)).toEqual(["web-1", null, null]);
  });

  it("the_details_show_the_way_to_the_instance_and_a_jdbc_url_to_copy", () => {
    const details = (route: { alias: string | null; iap: boolean }) =>
      text(renderToStaticMarkup(<QueryClientProvider client={new QueryClient()}><DatabaseAccess row={through({ live: live("running", { address: "198.51.100.7:3307" }) })} route={route} /></QueryClientProvider>));
    expect(details({ alias: "web-1", iap: true })).toContain("Lunport → IAP → web-1 → 198.51.100.7:3307 → Cloud SQL (TLS, IAM)");
    expect(details({ alias: "web-1", iap: true })).toContain("Copy JDBC URL");
    expect(details({ alias: "web-1", iap: false })).toContain("Lunport → web-1 → 198.51.100.7:3307 → Cloud SQL (TLS, IAM)");
  });
});

describe("the marker of a prod row whose writes are on", () => {
  /** A running prod database, offered on a port, whose writes lock again `left` milliseconds after 10:00. */
  const writable = (left: number, patch: Partial<DatabaseView> = {}, database: Partial<SavedDatabase> = {}) => row({ live: live("running", { writable_until_ms: AT + left }), ...patch }, { pam: null, ...database });
  /** The marker of the first row that has one: the classes of the element that says Writes on, and its words. */
  const marker = (html: string) => {
    const found = html.match(/<span class="([^"]*)">(?:<svg[\s\S]*?<\/svg>)?(Writes on · \d\d:\d\d)<\/span>/);
    return found ? { classes: new Set(found[1].split(/\s+/)), words: found[2] } : null;
  };

  it("a_prod_row_whose_writes_are_on_shows_the_time_left_in_the_destructive_style", () => {
    const html = render([writable(14 * MINUTE + 59 * SECOND)]);
    // The danger state remains on the row when its details are visible beside it.
    expect(marker(html)?.words).toBe("Writes on · 14:59");
    expect(marker(html)?.classes.has("text-destructive")).toBe(true);
    expect(marker(html)?.classes.has("bg-destructive/10")).toBe(true);
    // In the dark theme as the destructive badge is, and with digits of one width, so that the countdown does not shift as it moves.
    expect(marker(html)?.classes.has("dark:bg-destructive/20")).toBe(true);
    expect(marker(html)?.classes.has("tabular-nums")).toBe(true);
    expect(html).toMatch(/lucide-lock-open/);
  });

  it("a_locked_row_or_one_that_is_not_prod_shows_no_marker", () => {
    // Locked: no window, and a window that has ended by the clock is none, though the list may still hold it for a moment.
    expect(text(render([row({ live: live("running") }, { pam: null })]))).not.toContain("Writes on");
    expect(text(render([writable(0)]))).not.toContain("Writes on");
    expect(text(render([writable(-SECOND)]))).not.toContain("Writes on");
    // Only prod is locked, so only prod has a window, whatever the list says of another.
    for (const environment of ["dev", "staging"] as const) expect(text(render([writable(MINUTE, {}, { environment })])), environment).not.toContain("Writes on");
    // A database that does not run holds no window.
    expect(text(render([row({ live: live("stopped") }, { pam: null })]))).not.toContain("Writes on");
    expect(render([row({ live: live("running") }, { pam: null })])).not.toMatch(/lucide-lock-open/);
  });

  it("marks_each_row_by_its_own_window", () => {
    const html = render([
      writable(5 * MINUTE, {}, { id: "00000000000000a1", name: "Orders" }),
      row({ live: live("running") }, { id: "00000000000000a2", name: "Billing", pam: null }),
      writable(30 * SECOND, {}, { id: "00000000000000a3", name: "Reports" }),
    ]);
    expect(html.split("<aside")[0].match(/Writes on · \d\d:\d\d/g)).toEqual(["Writes on · 05:00", "Writes on · 00:30"]);
  });

  it("a_row_that_runs_although_its_record_is_gone_still_says_that_writes_are_on", () => {
    // It is listed only to be stopped, and stopping it is what ends the window.
    const html = render([writable(10 * MINUTE, { removed: true, blocked: true, synced: false })]);
    expect(marker(html)?.words).toBe("Writes on · 10:00");
    expect(html).toContain(">Stop</button>");
  });

  it("counts_down_from_the_time_at_its_own_render_not_the_one_kept_in_state", () => {
    // The clock keeps its time in state, a second behind; the end of a window that was just unlocked is fresh. Worked out from the two,
    // fifteen minutes would read 15:01 until the next tick.
    vi.mocked(Date.now).mockReturnValue(AT + 900);
    vi.mocked(useNow).mockReturnValue(AT);
    const html = render([row({ live: live("running", { writable_until_ms: AT + 900 + 15 * MINUTE }) }, { pam: null })]);
    expect(marker(html)?.words).toBe("Writes on · 15:00");
    expect(html).not.toContain("15:01");
    expect(vi.mocked(useNow)).toHaveBeenCalledWith(1000);
  });

  it("holds_no_clock_for_a_row_without_a_window", () => {
    // Only a row whose window is open counts down; this checks rows without the selected detail card's own clock.
    const drawRow = (view: DatabaseView) => renderToStaticMarkup(<table><tbody>{DatabaseRow({ row: view, hostAlias: null, busy: false, toggle: vi.fn() })}</tbody></table>);
    drawRow(row({ live: live("running") }, { pam: null }));
    drawRow(writable(MINUTE, {}, { id: "00000000000000a2", name: "Reports", environment: "dev" }));
    expect(vi.mocked(useNow)).not.toHaveBeenCalled();
    drawRow(writable(MINUTE));
    expect(vi.mocked(useNow)).toHaveBeenCalledTimes(1);
  });
});

describe("a database another device changed while it runs here", () => {
  const CHANGED = "The database changed on another device. Stop and start it again to apply it.";

  it("says_that_starting_it_again_applies_the_change", () => {
    const html = render([row({ live: live("running", { connections: 1 }), changed: true }, { pam: null })]);
    expect(text(html)).toContain(CHANGED);
    expect(html).toContain(">Stop</button>");
    // One that runs as it is saved, and one that does not run, say nothing of it.
    expect(text(render([row({ live: live("running") }, { pam: null })]))).not.toContain(CHANGED);
    expect(text(render([row({}, { pam: null })]))).not.toContain(CHANGED);
  });

  it("is_badged_and_marked_by_the_environment_its_port_locks_by", () => {
    // Saved as dev elsewhere while its port runs as prod: still PROD, with its writes on marked, until it is started again.
    const html = render([row({ live: live("running", { writable_until_ms: AT + MINUTE }), changed: true, environment: "prod" }, { environment: "dev", pam: null })]);
    expect(text(html)).toMatch(/Orders\s+PROD/);
    expect(text(html)).not.toContain("DEV");
    expect(text(html)).toContain("Writes on · 01:00");
    // Saved as prod elsewhere while its port runs as dev: PROD at once.
    const promoted = render([row({ live: live("running"), changed: true, environment: "prod" }, { environment: "prod", pam: null })]);
    expect(text(promoted)).toMatch(/Orders\s+PROD/);
    // A port that does not lock as prod has no window to mark, whatever the record says.
    expect(text(render([row({ live: live("running", { writable_until_ms: AT + MINUTE }), environment: "dev" }, { pam: null })]))).not.toContain("Writes on");
  });
});

describe("stopping a database", () => {
  /** The panel over `rows` as a server render leaves it: its element tree, whose rows' callbacks a test can press. */
  const panel = (rows: DatabaseView[]) => {
    const client = new QueryClient();
    client.setQueryData(databasesKey, rows);
    return renderHook(client, () => DatabasesPanel({ overview: recordOverview(), createIapHost: vi.fn(), initialDetailsId: opened(client) }));
  };
  const toggleOf = (tree: ReactNode) => (elementsOf(tree, DatabaseRow)[0].props as unknown as { toggle: () => void }).toggle;

  it("stops_at_once_when_no_connection_is_open", () => {
    invoke.mockResolvedValue(undefined);
    toggleOf(panel([row({ live: live("running", { connections: 0 }) }, { pam: null })]))();
    expect(invoke.mock.calls).toEqual([["databases_stop", { id: ORDERS.id }]]);
  });

  it("asks_first_when_connections_are_open_and_stops_only_once_confirmed", () => {
    invoke.mockResolvedValue(undefined);
    const tree = panel([row({ live: live("running", { connections: 2 }) }, { pam: null })]);
    toggleOf(tree)();
    expect(invoke).not.toHaveBeenCalled();
    // The question is on the page, closed until Stop opens it.
    const asking = elementsOf(tree, StopDatabaseDialog);
    expect(asking).toHaveLength(1);
    expect((asking[0].props as unknown as { row: DatabaseView | null }).row).toBeNull();
  });

  it("the_question_names_the_database_and_how_many_connections_close", () => {
    const [cancel, stop] = [vi.fn(), vi.fn()];
    const running = row({ live: live("running", { connections: 2 }) }, { pam: null });
    const dialog = StopDatabaseDialog({ row: running, busy: false, onCancel: cancel, onStop: stop });
    expect((dialog.props as unknown as { open: boolean }).open).toBe(true);
    expect(textIn(dialog)).toContain("Stop Orders?");
    expect(textIn(dialog)).toContain("2 active connections will close.");
    expect(textIn(StopDatabaseDialog({ row: row({ live: live("running", { connections: 1 }) }), busy: false, onCancel: cancel, onStop: stop }))).toContain("1 active connection will close.");
    // A name's hidden characters show as codes.
    expect(textIn(StopDatabaseDialog({ row: row({ live: live("running", { connections: 1 }) }, { name: "Ord\u202eers" }), busy: false, onCancel: cancel, onStop: stop }))).toContain("Stop Ord⟨U+202E⟩ers?");
    // Stop database stops the database it asked about; Cancel stops nothing.
    buttonsIn(dialog).find((button) => textIn(button) === "Stop database")!.props.onClick!();
    expect(stop).toHaveBeenCalledExactlyOnceWith(running);
    (dialog.props as unknown as { onOpenChange: (open: boolean) => void }).onOpenChange(false);
    expect(cancel).toHaveBeenCalledTimes(1);
    // While a change is under way it stays, and its buttons are held.
    const held = StopDatabaseDialog({ row: running, busy: true, onCancel: cancel, onStop: stop });
    (held.props as unknown as { onOpenChange: (open: boolean) => void }).onOpenChange(false);
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(buttonsIn(held).find((button) => textIn(button) === "Stop database")!.props.disabled).toBe(true);
    // Closed, it asks nothing.
    expect((StopDatabaseDialog({ row: null, busy: false, onCancel: cancel, onStop: stop }).props as unknown as { open: boolean }).open).toBe(false);
  });
});

describe("the connection details in the details pane", () => {
  const noDetails = { pam: null };
  const shared = (name: string, id: string, patch: Partial<DatabaseView> = {}, database: Partial<SavedDatabase> = {}) => row(patch, { id, name, ...noDetails, ...database });

  it("shows the chosen database's details and lets the person close them", () => {
    const html = render([row({}, noDetails)]);
    const name = buttonTag(html, "Orders");
    expect(name).toContain('aria-pressed="true"');
    expect(name).not.toContain(DISABLED);
    expect(html).toContain('aria-label="Database details"');
    expect(text(html)).toMatch(/Copy URL.*Copy password.*Rotate password/);
    // The pane has one Close of its own; the details hold none.
    expect(iconButton(html, "Close details")).not.toContain(DISABLED);
    expect(html).not.toContain("Close database details");
    expect(invoke).not.toHaveBeenCalled();
  });

  it("the_row_name_controls_the_selected_panel", () => {
    const name = (open: boolean) => buttonTag(renderToStaticMarkup(<table><tbody>{DatabaseRow({ row: row({}, noDetails), hostAlias: null, busy: false, toggle: vi.fn(), details: { open, select: vi.fn() } })}</tbody></table>), "Orders");
    // Closed or open, it names the entire selected panel with that id.
    for (const open of [false, true]) expect(name(open), String(open)).toContain('aria-controls="database-details-00000000000000a1-panel"');
    const client = new QueryClient();
    const card = renderToStaticMarkup(<QueryClientProvider client={client}><DatabaseAccess row={row({ live: live("running") }, noDetails)} route={PUBLIC_ROUTE} /></QueryClientProvider>);
    expect(render([row({}, noDetails)])).toContain(`id="${name(true).match(/aria-controls="([^"]*)"/)?.[1]}"`);
    // The card is labelled for what it holds.
    expect(card).toContain('aria-label="Local connection to Orders"');
    // Each database's name controls its own details.
    expect(buttonTag(render([row({}, { id: "00000000000000a2", name: "Analytics", pam: null })]), "Analytics")).toContain('aria-controls="database-details-00000000000000a2-panel"');
  });

  it("the_row_follows_whether_its_details_are_open_and_a_click_anywhere_on_it_opens_them", () => {
    const [toggle, select] = [vi.fn(), vi.fn()];
    const drawn = (open: boolean) => DatabaseRow({ row: row({}, noDetails), hostAlias: null, busy: false, toggle, details: { open, select } });
    const html = (open: boolean) => renderToStaticMarkup(<table><tbody>{drawn(open)}</tbody></table>);
    expect(buttonTag(html(false), "Orders")).toContain('aria-pressed="false"');
    expect(buttonTag(html(true), "Orders")).toContain('aria-pressed="true"');
    // The row shows that it can be chosen, and the open one is marked as the selected key's row is.
    expect(html(false)).toMatch(/<tr class="[^"]*\bis-selectable\b[^"]*" data-selected="false"/);
    expect(html(true)).toMatch(/<tr class="[^"]*" data-selected="true"/);
    // The row and its name open the details: no button of its own does, and nothing says the row unfolds.
    expect(html(true)).not.toContain("Connection details for");
    expect(html(true)).not.toContain('aria-expanded="');
    buttonsIn(drawn(false)).find((button) => textIn(button) === "Orders")!.props.onClick!();
    expect(select).toHaveBeenCalledTimes(1);
    const tr = drawn(false).props as unknown as { onClick: (event: unknown) => void };
    tr.onClick(clickOn(null));
    expect(select).toHaveBeenCalledTimes(2);
    // A click on one of the row's own buttons is that button's alone.
    tr.onClick(clickOn("button"));
    expect(select).toHaveBeenCalledTimes(2);
    // It starts, stops and asks for no grant.
    expect(toggle).not.toHaveBeenCalled();
  });

  it("a_double_click_on_a_row_opens_the_database_but_not_among_its_buttons", () => {
    const [select, open] = [vi.fn(), vi.fn()];
    const tr = ServerDatabaseRow({ row: row({}, noDetails), hostAlias: null, details: { open: false, select }, openConsole: open }).props as unknown as { onDoubleClick: (event: unknown) => void };
    tr.onDoubleClick(clickOn(null));
    // The name is part of the row for a double click, as a host's card is.
    tr.onDoubleClick(clickOn("button"));
    expect(open).toHaveBeenCalledTimes(2);
    tr.onDoubleClick(clickOn("[data-row-actions]"));
    expect(open).toHaveBeenCalledTimes(2);
    // A kind Lunport cannot open has nothing to open, and a row without something to run does nothing.
    expect((UnsupportedDatabaseRow({ row: row({}, noDetails), details: { open: false, select } }).props as { onDoubleClick?: unknown }).onDoubleClick).toBeUndefined();
    expect(() => { onRow()(clickOn(null) as never); onRowTwice()(clickOn(null) as never); }).not.toThrow();
  });

  it("a_row_given_no_details_cannot_be_chosen", () => {
    const html = renderToStaticMarkup(<table><tbody>{DatabaseRow({ row: row({}, noDetails), hostAlias: null, busy: false, toggle: vi.fn() })}</tbody></table>);
    expect(html.match(/<tr class="([^"]*)"/)?.[1].split(/\s+/)).not.toContain("is-selectable");
    expect(html).toContain('data-selected="false"');
  });

  it("every_saved_database_can_be_inspected_even_without_a_local_port", () => {
    const html = render([
      shared("Orders", "00000000000000a1"),
      shared("Scratch", "00000000000000a2", {}, { local_port: null }),
      shared("Old", "00000000000000a3", { live: live("running"), removed: true, blocked: true }),
      // Another device cleared its port while this one's went on running: the port that runs has details.
      shared("Moved", "00000000000000a4", { live: live("running") }, { local_port: null }),
    ]);
    for (const name of ["Orders", "Scratch", "Moved"]) expect(buttonTag(html, name), name).toContain("aria-pressed=");
    expect(() => buttonTag(html, "Old")).toThrow("no Old button");
  });

  it("names_each_row_by_its_database_with_hidden_characters_as_codes", () => {
    const html = render([shared("Ord\u202eers", "00000000000000a1"), shared("Analytics", "00000000000000a2")]);
    expect(html).toContain(">Ord⟨U+202E⟩ers</button>");
    expect(html).toContain('aria-label="Open Ord⟨U+202E⟩ers"');
    expect(html).toContain(">Analytics</button>");
    expect(html).not.toContain("\u202e");
  });

  describe("and the database user they name", () => {
    const accounts = (active: string | null): GcloudAccountsView => ({ config_found: true, active, accounts: [] });
    /** The details of `database` as a server render draws them, with gcloud's accounts as they were read (none: not read). */
    function details(database: Partial<SavedDatabase>, read?: GcloudAccountsView) {
      const client = new QueryClient();
      if (read) client.setQueryData(gcloudAccountsKey, read);
      return text(renderToStaticMarkup(<QueryClientProvider client={client}><DatabaseAccess row={row({ live: live("running") }, { pam: null, ...database })} route={PUBLIC_ROUTE} /></QueryClientProvider>));
    }

    it("is_the_databases_account_else_the_one_gcloud_is_signed_in_as", () => {
      expect(details({ account: "frank@example.com" }, accounts("ops@example.com"))).toContain("postgresql://frank%40example.com@127.0.0.1:6543/postgres");
      expect(details({ account: null }, accounts("ops@example.com"))).toContain("postgresql://ops%40example.com@127.0.0.1:6543/postgres");
    });

    it("drops_the_service_account_suffix_as_the_backend_does", () => {
      const account = "orders-sa@acme-prod-123456.iam.gserviceaccount.com";
      expect(details({ account })).toContain("postgresql://orders-sa%40acme-prod-123456.iam@127.0.0.1:6543/postgres");
      expect(details({ account: null }, accounts(account))).toContain("postgresql://orders-sa%40acme-prod-123456.iam@127.0.0.1:6543/postgres");
    });

    it("is_a_placeholder_while_no_account_is_known_and_the_address_still_shows", () => {
      expect(details({ account: null })).toContain("postgresql://your-google-account@127.0.0.1:6543/postgres");
      expect(details({ account: null }, accounts(null))).toContain("postgresql://your-google-account@127.0.0.1:6543/postgres");
      expect(details({ account: null })).toContain("Copy URL");
    });

    it("keeps_the_passwords_off_the_page_and_out_of_the_cache", () => {
      const client = new QueryClient();
      const html = renderToStaticMarkup(<QueryClientProvider client={client}><DatabaseAccess row={row({ live: live("running") }, noDetails)} route={PUBLIC_ROUTE} /></QueryClientProvider>);
      expect(invoke).not.toHaveBeenCalled();
      expect(html).not.toContain("<input");
      expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state.data))).not.toMatch(/password/i);
    });
  });
});

describe("opening the editor from the page", () => {
  it("a row name selects its details and editing lives in those details", () => {
    const [toggle, details] = [vi.fn(), vi.fn(), vi.fn()];
    const buttons = buttonsIn(DatabaseRow({ row: row({}, { pam: null }), hostAlias: null, busy: false, toggle, details: { open: false, select: details } }));
    buttons.find((button) => textIn(button) === "Orders")!.props.onClick!();
    expect(details).toHaveBeenCalledTimes(1);
    expect(toggle).not.toHaveBeenCalled();
    const html = render([row({}, { pam: null })]);
    expect(buttonTag(html, "Edit")).toContain('aria-label="Edit Orders"');
    expect(buttonTag(html, "Delete")).toContain('aria-label="Delete Orders"');
  });

  it("the name remains inspectable while changes are unavailable", () => {
    const stopped = render([row({}, { pam: null })]);
    expect(buttonTag(stopped, "Orders")).not.toContain(DISABLED);
    for (const phase of ["starting", "running", "stopping"] as const) expect(buttonTag(render([row({ live: live(phase) }, { pam: null })]), "Orders"), phase).not.toContain(DISABLED);
    expect(buttonTag(render([row({ blocked: true }, { pam: null })]), "Orders")).not.toContain(DISABLED);
    // A row that is only listed to be stopped has nothing to inspect: its name is words, not a button.
    const gone = render([row({ live: live("running"), removed: true, blocked: true })]);
    expect(() => buttonTag(gone, "Orders")).toThrow("no Orders button");
    expect(text(gone)).toContain("Orders");
    // The name keeps its tooltip and its hidden characters as codes.
    expect(render([row({}, { name: "Ord\u202eers", pam: null })])).toContain("Ord⟨U+202E⟩ers");
  });

  it("the_header_opens_the_editor_and_nothing_is_open_until_it_is_asked", () => {
    const client = new QueryClient();
    client.setQueryData(databasesKey, [row()]);
    const tree = renderHook(client, () => DatabasesPanel({ overview: recordOverview(), createIapHost: vi.fn(), initialDetailsId: opened(client) }));
    const header = elementsOf(tree, PageHeader)[0].props as unknown as { actions: ReactNode };
    expect(buttonsIn(header.actions).find((button) => textIn(button) === "New database")?.props.onClick).toBeTypeOf("function");
    expect((elementsOf(tree, Dialog)[0].props as unknown as { open: boolean }).open).toBe(false);
    expect(elementsOf(tree, DatabaseRow)).toHaveLength(1);
    expect(typeof (elementsOf(tree, DatabaseRow)[0].props as unknown as { details: { select: unknown } }).details.select).toBe("function");
  });

  it("closing_the_dialog_with_changes_asks_with_the_words_the_tunnels_page_uses", () => {
    const client = new QueryClient();
    client.setQueryData(databasesKey, [row()]);
    const tree = renderHook(client, () => DatabasesPanel({ overview: recordOverview(), createIapHost: vi.fn(), initialDetailsId: opened(client) }));
    // The delete confirmation is the other one; the dialog that asks about discarding is closed until a changed dialog is closed.
    const asking = elementsOf(tree, AlertDialog).filter((dialog) => textIn(dialog).includes("Discard database changes?"));
    expect(asking).toHaveLength(1);
    expect(elementsOf(tree, AlertDialog)).toHaveLength(2);
    expect((asking[0].props as unknown as { open: boolean }).open).toBe(false);
    expect(textIn(asking[0])).toContain("Your unsaved changes will be lost.");
    const answers = buttonsIn(asking[0]).map((button) => textIn(button));
    expect(answers).toContain("Discard");
    expect(textIn(asking[0])).toContain("Keep editing");
    // Escape, a click outside and the X all go to the same place as Cancel: the editor dialog's own close handler.
    expect(typeof (elementsOf(tree, Dialog)[0].props as unknown as { onOpenChange: unknown }).onOpenChange).toBe("function");
  });
});

describe("saving a PostgreSQL connection with its password", () => {
  const SERVER: SavedDatabase = {
    ...ORDERS, id: "", project: "", region: "", instance: "", account: null, pam: null, local_port: null, environment: "dev",
    server: { host: "db.example.com", port: 5432, user: "app", tls: "prefer" },
  };
  const SAVED_ID = "00000000000000c1";
  beforeEach(() => invoke.mockReset());

  it("keeps the password under the id the save answered, and only when one was typed", async () => {
    invoke.mockImplementation(async (command) => (command === "databases_save" ? { ...SERVER, id: SAVED_ID } : undefined));
    expect(await saveWithLogin(SERVER, null, null)).toEqual({ saved: { ...SERVER, id: SAVED_ID }, lost: null });
    expect(invoke.mock.calls.map(([command]) => command)).toEqual(["databases_save"]);
    invoke.mockClear();
    expect((await saveWithLogin(SERVER, null, { password: "s3cret-Pa55", save: true })).lost).toBeNull();
    expect(invoke.mock.calls.map(([command]) => command)).toEqual(["databases_save", "databases_set_login"]);
    expect(lastInvoke("databases_set_login")).toEqual({ id: SAVED_ID, password: "s3cret-Pa55", save: true });
    expect(JSON.stringify(lastInvoke("databases_save"))).not.toContain("s3cret-Pa55");
  });

  it("a password that could not be kept leaves the database saved and says so", async () => {
    invoke.mockImplementation(async (command) => {
      if (command === "databases_save") return { ...SERVER, id: SAVED_ID };
      throw "The keychain is locked.";
    });
    expect(await saveWithLogin(SERVER, null, { password: "s3cret-Pa55", save: false })).toEqual({
      saved: { ...SERVER, id: SAVED_ID },
      lost: "The database was saved, but its password was not: The keychain is locked.",
    });
    // A save that fails fails as it is, and keeps no password.
    invoke.mockReset();
    invoke.mockRejectedValueOnce("Enter the server's host name or address.");
    await expect(saveWithLogin(SERVER, null, { password: "s3cret-Pa55", save: true })).rejects.toBe("Enter the server's host name or address.");
    expect(invoke.mock.calls.map(([command]) => command)).toEqual(["databases_save"]);
  });
});

describe("the environment badge", () => {
  const badge = (environment: Parameters<typeof EnvironmentBadge>[0]["environment"]) => renderToStaticMarkup(<EnvironmentBadge environment={environment} />);

  it("draws_prod_solid_staging_in_a_warning_tint_and_dev_muted", () => {
    const prod = classesOf(badge("prod"));
    expect(text(badge("prod")).trim()).toBe("PROD");
    expect(prod.has("bg-destructive")).toBe(true);
    expect(prod.has("text-background")).toBe(true);
    const staging = classesOf(badge("staging"));
    expect(text(badge("staging")).trim()).toBe("STAGING");
    expect(staging.has("bg-warning/10")).toBe(true);
    expect(staging.has("text-warning")).toBe(true);
    expect(staging.has("bg-destructive")).toBe(false);
    const dev = classesOf(badge("dev"));
    expect(text(badge("dev")).trim()).toBe("DEV");
    expect(dev.has("bg-muted")).toBe(true);
    expect(dev.has("text-muted-foreground")).toBe(true);
    expect(dev.has("bg-destructive")).toBe(false);
    expect(dev.has("text-warning")).toBe(false);
  });
});

describe("opening a console from a database row", () => {
  const drawRow = (view: DatabaseView) => renderToStaticMarkup(<table><tbody>{DatabaseRow({ row: view, hostAlias: null, busy: false, toggle: vi.fn() })}</tbody></table>);
  beforeEach(() => useTerminalStore.getState().reset());
  afterEach(() => useTerminalStore.getState().reset());

  it("open_shows_on_every_row_that_is_not_removed", () => {
    for (const phase of ["stopped", "starting", "running", "stopping", "error"] as const) {
      expect(buttonTag(drawRow(row({ live: live(phase) })), "Open"), phase).not.toContain(DISABLED);
    }
    const unshared = drawRow(row({ live: live("stopped") }, { local_port: null }));
    expect(buttonTag(unshared, "Open")).toContain('aria-label="Open Orders"');
    expect(buttonTag(unshared, "Open")).not.toContain(DISABLED);
    expect(drawRow(row({ removed: true, live: live("running") }))).not.toMatch(/>Open<\/button>/);
  });

  it("the_connection_column_says_what_the_port_does_beside_its_address", () => {
    expect(text(drawRow(row({ live: live("running", { connections: 2 }) })))).toMatch(/Running\s+127\.0\.0\.1:6543\s+2 active connections\s+Synced database/);
    expect(text(drawRow(row({ synced: false })))).toMatch(/Stopped\s+127\.0\.0\.1:6543\s+On this computer/);
    // A database that offers no port has nothing running or stopped: the column says only that it is not shared.
    const unshared = text(drawRow(row({}, { local_port: null })));
    expect(unshared).toMatch(/Not shared\s+Synced database/);
    expect(unshared).not.toContain("Stopped");
    // One that still runs here although its record is gone says so where the others say that they sync.
    expect(text(drawRow(row({ removed: true, live: live("running") })))).toMatch(/Running\s+127\.0\.0\.1:6543\s+\d+ active connections?\s+Removed elsewhere/);
  });

  it("opens_a_locked_tab_in_the_row_environment_with_the_instance_and_project_as_its_address", () => {
    openDatabaseConsole(row({ environment: "dev" }));
    const { tabs, activeId } = useTerminalStore.getState();
    expect(tabs).toHaveLength(1);
    expect(tabs[0]).toMatchObject({ kind: "database", databaseId: ORDERS.id, name: "Orders", address: "orders-pg · acme-prod-123456", environment: "dev", readOnly: "locked" });
    expect(activeId).toBe(tabs[0].id);
  });

  it("shows_the_limit_error_as_a_toast", () => {
    for (let index = 0; index < 8; index += 1) openDatabaseConsole(row());
    expect(toast.error).not.toHaveBeenCalled();
    openDatabaseConsole(row());
    expect(toast.error).toHaveBeenCalledWith("Close a tab before opening another (maximum 8).");
    expect(useTerminalStore.getState().tabs).toHaveLength(8);
  });
});

describe("PostgreSQL servers and other kinds on the page", () => {
  const WEB = "00000000000000b1";
  const SERVER: SavedDatabase = {
    ...ORDERS, id: "00000000000000c1", name: "Shop", project: "", region: "", instance: "", account: null, pam: null, local_port: null,
    environment: "dev", default_database: "orders", server: { host: "db.example.com", port: 5432, user: "app", tls: "prefer" },
  };
  const THROUGH: SavedDatabase = { ...SERVER, id: "00000000000000c2", name: "Shop prod", environment: "prod", network: "private", via_host: WEB };
  const SQLITE: SavedDatabase = { ...SERVER, id: "00000000000000c3", name: "Local cache", engine: "sqlite", server: undefined, file: { path: "/data/cache.db" } };
  const MYSQL: SavedDatabase = { ...SERVER, id: "00000000000000c4", name: "Legacy shop", engine: "mysql", server: { ...SERVER.server!, port: 3306 } };
  const library = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })] });
  const ai = (allowed: string[]): McpStatus => ({
    enabled: true, bridge_active: true, approval_mode: "auto_log", max_transfer_mib: 1024,
    noninteractive_credentials_supported: false, noninteractive_credentials_notice: "", audit_error: null,
    allowed_hosts: [], allowed_groups: [], allowed_databases: allowed, pending: [], recent: [], executable: "lunport", last_client_at_ms: null,
  });
  const drawRow = (view: DatabaseView, overview = library) => render([view], overview).split("<aside")[0];
  beforeEach(() => useTerminalStore.getState().reset());
  afterEach(() => useTerminalStore.getState().reset());

  it("the line beside the search is the same whatever kinds the list holds", () => {
    const synced = recordOverview({ hosts: library.hosts, account: { chain_id: "c".repeat(32), device_name: "laptop" } });
    const line = "Databases sync · Local ports start separately on each device";
    expect(text(render([row({}, SERVER), row({}, { pam: null })], synced))).toContain(line);
    expect(text(render([row({}, SERVER)], synced))).toContain(line);
    expect(text(render([row({}, { pam: null })], synced))).toContain(line);
    // It promises nothing of passwords: a PostgreSQL connection's details say whether its password syncs, and a port's never does.
    expect(text(render([row({}, SERVER)], synced)).split("Database details")[0]).not.toMatch(/passwords? sync|Passwords stay/i);
    // Without an account nothing syncs, whatever the list holds.
    expect(text(render([row({}, SERVER)], library))).toContain("Databases sync when you connect an account");
  });

  it("says nothing of earlier connections until the import reports that some wait", () => {
    const client = new QueryClient();
    client.setQueryData(databasesKey, [row({}, SERVER)]);
    const draw = () => renderToStaticMarkup(<QueryClientProvider client={client}><DatabasesPanel overview={library} createIapHost={vi.fn()} initialDetailsId={opened(client)} /></QueryClientProvider>);
    expect(draw()).not.toContain('role="status"');
    for (const status of ["waiting_for_sync", "left"] as const) {
      client.setQueryData(earlierConnectionsQuery.queryKey, status);
      const notice = draw().match(/<p role="status"[^>]*>([^<]*)<\/p>/)?.[1];
      expect(notice, status).toBe(earlierConnectionsNotice(status));
    }
    client.setQueryData(earlierConnectionsQuery.queryKey, "none");
    expect(draw()).not.toContain('role="status"');
  });

  it("sidebar says Databases", () => {
    const html = renderToStaticMarkup(<LibraryNavigation collapsed={false} overview={recordOverview()} panel="databases" navigate={vi.fn()} changeFilter={vi.fn()} />);
    expect(html).toContain('aria-label="Databases"');
    expect(html).not.toContain("Cloud SQL");
    const page = text(render([row({}, { pam: null })]));
    expect(page).toContain("Databases 1");
    expect(page).toContain("Databases you open in Lunport's console, and Cloud SQL connections Lunport signs in to for your other apps.");
  });

  it("a server row has no Start", () => {
    const html = drawRow(row({}, SERVER));
    expect(html).not.toMatch(/>(Start|Stop|Retry)<\/button>/);
    expect(buttonTag(html, "Open")).toContain('aria-label="Open Shop"');
    expect(html).not.toContain("Connection details for");
    // No local port and no status: nothing runs for it.
    expect(text(html)).not.toMatch(/Stopped|Not shared|127\.0\.0\.1/);
  });

  it("a server row shows its address and kind", () => {
    const direct = text(drawRow(row({}, SERVER)));
    expect(direct).toMatch(/Shop\s+DEV\s+PostgreSQL/);
    expect(direct).toContain("app@db.example.com:5432 · orders");
    expect(direct).not.toContain("via");
    // Its Connection column says how it is encrypted and whether it syncs, in place of a port it has not got.
    expect(direct).toMatch(/Encryption: Prefer\s+Synced database/);
    expect(direct).not.toContain("—");
    expect(text(drawRow(row({ synced: false }, { ...SERVER, server: { ...SERVER.server!, tls: "verify_full" } })))).toMatch(/Encryption: Verify full\s+On this computer/);
    const through = text(drawRow(row({}, THROUGH)));
    expect(through).toMatch(/Shop prod\s+PROD\s+PostgreSQL/);
    expect(through).toContain("app@db.example.com:5432 · orders · via web-1");
    // A host that is not in the library is unavailable, in words.
    expect(text(drawRow(row({}, THROUGH), recordOverview({ hosts: [] })))).toContain("Host unavailable");
  });

  it("a Cloud SQL row gains its kind badge and nothing else", () => {
    expect(text(drawRow(row({}, { pam: null })))).toMatch(/Orders\s+PROD\s+Cloud SQL/);
  });

  it("a kind Lunport cannot open yet can be selected and deleted only", () => {
    for (const database of [SQLITE, MYSQL]) {
      const html = render([row({}, database)], library);
      const [list, details] = html.split("<aside");
      expect(text(list), database.engine).toContain("Lunport cannot open this kind of database yet.");
      expect(text(list), database.engine).toContain(database.engine === "sqlite" ? "SQLite" : "MySQL / MariaDB");
      expect(list, database.engine).not.toMatch(/>(Open|Start)<\/button>/);
      expect(text(list), database.engine).not.toContain("Encryption:");
      expect(buttonTag(list, database.name), database.engine).toContain("aria-pressed=");
      expect(buttonTag(details, "Delete"), database.engine).toContain(`aria-label="Delete ${database.name}"`);
      expect(details, database.engine).not.toMatch(/>(Edit|Copy URL|Open)<\/button>/);
      expect(details, database.engine).not.toContain("Manage AI access");
    }
  });

  it("the details of a selected server are its own, with nothing of a local port", () => {
    const html = render([row({}, THROUGH)], library, ai([]));
    const details = text(html.slice(html.indexOf('aria-label="Database details"')));
    expect(details).toContain("Lunport → web-1 → db.example.com:5432");
    expect(details).toContain("postgresql://app@db.example.com:5432/orders");
    // AI access is granted in Settings; the details lead there.
    expect(details).toContain("Manage AI access");
    expect(html.slice(html.indexOf('aria-label="Database details"'))).not.toContain('role="switch"');
    expect(details).toContain("Create tunnel…");
    expect(details).not.toMatch(/Start this database|No local port is shared|Copy password|Rotate password|Write lock/);
  });

  it("the AI access of a selected server leads to Settings, with no local port and what read-only means once granted", () => {
    const sentence = "Read queries run in read-only transactions. That stops a statement's own writes, but not everything a statement can do, so use a database user that can only read.";
    const detailsOf = (html: string) => html.slice(html.indexOf('aria-label="Database details"'));
    const granted = text(detailsOf(render([row({}, SERVER)], library, ai([SERVER.id]))));
    expect(granted).toContain("Manage AI access");
    expect(granted).toContain("Direct SQL Allowed");
    expect(granted).not.toContain("Local port");
    expect(granted).toContain(sentence);
    expect(detailsOf(render([row({}, SERVER)], library, ai([SERVER.id])))).not.toContain('role="switch"');
    expect(text(detailsOf(render([row({}, SERVER)], library, ai([]))))).not.toContain(sentence);
    // A Cloud SQL database keeps its local port line and has no such sentence.
    const cloud = text(detailsOf(render([row({}, { pam: null })], library, ai([ORDERS.id]))));
    expect(cloud).toContain("Local port Allowed");
    expect(cloud).not.toContain(sentence);
  });

  it("a selected server asks for nothing that only Cloud SQL has", async () => {
    invoke.mockImplementation(async (command: string) => {
      if (command === "databases_login_state") return "none";
      if (command === "transports_pam_status") return status({});
      if (command === "mcp_status") return ai([]);
      throw new Error(`unexpected command ${command}`);
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, retryOnMount: false } } });
    client.setQueryData(databasesKey, [row({}, THROUGH)]);
    const overview = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })], transports: [hostTransport({ pam: PAM }, WEB)] });
    const draw = () => renderToStaticMarkup(<QueryClientProvider client={client}><DatabasesPanel overview={overview} createIapHost={vi.fn()} initialDetailsId={opened(client)} /></QueryClientProvider>);
    draw();
    await Promise.all(client.getQueryCache().getAll().filter((query) => query.state.data === undefined).map((query) => query.fetch().catch(() => undefined)));
    draw();
    const commands = invoke.mock.calls.map(([command]) => command);
    expect(commands).toContain("databases_login_state");
    expect(commands.filter((command) => /start|password|unlock|lock_writes|databases_pam_status|databases_request_grant/.test(command))).toEqual([]);
  });

  it("opens a server's console read-only by transaction, named by its address", () => {
    openDatabaseConsole(row({}, THROUGH));
    expect(useTerminalStore.getState().tabs[0]).toMatchObject({
      kind: "database", databaseId: THROUGH.id, name: "Shop prod", address: "db.example.com:5432", environment: "prod", readOnly: "transaction",
    });
  });

  it("finds a database by its kind and its server's host", () => {
    expect(databaseSearchText(row({}, SERVER))).toContain("postgresql");
    expect(databaseSearchText(row({}, SERVER))).toContain("db.example.com");
    expect(databaseSearchText(row({}, { pam: null }))).toMatch(/cloud sql.*acme-prod-123456.*orders-pg/);
  });
});

describe("changes to a server database from its details", () => {
  const SERVER: SavedDatabase = {
    ...ORDERS, id: "00000000000000c1", name: "Shop", project: "", region: "", instance: "", account: null, pam: null, local_port: null,
    environment: "dev", default_database: "orders", server: { host: "db.example.com", port: 5432, user: "app", tls: "prefer" },
  };

  it("a forget that fails is said on the page, which reads the list again", async () => {
    invoke.mockRejectedValue("The keychain is locked.");
    const client = new QueryClient();
    client.setQueryData(databasesKey, [row({}, SERVER)]);
    const tree = renderHook(client, () => DatabasesPanel({ overview: recordOverview(), createIapHost: vi.fn(), initialDetailsId: opened(client) }));
    const details = elementsOf(tree, ServerDatabaseDetails)[0].props as unknown as { run: (work: () => Promise<void>) => void };
    const invalidated = vi.spyOn(client, "invalidateQueries");
    details.run(() => forgetLogin(SERVER.id));
    expect(invoke.mock.calls).toEqual([["databases_forget_login", { id: SERVER.id }]]);
    // The page's own runner: its failure goes to the page's alert, as every other change's does.
    await vi.waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: databasesKey, refetchType: "all" }));
  });

  it("a server row held by a sync review says so", () => {
    const html = render([row({ blocked: true }, SERVER)]).split("<aside")[0];
    expect(text(html)).toContain("Sync review needed");
    expect(text(render([row({}, SERVER)]).split("<aside")[0])).not.toContain("Sync review needed");
  });
});
