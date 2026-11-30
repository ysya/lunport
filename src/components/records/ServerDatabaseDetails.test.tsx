import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { toast } from "sonner";
import { AlertDialog } from "@/components/ui/alert-dialog";
import { DISABLED, buttonTag, buttonsIn, elementsOf, text, textIn } from "@/components/keychain/test-markup";
import { copyText } from "@/lib/clipboard";
import { tauriInvoke } from "@/lib/ipc";
import { renderHook } from "@/lib/test-ipc";
import { loginStateKey, runDatabaseAction, serverUrl, type DatabaseView, type PasswordState, type SavedDatabase } from "@/lib/databases";
import { ServerDatabaseDetails, ServerDatabaseDetailsView, UnsupportedDatabaseDetails, tunnelDraftFor, type ServerDetailsActions } from "./ServerDatabaseDetails";

vi.mock("@/lib/ipc", () => ({ tauriInvoke: vi.fn() }));
vi.mock("@/lib/clipboard", () => ({ copyText: vi.fn() }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));

const WEB = "00000000000000b1";
const SERVER: SavedDatabase = {
  id: "00000000000000c1",
  name: "Orders",
  engine: "postgres",
  project: "",
  region: "",
  instance: "",
  environment: "dev",
  network: "public",
  account: null,
  default_database: "orders",
  pam: null,
  local_port: null,
  server: { host: "db.example.com", port: 5432, user: "app", tls: "verify_full" },
};
const THROUGH: SavedDatabase = { ...SERVER, environment: "prod", network: "private", via_host: WEB };
const row = (database: SavedDatabase = SERVER, patch: Partial<DatabaseView> = {}): DatabaseView => ({
  database,
  live: { phase: "stopped", port: null, connections: 0, writable_until_ms: null, error: null, step: null, address: null },
  synced: true, blocked: false, removed: false, changed: false, environment: database.environment, ...patch,
});
const actions = (): ServerDetailsActions => ({
  copyUrl: vi.fn(), askForget: vi.fn(), forget: vi.fn(), createTunnel: vi.fn(), edit: vi.fn(), remove: vi.fn(), close: vi.fn(),
});
type ViewProps = Parameters<typeof ServerDatabaseDetailsView>[0];
const props = (patch: Partial<ViewProps> = {}): ViewProps => ({
  row: row(), alias: null, password: "none", passwordError: null, busy: false, grant: null, aiAccess: null,
  canCreateTunnel: true, forgetting: false, actions: actions(), ...patch,
});
const draw = (patch: Partial<ViewProps> = {}) => renderToStaticMarkup(<ServerDatabaseDetailsView {...props(patch)} />);

const invoke = vi.mocked(tauriInvoke);
beforeEach(() => invoke.mockReset());
afterEach(() => vi.clearAllMocks());

describe("the details of a PostgreSQL server", () => {
  it("details show the route and URL without a password", () => {
    const direct = text(draw());
    expect(direct).toContain("Lunport → db.example.com:5432");
    expect(direct).toContain("postgresql://app@db.example.com:5432/orders?sslmode=verify-full");
    expect(direct).toContain("Copy URL");
    const through = text(draw({ row: row(THROUGH), alias: "web-1" }));
    expect(through).toContain("Lunport → web-1 → db.example.com:5432");
    // Nothing on the page holds a password, and nothing is typed into it.
    expect(draw()).not.toContain("<input");
    expect(draw()).not.toMatch(/app:[^@]*@/);
  });

  it("lays its parts out in order", () => {
    const words = text(draw({ row: row(THROUGH), alias: "web-1", grant: <p>GRANT-SLOT</p>, aiAccess: <p>AI-SLOT</p> }));
    const order = ["Orders", "app@db.example.com:5432 · orders", "Route", "Encryption", "GRANT-SLOT", "Connection URL", "Password", "AI-SLOT", "Create tunnel…", "Edit", "Delete"]
      .map((part) => words.indexOf(part));
    expect(order.every((at) => at >= 0), JSON.stringify(order)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it("says the saved encryption in words with the editor's description", () => {
    const words = text(draw());
    expect(words).toContain("Verify full");
    expect(words).toContain("Always encrypts and checks the certificate's issuer and the server's name.");
    const off = text(draw({ row: row({ ...SERVER, server: { ...SERVER.server!, tls: "disable" } }) }));
    expect(off).toContain("Off");
    expect(off).toContain("Nothing is encrypted.");
  });

  it("a host that is not in the library is unavailable in the warning color, with its icon", () => {
    const html = draw({ row: row(THROUGH), alias: null });
    expect(text(html)).toContain("Lunport → Host unavailable → db.example.com:5432");
    const warning = html.match(/<span class="([^"]*)"><svg[^>]*>[\s\S]*?<\/svg>Host unavailable<\/span>/);
    expect(warning?.[1].split(/\s+/)).toContain("text-warning");
    // No tunnel can be made through a host that is not there.
    expect(html).not.toContain("Create tunnel…");
  });

  it("says what password this device holds, and offers to forget one", () => {
    const lines: [PasswordState, string, boolean][] = [
      ["saved", "A password is saved in the keychain.", true],
      ["remembered", "Remembered until Lunport quits.", true],
      ["none", "No password is saved. Lunport asks when you connect.", false],
      ["stale", "The saved password belongs to earlier settings of this database. Lunport asks when you connect.", true],
      ["refused", "The saved password was refused. Lunport asks when you connect.", true],
      ["conflict", "This password was changed on two devices. Choose which to keep in Sync.", true],
      ["locked", "Unlock your library to use the saved password.", false],
    ];
    for (const [state, line, forget] of lines) {
      const html = draw({ password: state, row: row(SERVER, { synced: false }) });
      expect(text(html), state).toContain(line);
      if (forget) expect(buttonTag(html, "Forget password"), state).not.toContain(DISABLED);
      else expect(html, state).not.toContain("Forget password");
    }
  });

  it("says that a saved password syncs when the library holds the database", () => {
    expect(text(draw({ password: "saved", row: row(SERVER, { synced: true }) }))).toContain("A password is saved. It syncs to your devices.");
    expect(text(draw({ password: "saved", row: row(SERVER, { synced: false }) }))).toContain("A password is saved in the keychain.");
    expect(text(draw({ password: "saved", row: row(SERVER, { synced: false }) }))).not.toContain("syncs");
  });

  it("the forget question says the password goes from all devices only when it syncs", () => {
    const body = (synced: boolean) => textIn(elementsOf(ServerDatabaseDetailsView(props({ password: "saved", forgetting: true, row: row(SERVER, { synced }) })), AlertDialog)[0]);
    expect(body(true)).toContain("The saved password is removed from all your devices. Lunport asks for it the next time you connect.");
    expect(body(false)).toContain("Lunport asks for it the next time you connect.");
    expect(body(false)).not.toContain("all your devices");
  });

  it("asks before it forgets the password", () => {
    const pressed = actions();
    const tree = ServerDatabaseDetailsView(props({ password: "saved", actions: pressed, forgetting: true, row: row(SERVER, { synced: false }) }));
    const asking = elementsOf(tree, AlertDialog)[0];
    expect((asking.props as unknown as { open: boolean }).open).toBe(true);
    expect(textIn(asking)).toContain("Forget the password of Orders?");
    expect(textIn(asking)).toContain("Lunport asks for it the next time you connect.");
    buttonsIn(asking).find((button) => textIn(button) === "Forget password")!.props.onClick!();
    expect(pressed.forget).toHaveBeenCalledTimes(1);
    // Closed until Forget password asks.
    const closed = elementsOf(ServerDatabaseDetailsView(props({ password: "saved" })), AlertDialog)[0];
    expect((closed.props as unknown as { open: boolean }).open).toBe(false);
  });

  it("holds the forget confirmation back while the page is busy, so no forget is dropped", () => {
    const action = (busy: boolean) => buttonsIn(elementsOf(ServerDatabaseDetailsView(props({ password: "saved", forgetting: true, busy })), AlertDialog)[0])
      .find((button) => textIn(button) === "Forget password")!;
    expect(action(true).props.disabled).toBe(true);
    expect(action(false).props.disabled).toBe(false);
  });

  it("offers create tunnel only through a host, and holds it back when told", () => {
    expect(draw()).not.toContain("Create tunnel…");
    expect(buttonTag(draw({ row: row(THROUGH), alias: "web-1" }), "Create tunnel…")).not.toContain(DISABLED);
    expect(buttonTag(draw({ row: row(THROUGH), alias: "web-1", canCreateTunnel: false }), "Create tunnel…")).toContain(DISABLED);
  });

  it("edit and delete are named by the database and held while blocked or busy", () => {
    const html = draw();
    expect(buttonTag(html, "Edit")).toContain('aria-label="Edit Orders"');
    expect(buttonTag(html, "Delete")).toContain('aria-label="Delete Orders"');
    expect(buttonTag(html, "Edit")).not.toContain(DISABLED);
    expect(buttonTag(draw({ busy: true }), "Edit")).toContain(DISABLED);
    expect(buttonTag(draw({ row: row(SERVER, { blocked: true }) }), "Delete")).toContain(DISABLED);
  });

  it("shows hidden characters as codes", () => {
    const html = draw({ row: row({ ...THROUGH, name: "Ord‮ers" }), alias: "web‮-1", password: "saved" });
    expect(text(html)).toContain("Ord⟨U+202E⟩ers");
    expect(text(html)).toContain("web⟨U+202E⟩-1");
    expect(html).not.toContain("‮");
  });
});

describe("the tunnel a server's details offer to create", () => {
  it("goes through the route host to the server's address, listening on any free local port", () => {
    expect(tunnelDraftFor(THROUGH)).toEqual({
      id: "", name: "Orders", host_id: WEB,
      forward: { kind: "local", bind_address: "127.0.0.1", port: 0, target_host: "db.example.com", target_port: 5432 },
    });
    // An IPv6 server is named as the tunnel editor takes it, without brackets.
    expect(tunnelDraftFor({ ...THROUGH, server: { ...THROUGH.server!, host: "2001:db8::5", port: 6432 } })?.forward).toMatchObject({ target_host: "2001:db8::5", target_port: 6432 });
    // A server reached directly has no host to go through.
    expect(tunnelDraftFor(SERVER)).toBeNull();
  });
});

describe("the details as the page holds them", () => {
  const holder = (database = SERVER, run = vi.fn(async (work: () => Promise<void>) => { await work(); })) => {
    const client = new QueryClient();
    const created = vi.fn();
    const tree = renderHook(client, () => ServerDatabaseDetails({
      row: row(database), alias: database === SERVER ? null : "web-1", busy: false, grant: null, aiAccess: null, canCreateTunnel: true,
      run, createTunnel: created, edit: vi.fn(), remove: vi.fn(), close: vi.fn(),
    }));
    const view = elementsOf(tree, ServerDatabaseDetailsView)[0].props as unknown as ViewProps;
    return { client, view, run, created };
  };

  it("copies the URL, which holds no password, and says so", async () => {
    vi.mocked(copyText).mockResolvedValue(undefined);
    const { view } = holder();
    await view.actions.copyUrl();
    expect(copyText).toHaveBeenCalledExactlyOnceWith(serverUrl(SERVER));
    expect(serverUrl(SERVER)).not.toContain(":@");
    expect(toast.success).toHaveBeenCalledWith("URL copied.");
    vi.mocked(copyText).mockRejectedValue(new Error("clipboard plugin said something"));
    await view.actions.copyUrl();
    expect(toast.error).toHaveBeenCalledWith("Could not copy to the clipboard.");
  });

  it("forgets the password through the page and reads the password state again", async () => {
    invoke.mockResolvedValue(undefined);
    const { client, view, run } = holder();
    const invalidated = vi.spyOn(client, "invalidateQueries");
    view.actions.forget();
    expect(run).toHaveBeenCalledTimes(1);
    await vi.waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: loginStateKey(SERVER.id) }));
    expect(invoke.mock.calls).toEqual([["databases_forget_login", { id: SERVER.id }]]);
  });

  it("a forget that fails hands its sentence to the page, and the state is read again", async () => {
    invoke.mockImplementation(async (command: string) => {
      if (command === "databases_forget_login") throw "The keychain is locked.";
      return "saved";
    });
    let failure: string | null = null;
    const client = new QueryClient();
    const { client: own, view } = holder(SERVER, vi.fn(async (work: () => Promise<void>) => { failure = await runDatabaseAction(client, work); }));
    const invalidated = vi.spyOn(own, "invalidateQueries");
    view.actions.forget();
    await vi.waitFor(() => expect(failure).toBe("The keychain is locked."));
    expect(invalidated).toHaveBeenCalledWith({ queryKey: loginStateKey(SERVER.id) });
  });

  it("create tunnel hands the page the prefilled draft", () => {
    const { view, created } = holder(THROUGH);
    view.actions.createTunnel();
    expect(created).toHaveBeenCalledExactlyOnceWith(tunnelDraftFor(THROUGH));
  });

  it("reads only the password state, and nothing Cloud SQL alone has", async () => {
    invoke.mockResolvedValue("saved");
    const client = new QueryClient();
    const element = (children: ReactNode) => <QueryClientProvider client={client}>{children}</QueryClientProvider>;
    const details = <ServerDatabaseDetails row={row(THROUGH)} alias="web-1" busy={false} grant={null} aiAccess={null} canCreateTunnel run={vi.fn()} createTunnel={vi.fn()} edit={vi.fn()} remove={vi.fn()} close={vi.fn()} />;
    renderToStaticMarkup(element(details));
    await Promise.all(client.getQueryCache().getAll().map((query) => query.fetch()));
    expect(invoke.mock.calls).toEqual([["databases_login_state", { id: SERVER.id }]]);
    expect(text(renderToStaticMarkup(element(details)))).toContain("A password is saved. It syncs to your devices.");
  });
});

describe("the details of a database Lunport cannot open yet", () => {
  it("offer only delete", () => {
    const sqlite: SavedDatabase = { ...SERVER, engine: "sqlite", server: undefined, file: { path: "/data/orders.db" } };
    const remove = vi.fn();
    const html = renderToStaticMarkup(<UnsupportedDatabaseDetails row={row(sqlite)} busy={false} remove={remove} close={vi.fn()} />);
    expect(text(html)).toContain("Lunport cannot open this kind of database yet.");
    expect(text(html)).toContain("SQLite");
    expect(buttonTag(html, "Delete")).toContain('aria-label="Delete Orders"');
    expect(html).not.toMatch(/>(Edit|Open console|Start|Copy URL)<\/button>/);
  });
});
