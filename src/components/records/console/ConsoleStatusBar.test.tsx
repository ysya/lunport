import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DISABLED, buttonTag, text } from "@/components/keychain/test-markup";
import { routeSummary, type SavedDatabase } from "@/lib/databases";
import { hostPayload, hostView, recordOverview } from "../fixtures";
import { ConnectionDetails, ConsoleStatusBar, SETTINGS_CHANGED, TRANSACTION_TITLE, settingsChanged, type ConsoleStatusBarProps } from "./ConsoleStatusBar";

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
  pam: null,
  local_port: null,
};
const WEB = "00000000000000b1";

const props = (patch: Partial<ConsoleStatusBarProps>): ConsoleStatusBarProps => ({
  environment: "prod",
  database: ORDERS,
  route: routeSummary(recordOverview(), ORDERS),
  iamUser: "frank@example.com",
  readOnly: "locked",
  grant: null,
  ...patch,
});

/** The connection button, with its popover closed. */
function render(patch: Partial<ConsoleStatusBarProps> = {}) {
  return renderToStaticMarkup(<ConsoleStatusBar {...props(patch)} />);
}

/** What the Connection details popover holds once opened. */
function details(patch: Partial<ConsoleStatusBarProps> = {}) {
  return renderToStaticMarkup(<ConnectionDetails {...props(patch)} />);
}

describe("ConsoleStatusBar", () => {
  it("shows the lock and environment while leaving connection metadata behind a disclosure", () => {
    const html = render();
    expect(html).toMatch(/<button[^>]*aria-label="Connection details[^"]*"[^>]*>/);
    expect(text(html)).toContain("Read-only (locked)");
    expect(text(html)).toContain("PROD");
    expect(text(html)).not.toContain("frank@example.com");
  });

  it("waits to show a lock state until the session confirms it", () => {
    expect(text(render({ readOnly: null }))).not.toContain("Read-only");
  });

  it("a_not_locked_session_says_so", () => {
    expect(text(render({ readOnly: "not_locked" }))).toContain("Read-only (not locked)");
  });

  it("other_environments_have_their_labels", () => {
    expect(text(render({ environment: "staging" }))).toContain("STAGING");
    expect(text(render({ environment: "dev" }))).toContain("DEV");
  });

  it("the_grant_line_shows_when_there_is_one", () => {
    const words = text(render({ grant: { text: "Grant ends in 4 min", tone: "warning", request: false } }));
    expect(words).toContain("Grant ends in 4 min");
  });

  const SERVER: SavedDatabase = {
    ...ORDERS, id: "00000000000000c1", project: "", region: "", instance: "", account: null, environment: "dev",
    default_database: "orders", server: { host: "db.example.com", port: 5432, user: "app", tls: "verify_full" },
  };
  const server = (patch: Partial<ConsoleStatusBarProps>): Partial<ConsoleStatusBarProps> =>
    ({ environment: "dev", database: SERVER, route: routeSummary(recordOverview(), SERVER), iamUser: null, readOnly: "transaction", tls: null, ...patch });
  const serverBar = (patch: Partial<ConsoleStatusBarProps> = {}) => render(server(patch));
  const serverDetails = (patch: Partial<ConsoleStatusBarProps> = {}) => details(server(patch));

  it("connection details show the TLS state in words", () => {
    const cases = [
      ["verified", "TLS · verified", "The connection is encrypted and the server's certificate was checked.", "lucide-lock"],
      ["unverified", "TLS · not verified", "The connection is encrypted, but the server's certificate was not checked.", "lucide-lock-open"],
      ["plain", "Not encrypted", "The connection is not encrypted.", "lucide-triangle-alert"],
    ] as const;
    for (const [tls, words, title, icon] of cases) {
      const html = serverDetails({ tls, iamUser: "app" });
      const pill = html.match(/<span class="console-status-tls"[^>]*>[\s\S]*?<\/span>/)?.[0] ?? "";
      expect(text(pill), tls).toContain(words);
      expect(pill, tls).toContain(`title="${title.replace(/'/g, "&#x27;")}"`);
      expect(pill, tls).toContain(icon);
    }
    // Until the session is open nothing is said of how it is encrypted.
    expect(serverDetails()).not.toContain("console-status-tls");
  });

  it("transaction mode is labelled not locked", () => {
    const html = serverDetails();
    expect(text(html)).toContain("Read-only (not locked)");
    expect(html).toContain(`title="${TRANSACTION_TITLE.replace(/'/g, "&#x27;")}"`);
    expect(TRANSACTION_TITLE).toBe("Each statement runs in its own read-only transaction. A determined statement can get around it; use a read-only database user for real protection.");
  });

  it("a transaction session whose record is not listed yet is drawn as a server's", () => {
    const unlisted = { database: null, route: { alias: null, iap: false }, iamUser: "app", tls: "verified" } as const;
    expect(text(serverBar(unlisted))).toContain("DEV");
    const words = text(serverDetails(unlisted));
    expect(words).toContain("TLS · verified");
    expect(words).toContain("Read-only (not locked)");
    expect(words).not.toMatch(/IAM|Public IP|via|Host unavailable|@/);
    // Before the session is open, the mode the tab asked for tells it from Cloud SQL's.
    const opening = text(serverDetails({ database: null, route: { alias: null, iap: false }, readOnly: null, requested: "transaction" }));
    expect(opening).not.toMatch(/IAM|Not signed in|Public IP/);
    expect(text(details({ database: null, readOnly: null, requested: "locked" }))).toContain("IAM account");
  });

  it("a server session names its user, address and database, then its route", () => {
    expect(text(serverBar({ tls: "verified", iamUser: "app" }))).toContain("DEV");
    const words = text(serverDetails({ tls: "verified", iamUser: "app" }));
    expect(words).toContain("app@db.example.com:5432 · orders");
    expect(words).not.toMatch(/IAM|Public IP|orders-pg/);
    // Before it has signed in, the record's user.
    expect(text(serverDetails())).toContain("app@db.example.com:5432 · orders");
    const through: SavedDatabase = { ...SERVER, network: "private", via_host: WEB };
    const overview = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })] });
    const html = serverDetails({ database: through, route: routeSummary(overview, through), tls: "plain", iamUser: "app" });
    const order = ["app@db.example.com:5432 · orders", "via web-1", "Not encrypted", "Read-only (not locked)"].map((part) => text(html).indexOf(part));
    expect(order.every((at) => at >= 0)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it("a server session describes what it opened with, and says when the database's settings changed since", () => {
    const html = serverDetails({ tls: "verified", iamUser: "app", changed: false });
    expect(text(html)).toContain("app@db.example.com:5432 · orders");
    expect(text(html)).not.toContain(SETTINGS_CHANGED);
    const changed = serverDetails({ tls: "verified", iamUser: "app", changed: true });
    expect(SETTINGS_CHANGED).toBe("The database's settings changed. Reconnect to use them.");
    const note = changed.match(/<p class="console-status-changed"[^>]*>[\s\S]*?<\/p>/)?.[0] ?? "";
    expect(text(note)).toContain(SETTINGS_CHANGED);
    expect(note).toContain("lucide-triangle-alert");
    // Cloud SQL's details say nothing of it.
    expect(text(details({ changed: true }))).not.toContain(SETTINGS_CHANGED);
  });

  it("offers to reconnect beside the changed-settings notice, and only with it", () => {
    const onReconnect = () => {};
    const changed = serverDetails({ tls: "verified", iamUser: "app", changed: true, onReconnect });
    const row = changed.match(/<div class="console-status-changed-row"[^>]*>[\s\S]*?<\/div>/)?.[0] ?? "";
    expect(text(row)).toContain(SETTINGS_CHANGED);
    expect(buttonTag(row, "Reconnect")).not.toContain(DISABLED);
    const unchanged = serverDetails({ tls: "verified", iamUser: "app", changed: false, onReconnect });
    expect(text(unchanged)).not.toContain("Reconnect");
    // Cloud SQL's details offer nothing of it.
    expect(text(details({ changed: true, onReconnect }))).not.toContain("Reconnect");
  });

  /** The connection button alone, as it shows with its popover closed. */
  const trigger = (html: string) => html.match(/<button[^>]*console-status-trigger[^>]*>[\s\S]*?<\/button>/)?.[0] ?? "";
  const ariaLabel = (button: string) => button.match(/aria-label="([^"]*)"/)?.[1].replace(/&#x27;/g, "'") ?? "";
  const quoted = (title: string) => `title="${title.replace(/'/g, "&#x27;")}"`;

  it("a server's connection button warns that its settings changed without being opened", () => {
    const button = trigger(serverBar({ tls: "verified", iamUser: "app", changed: true }));
    expect(button).toContain(quoted(SETTINGS_CHANGED));
    expect(button).toContain("lucide-triangle-alert");
    expect(ariaLabel(button)).toContain(SETTINGS_CHANGED);
    const unchanged = trigger(serverBar({ tls: "verified", iamUser: "app", changed: false }));
    expect(unchanged).not.toContain(SETTINGS_CHANGED);
    expect(unchanged).not.toContain("lucide-triangle-alert");
  });

  it("a server's connection button warns of a connection that is not verified or not encrypted", () => {
    for (const [tls, words] of [["unverified", "TLS · not verified"], ["plain", "Not encrypted"]] as const) {
      const button = trigger(serverBar({ tls, iamUser: "app" }));
      expect(text(button), tls).toContain(words);
      expect(button, tls).toContain("lucide-triangle-alert");
      expect(ariaLabel(button), tls).toContain(words);
    }
    for (const tls of ["verified", null] as const) {
      const button = trigger(serverBar({ tls, iamUser: "app" }));
      expect(text(button), String(tls)).not.toMatch(/TLS|encrypted/);
      expect(button, String(tls)).not.toContain("lucide-triangle-alert");
    }
  });

  it("a server's connection button says its transaction mode is not locked, and what that means", () => {
    const button = trigger(serverBar({ tls: "verified", iamUser: "app" }));
    expect(text(button)).toContain("Read-only (not locked)");
    expect(button).toContain(quoted(TRANSACTION_TITLE));
    expect(ariaLabel(button)).toContain("Read-only (not locked)");
    // Until the session confirms its mode, the button names none.
    expect(text(trigger(serverBar({ readOnly: null })))).not.toContain("Read-only");
  });

  it("a Cloud SQL connection button shows neither warning", () => {
    const button = trigger(render({ changed: true, tls: "unverified" }));
    expect(button).not.toContain(SETTINGS_CHANGED);
    expect(text(button)).not.toMatch(/TLS|encrypted/);
    expect(button).not.toContain("lucide-triangle-alert");
    expect(text(button)).toContain("Read-only (locked)");
  });

  it("Cloud SQL's connection details name its instance, project, account and route", () => {
    const words = text(details());
    for (const part of ["orders-pg", "acme-prod-123456", "frank@example.com", "Public IP"]) expect(words).toContain(part);
    const through: SavedDatabase = { ...ORDERS, network: "private", via_host: WEB };
    const overview = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })] });
    expect(text(details({ database: through, route: routeSummary(overview, through) }))).toContain("via web-1");
  });

  it("the settings a server session depends on are the connection's, not the name or the environment", () => {
    const through: SavedDatabase = { ...SERVER, network: "private", via_host: WEB };
    const changes: [string, SavedDatabase, boolean][] = [
      ["host", { ...SERVER, server: { ...SERVER.server!, host: "db2.example.com" } }, true],
      ["port", { ...SERVER, server: { ...SERVER.server!, port: 6432 } }, true],
      ["user", { ...SERVER, server: { ...SERVER.server!, user: "report" } }, true],
      ["database", { ...SERVER, default_database: "billing" }, true],
      ["route host", through, true],
      ["encryption", { ...SERVER, server: { ...SERVER.server!, tls: "require" } }, true],
      ["CA certificate", { ...SERVER, server: { ...SERVER.server!, ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n" } }, true],
      ["name", { ...SERVER, name: "Orders (replica)" }, false],
      ["environment", { ...SERVER, environment: "prod" }, false],
      ["nothing", { ...SERVER }, false],
    ];
    for (const [what, now, changed] of changes) expect(settingsChanged(SERVER, now), what).toBe(changed);
    // A record not listed (any more) is not a change of settings.
    expect(settingsChanged(SERVER, null)).toBe(false);
    expect(settingsChanged(null, SERVER)).toBe(false);
  });
});

