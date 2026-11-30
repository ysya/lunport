import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { text } from "@/components/keychain/test-markup";
import { routeSummary, type SavedDatabase } from "@/lib/databases";
import { hostPayload, hostView, recordOverview } from "../fixtures";
import { ConsoleStatusBar, SETTINGS_CHANGED, TRANSACTION_TITLE, settingsChanged } from "./ConsoleStatusBar";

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

function render(props: Partial<Parameters<typeof ConsoleStatusBar>[0]> = {}) {
  return renderToStaticMarkup(
    <ConsoleStatusBar
      environment="prod"
      database={ORDERS}
      route={routeSummary(recordOverview(), ORDERS)}
      iamUser="frank@example.com"
      readOnly="locked"
      grant={null}
      {...props}
    />,
  );
}

describe("ConsoleStatusBar", () => {
  it("a_prod_session_names_its_instance_account_and_lock", () => {
    const html = render();
    const words = text(html);
    expect(html).toContain('data-environment="prod"');
    expect(words).toContain("PROD");
    expect(words).toContain("orders-pg · acme-prod-123456");
    expect(words).toContain("frank@example.com · IAM");
    expect(words).toContain("Read-only (locked)");
    expect(words).toContain("Public IP");
  });

  it("a_not_locked_session_says_so", () => {
    expect(text(render({ readOnly: "not_locked" }))).toContain("Read-only (not locked)");
  });

  it("other_environments_have_their_labels", () => {
    expect(text(render({ environment: "staging" }))).toContain("STAGING");
    expect(text(render({ environment: "dev" }))).toContain("DEV");
  });

  it("a_database_through_a_host_names_the_host", () => {
    const through: SavedDatabase = { ...ORDERS, network: "private", via_host: WEB };
    const overview = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })] });
    const words = text(render({ database: through, route: routeSummary(overview, through) }));
    expect(words).toContain("via web-1");
    expect(words).not.toContain("Public IP");
  });

  it("the_grant_line_shows_when_there_is_one", () => {
    const words = text(render({ grant: { text: "Grant ends in 4 min", tone: "warning", request: false } }));
    expect(words).toContain("Grant ends in 4 min");
  });

  const SERVER: SavedDatabase = {
    ...ORDERS, id: "00000000000000c1", project: "", region: "", instance: "", account: null, environment: "dev",
    default_database: "orders", server: { host: "db.example.com", port: 5432, user: "app", tls: "verify_full" },
  };
  const serverBar = (props: Partial<Parameters<typeof ConsoleStatusBar>[0]> = {}) =>
    render({ environment: "dev", database: SERVER, route: routeSummary(recordOverview(), SERVER), iamUser: null, readOnly: "transaction", tls: null, ...props });

  it("status bar shows the TLS state in words", () => {
    const cases = [
      ["verified", "TLS · verified", "The connection is encrypted and the server's certificate was checked.", "lucide-lock"],
      ["unverified", "TLS · not verified", "The connection is encrypted, but the server's certificate was not checked.", "lucide-lock-open"],
      ["plain", "Not encrypted", "The connection is not encrypted.", "lucide-triangle-alert"],
    ] as const;
    for (const [tls, words, title, icon] of cases) {
      const html = serverBar({ tls, iamUser: "app" });
      const pill = html.match(/<span class="console-status-tls"[^>]*>[\s\S]*?<\/span>/)?.[0] ?? "";
      expect(text(pill), tls).toContain(words);
      expect(pill, tls).toContain(`title="${title.replace(/'/g, "&#x27;")}"`);
      expect(pill, tls).toContain(icon);
    }
    // Until the session is open nothing is said of how it is encrypted.
    expect(serverBar()).not.toContain("console-status-tls");
  });

  it("transaction mode is labelled not locked", () => {
    const html = serverBar();
    expect(text(html)).toContain("Read-only (not locked)");
    expect(html).toContain(`title="${TRANSACTION_TITLE.replace(/'/g, "&#x27;")}"`);
    expect(TRANSACTION_TITLE).toBe("Each statement runs in its own read-only transaction. A determined statement can get around it; use a read-only database user for real protection.");
  });

  it("a transaction session whose record is not listed yet is drawn as a server's", () => {
    const html = serverBar({ database: null, route: { alias: null, iap: false }, iamUser: "app", tls: "verified" });
    const words = text(html);
    expect(words).toContain("DEV");
    expect(words).toContain("TLS · verified");
    expect(words).toContain("Read-only (not locked)");
    expect(words).not.toMatch(/IAM|Public IP|via|Host unavailable|@/);
  });

  it("a server session names its user, address and database, then its route", () => {
    const words = text(serverBar({ tls: "verified", iamUser: "app" }));
    expect(words).toContain("DEV");
    expect(words).toContain("app@db.example.com:5432 · orders");
    expect(words).not.toMatch(/IAM|Public IP|orders-pg/);
    // Before it has signed in, the record's user.
    expect(text(serverBar())).toContain("app@db.example.com:5432 · orders");
    const through: SavedDatabase = { ...SERVER, network: "private", via_host: WEB };
    const overview = recordOverview({ hosts: [hostView({ id: WEB, payload: hostPayload({ alias: "web-1" }) })] });
    const html = serverBar({ database: through, route: routeSummary(overview, through), tls: "plain", iamUser: "app" });
    const order = ["app@db.example.com:5432 · orders", "via web-1", "Not encrypted", "Read-only (not locked)"].map((part) => text(html).indexOf(part));
    expect(order.every((at) => at >= 0)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it("a server session describes what it opened with, and says when the database's settings changed since", () => {
    const html = serverBar({ tls: "verified", iamUser: "app", changed: false });
    expect(text(html)).toContain("app@db.example.com:5432 · orders");
    expect(text(html)).not.toContain(SETTINGS_CHANGED);
    const changed = serverBar({ tls: "verified", iamUser: "app", changed: true });
    expect(SETTINGS_CHANGED).toBe("The database's settings changed. Reconnect to use them.");
    const note = changed.match(/<span class="console-status-changed"[^>]*>[\s\S]*?<\/span>/)?.[0] ?? "";
    expect(text(note)).toContain(SETTINGS_CHANGED);
    expect(note).toContain("lucide-triangle-alert");
    // Cloud SQL's line says nothing of it.
    expect(text(render({ changed: true }))).not.toContain(SETTINGS_CHANGED);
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

