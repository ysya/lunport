import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { McpApprovalCardView } from "./McpApprovalDialog";
import { Dialog } from "./ui/dialog";
import { AuthenticationCardView } from "./AuthenticationWindow";
import type { McpPendingRequest } from "@/bindings/McpPendingRequest";
import type { AuthRequest } from "@/bindings/AuthRequest";

const request: McpPendingRequest = {
  id: "exec1", host_id: "stable-host", route: ["jump-id", "stable-host"],
  requested_by: ["observed-process"], requester_id: "42",
  client_info: { name: "claimed-client", title: null, version: "1" },
  alias: "web", command: "echo <hello>; sleep 3; END-OF-COMMAND",
  hostname: "fixture.invalid", user: "ops", port: "2222", requested_at_ms: 1,
};
const question: AuthRequest = {
  id: "q1", request_id: "exec1",
  hop: { host_id: "jump-id", alias: "jump", hostname: "hop.invalid", user: "hopuser", port: 2222 },
  kind: "interactive", text: "<script>server challenge</script>", echo: false, remaining_ms: 1000, grant: null, ai: null,
};
const renderAuth = (over: Partial<Parameters<typeof AuthenticationCardView>[0]> = {}) =>
  renderToStaticMarkup(
    <AuthenticationCardView request={question} busy={false} armed={true} remainingMs={1000}
      answer="" onChange={() => {}} onAnswer={() => {}} {...over} />,
  );
const renderReview = (over: Partial<Parameters<typeof McpApprovalCardView>[0]> = {}) =>
  renderToStaticMarkup(
    <Dialog open><McpApprovalCardView request={request} busy={false} armed={true} onAnswer={() => {}} {...over} /></Dialog>,
  );
function disabled(html: string, label: string) {
  const match = [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)]
    .find(m => m[2].replace(/<!--.*?-->/g, "").trim() === label);
  if (!match) throw Error(`missing ${label}`);
  return match[1].includes('disabled=""');
}

describe("MCP command review", () => {
  it("shows the exact tmux pane, literal text and Enter choice for send review", () => {
    const input = "  echo <hello>;  ";
    const tmux = { ...request, alias: "web-1", command: input, host_proposal: { kind: "send_tmux_input", settings: [
      ["Session ID", "$12"], ["Window ID", "@4"], ["Pane ID", "%31"], ["Send Enter", "No"],
    ] as [string, string][] } };
    const html = renderReview({ request: tmux });
    expect(html).toContain("Send input to this tmux pane?");
    expect(html).toContain("Host: web-1");
    expect(html).toContain("Route: jump-id → stable-host");
    expect(html).toContain("Pane ID");
    expect(html).toContain("%31");
    expect(html).toMatch(/Send Enter:<\/dt><dd>No<\/dd>/);
    expect(html).toMatch(/>  echo &lt;hello&gt;;  <\/pre>/);
    expect(html).toContain("Exact tmux input");
    expect(html).not.toContain("Remote command");
  });
  it("shows the full SQL and database for mandatory write review", () => {
    const sql = { ...request, alias: "Orders", command: "UPDATE orders SET status = 'done' WHERE id = 1", host_proposal: { kind: "execute_database", settings: [
      ["Saved database ID", "00000000000000b1"], ["Instance", "acme-prod-123456:asia-east1:orders-pg"],
      ["PostgreSQL database", "orders_live"], ["Environment", "Prod"], ["Route", "Public IP"],
    ] as [string, string][] } };
    const html = renderReview({ request: sql });
    expect(html).toContain("Execute this database write?");
    expect(html).toContain("Database: Orders");
    expect(html).toContain("orders_live");
    expect(html).toContain("00000000000000b1");
    expect(html).toContain("UPDATE orders SET status = &#x27;done&#x27; WHERE id = 1");
    expect(html).toContain("SQL statement");
    expect(html).toContain("Execute SQL");
    expect(html).not.toContain("Remote command");
  });
  it("distinguishes a one-shot sudo request from an ordinary command", () => {
    const sudo = { ...request, command: "systemctl restart web-1", host_proposal: { kind: "sudo_exec", settings: [] as [string, string][] } };
    const html = renderReview({ request: sudo });
    expect(html).toContain("Run this sudo command?");
    expect(html).toContain("systemctl restart web-1");
    expect(html).toContain("Route: jump-id → stable-host");
    expect(html).toContain("Run with sudo");
    expect(renderReview()).not.toContain("Run this sudo command?");
  });
  it("shows transfer paths and direction in the Ask review", () => {
    const transfer = { ...request, command: "", host_proposal: { kind: "scp_upload", settings: [
      ["Local file", "/tmp/report.txt"], ["Remote path", "/srv/report.txt"],
    ] as [string, string][] } };
    const html = renderReview({ request: transfer });
    expect(html).toContain("Upload this file?");
    expect(html).toContain("/tmp/report.txt");
    expect(html).toContain("/srv/report.txt");
    expect(html).toContain("Upload file");
    expect(html).toContain("Route: jump-id → stable-host");
  });
  it("keeps full command, effective endpoint, stable host and route with distinct observed and claimed attribution", () => {
    const html = renderReview();
    expect(html).toContain("END-OF-COMMAND");
    expect(html).toContain("ops@fixture.invalid:2222");
    expect(html).toContain("stable-host");
    expect(html).toContain("jump-id");
    expect(html).toContain("Observed requester");
    expect(html).toContain("Self-reported client");
    expect(html).toContain("claimed-client");
    expect(html).toMatch(/<button[^>]*autofocus=""[^>]*>Deny</);
  });

  it("blocks Allow until review is armed or after expiry, while Deny stays available", () => {
    const html = renderReview({ armed: false });
    expect(disabled(html, "Allow once")).toBe(true);
    expect(disabled(html, "Deny")).toBe(false);
    expect(disabled(renderReview({ expired: true }), "Allow once")).toBe(true);
  });

  it("reviews host creation with complete settings, no implicit access, and delayed consent", () => {
    const proposed = { ...request, command: "", host_proposal: { kind: "create_host", settings: [
      ["Alias", "new-web"], ["Hostname", "127.0.0.1"], ["Port", "2222"],
      ["Storage", "This device's library"], ["Tags", "<untrusted>"],
    ] as [string, string][] } };
    const html = renderReview({ request: proposed });
    expect(html).toContain("Add this SSH host?");
    expect(html).toContain("AI access remains off");
    expect(html).toContain("127.0.0.1");
    expect(html).toContain("2222");
    expect(html).toContain("&lt;untrusted&gt;");
    expect(html).not.toContain("Remote command");
    expect(disabled(html, "Add host")).toBe(false);
    expect(disabled(renderReview({ request: proposed, armed: false }), "Add host")).toBe(true);
    expect(disabled(renderReview({ request: proposed, expired: true }), "Add host")).toBe(true);
    expect(disabled(html, "Deny")).toBe(false);
  });
});

describe("native authentication rendering", () => {
  it("labels a sudo password as a one-time privilege prompt", () => {
    const html = renderAuth({ request: { ...question, kind: "sudo", text: "Password for approved sudo command" } });
    expect(html).toContain("Sudo authorization");
    expect(html).toContain('aria-label="Sudo password"');
    expect(html).not.toContain("Save a password");
  });
  it("escapes server challenge and separates trusted request/hop context, with Cancel default focus", () => {
    const html = renderAuth();
    expect(html).toContain("&lt;script&gt;server challenge&lt;/script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).toContain("exec1");
    expect(html).toContain("hopuser@hop.invalid:2222");
    expect(html).toContain("jump-id");
    expect(html).toMatch(/<button[^>]*autofocus=""[^>]*>Cancel</);
  });

  it("keeps the response input outside the long-prompt scroll body", () => {
    const html = renderAuth();
    const main = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/)![1];
    expect(main).not.toContain("<input");
    expect(html).toContain('aria-label="Authentication response"');
  });

  it("conceals secrets and honors echo without browser completion", () => {
    expect(renderAuth()).toContain('type="password"');
    expect(renderAuth({ request: { ...question, echo: true } })).toContain('type="text"');
    expect(renderAuth()).toContain('autoComplete="off"');
  });

  it("labels password prompts and explains the one-time answer without offering to save an unverified password", () => {
    const html = renderAuth({ request: { ...question, kind: "password" } });
    expect(html).toContain('aria-label="Password"');
    expect(html).toContain("Used for this connection only");
    expect(html).toContain('aria-label="Show answer"');
    expect(html).not.toContain("Remember password");
  });

  it("removes answer inputs on expiry or abandoned retry and holds Submit until armed", () => {
    expect(renderAuth({ remainingMs: 0 })).not.toContain("<input");
    expect(renderAuth({ abandoned: true, answer: "must not render" })).not.toContain("must not render");
    expect(renderAuth({ abandoned: true })).not.toContain("<input");
    expect(disabled(renderAuth({ armed: false }), "Submit")).toBe(true);
  });
});

describe("AI edit proposals", () => {
  const proposal = (kind: string, settings: [string, string][]) => ({ ...request, command: "", host_proposal: { kind, settings } });

  it("titles, describes and labels each kind of proposal", () => {
    const edit = renderReview({ request: proposal("update_host", [["Hostname", "jumpbox → 192.0.2.8"], ["Server key", "pinned → verified again at the next connection"], ["Tags", "<b>x</b>"]]) });
    expect(edit).toContain("Change this SSH host?");
    expect(edit).toContain("Review what would change before saving");
    expect(edit).toContain("jumpbox → 192.0.2.8");
    expect(edit).toContain("verified again at the next connection");
    expect(edit).toContain("ID: stable-host");
    expect(edit).toContain("&lt;b&gt;x&lt;/b&gt;");
    expect(edit).not.toContain("New record");
    expect(edit).not.toContain("Add host");
    expect(disabled(edit, "Save changes")).toBe(false);
    expect(disabled(renderReview({ request: proposal("update_host", [["Port", "22 → 2222"]]), armed: false }), "Save changes")).toBe(true);
    const set = renderReview({ request: proposal("set_transport", [["Project", "acme-prod-123456"]]) });
    // Static markup writes the apostrophe as an entity.
    expect(set).toMatch(/Change this host(&#x27;|')s transport\?/);
    expect(disabled(set, "Save transport")).toBe(false);
    const remove = renderReview({ request: proposal("remove_transport", [["Instance", "jumpbox"]]) });
    expect(remove).toMatch(/Remove this host(&#x27;|')s transport\?/);
    expect(disabled(remove, "Remove transport")).toBe(false);
    const create = renderReview({ request: proposal("create_host", [["Alias", "new-web"]]) });
    expect(create).toContain("Add this SSH host?");
    expect(create).toContain("New record");
  });

  it("titles, describes and labels each kind of tunnel proposal", () => {
    const add = renderReview({ request: proposal("create_tunnel", [["Listens on", "127.0.0.1:15432 on this computer"], ["Reachable from", "This computer only"]]) });
    expect(add).toContain("Add this tunnel?");
    expect(add).toContain("Saving does not start it or connect");
    expect(add).toContain("127.0.0.1:15432 on this computer");
    expect(add).toContain("Tunnel rules hold no passwords or keys");
    expect(add).not.toContain("New record");
    expect(disabled(add, "Add tunnel")).toBe(false);
    expect(disabled(renderReview({ request: proposal("create_tunnel", [["Name", "Database"]]), armed: false }), "Add tunnel")).toBe(true);
    const change = renderReview({ request: proposal("update_tunnel", [["Listens on", "127.0.0.1:15432 → 127.0.0.1:25432"]]) });
    expect(change).toContain("Change this tunnel?");
    expect(change).toContain("127.0.0.1:15432 → 127.0.0.1:25432");
    expect(disabled(change, "Save tunnel")).toBe(false);
    const remove = renderReview({ request: proposal("delete_tunnel", [["Name", "Database"]]) });
    expect(remove).toContain("Delete this tunnel?");
    expect(remove).toContain("keep it running until it is stopped there");
    expect(disabled(remove, "Delete tunnel")).toBe(false);
    const start = renderReview({ request: proposal("start_tunnel", [["Route", "deploy@web-1.example.com:22 (web-1)"]]) });
    expect(start).toContain("Start this tunnel?");
    expect(start).toContain("AI access to the host ends");
    expect(start).toContain("Check who can reach the listener");
    expect(start).toContain("deploy@web-1.example.com:22 (web-1)");
    expect(start).not.toContain("Passwords and private keys are not accepted");
    expect(disabled(start, "Start tunnel")).toBe(false);
    expect(disabled(start, "Deny")).toBe(false);
    expect(start).toMatch(/<button[^>]*autofocus=""[^>]*>Deny</);
  });
});

describe("AI database proposals", () => {
  const SAVE_NOTE = "Saved databases hold no passwords: the port password stays in this computer's keychain. Requests expire after 120 seconds; changed settings require fresh approval.";
  /** A database request as Lunport raises it: the database's name is the alias, the route host (if any) is only an id. */
  const proposal = (kind: string, settings: [string, string][], over: Partial<McpPendingRequest> = {}): McpPendingRequest => ({
    ...request, command: "", alias: "orders-dev", host_id: "stable-host", hostname: null, user: null, port: null, route: [],
    host_proposal: { kind, settings }, ...over,
  });
  /** The text a person reads: no tags, entities decoded. */
  const text = (html: string) => html.replace(/<[^>]*>/g, "").replace(/&#x27;/g, "'").replace(/&quot;/g, "\"").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const rows: [string, string][] = [
    ["Name", "orders-dev"], ["Connection name", "acme-dev-654321:us-central1:orders-dev"], ["Route", "Through web-1 (stable-host)"], ["Local port", "127.0.0.1:6543"],
  ];

  it.each([
    ["create_database", "Add this database?", "Review this database before saving. Saving does not start it, request a grant or connect. The MCP client cannot approve this request.", "Add database", SAVE_NOTE],
    ["update_database", "Change this database?", "Review what would change before saving. Saving does not start the database or connect. The MCP client cannot approve this request.", "Save database", SAVE_NOTE],
    ["delete_database", "Delete this database?", "The saved database is removed from this library, with its port password on this computer. The MCP client cannot approve this request.", "Delete database",
      "Devices that run this database keep it running until it is stopped there. Requests expire after 120 seconds."],
    ["delete_server_database", "Delete this database?", "The saved connection is removed from this library, with its saved sign-in password. The MCP client cannot approve this request.", "Delete database",
      "Requests expire after 120 seconds."],
    ["start_database", "Start this database?", "Lunport will open this database's local port, requesting the grants it needs and connecting through its host. Apps still need the port password, which the MCP client never gets. The MCP client cannot approve this request.", "Start database",
      "Requests expire after 120 seconds; a changed database requires fresh approval."],
  ])("words a %s request and names the database instead of a host", (kind, title, description, button, note) => {
    const html = renderReview({ request: proposal(kind, rows) });
    const page = text(html);
    expect(page).toContain(title);
    expect(page).toContain(description);
    expect(page).toContain(note);
    expect(html).toContain("<p>Database: orders-dev</p>");
    for (const [, value] of rows) expect(page).toContain(value);
    // The database's line replaces the host's two lines and nothing else changes.
    expect(page).not.toContain("Host:");
    expect(page).not.toContain("Resolved:");
    expect(page).not.toContain("Route:");
    expect(page).not.toContain("Remote command");
    expect(page).not.toContain("New record");
    expect(page).not.toContain("Add this SSH host?");
    expect(page).not.toContain("Passwords and private keys are not accepted");
    expect(page).toContain("Observed requester");
    expect(page).toContain("Self-reported client");
    expect(disabled(html, button)).toBe(false);
    expect(disabled(html, "Deny")).toBe(false);
    expect(html).toMatch(/<button[^>]*autofocus=""[^>]*>Deny</);
    expect(disabled(renderReview({ request: proposal(kind, rows), armed: false }), button)).toBe(true);
    expect(disabled(renderReview({ request: proposal(kind, rows), expired: true }), button)).toBe(true);
    expect(text(renderReview({ request: proposal(kind, rows), expired: true }))).toContain("This request expired.");
  });

  it("words the deletion of a connection without a local port without a port or devices that run it", () => {
    const page = text(renderReview({ request: proposal("delete_server_database", [["Name", "orders-pg"], ["Type", "PostgreSQL"]]) }));
    expect(page).not.toContain("port password");
    expect(page).not.toContain("keep it running");
  });

  it("names the database the same way whether or not it goes through a host", () => {
    const publicIp = renderReview({ request: proposal("start_database", rows, { host_id: null }) });
    expect(publicIp).toContain("<p>Database: orders-dev</p>");
    expect(publicIp).not.toContain("Legacy alias");
    expect(text(publicIp)).not.toContain("Host:");
  });

  it.each([
    ["add_google_cloud_profile", "Add this Google Cloud profile?", "Add profile", "The folder stays on this computer and never syncs."],
    ["change_google_cloud_profile", "Change the folder of this Google Cloud profile?", "Change folder", "The folder stays on this computer and never syncs."],
    ["remove_google_cloud_profile", "Remove this Google Cloud profile?", "Remove profile", "Requests expire after 120 seconds."],
  ])("words a %s request and names the profile instead of a host", (kind, title, button, note) => {
    const hidden = String.fromCharCode(0x202e);
    const settings: [string, string][] = [["gcloud folder", "/srv/gcloud/acme"], ["Active account", "ops@example.com"]];
    const html = renderReview({ request: proposal(kind, settings, { alias: `acme${hidden}`, host_id: null }) });
    const page = text(html);
    for (const said of [title, note, "The AI client cannot approve this request.", ...settings.flat()]) expect(page).toContain(said);
    expect(html).toContain("<p>Google Cloud profile: acme\u27e8U+202E\u27e9</p>");
    for (const other of ["Host:", "Resolved:", "Database:", "New record"]) expect(page).not.toContain(other);
    expect(disabled(html, button)).toBe(false);
    expect(html).toMatch(/<button[^>]*autofocus=""[^>]*>Deny</);
  });

  it("reveals hidden characters in the database's name", () => {
    const hidden = String.fromCharCode(0x202e);
    const html = renderReview({ request: proposal("create_database", rows, { alias: `orders${hidden}-dev` }) });
    expect(html).toContain("<p>Database: orders\u27e8U+202E\u27e9-dev</p>");
    expect(html).not.toContain(hidden);
  });

  it("still names the host and where it resolves for a command, a host, a tunnel and a transfer", () => {
    const other = (kind: string) => ({ ...request, command: "", host_proposal: { kind, settings: [] as [string, string][] } });
    for (const html of [renderReview(), ...["create_host", "update_host", "create_tunnel", "start_tunnel", "scp_upload"].map(kind => renderReview({ request: other(kind) }))]) {
      expect(html).toContain("Host: ");
      expect(html).toContain("Resolved: ");
      expect(html).not.toContain("Database: ");
    }
  });
});
