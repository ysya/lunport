import { queryOptions, type QueryClient } from "@tanstack/react-query";
import { referenceInvoke } from "./ipc";
import { firstHop, grantHeld, isProjectId, pamStatusOptions, transportFor, tunnelGrantLine, type PamCheck, type PamStatusView } from "./transports";
import type { RecordOverview } from "./records";
import { revealHidden } from "./reveal-hidden";
import { errorMessage } from "./utils";
import type { SavedDatabase } from "@/bindings/SavedDatabase";
import type { DatabaseView } from "@/bindings/DatabaseView";
import type { DatabaseLive } from "@/bindings/DatabaseLive";
import type { DatabasePhase } from "@/bindings/DatabasePhase";
import type { DatabaseEnvironment } from "@/bindings/DatabaseEnvironment";
import type { DatabaseEngine } from "@/bindings/DatabaseEngine";
import type { DatabaseStep } from "@/bindings/DatabaseStep";
import type { InstanceSummary } from "@/bindings/InstanceSummary";
import type { UnlockMethod } from "@/bindings/UnlockMethod";
import type { DatabaseKind } from "@/bindings/DatabaseKind";
import type { TlsMode } from "@/bindings/TlsMode";
import type { TlsState } from "@/bindings/TlsState";
import type { PasswordState } from "@/bindings/PasswordState";
import type { ParsedDatabaseUrl } from "@/bindings/ParsedDatabaseUrl";
import type { ConnectionTest } from "@/bindings/ConnectionTest";
import type { EarlierConnectionsStatus } from "@/bindings/EarlierConnectionsStatus";
export type { SavedDatabase, DatabaseView, DatabaseLive, DatabasePhase, DatabaseStep, DatabaseEnvironment, InstanceSummary, UnlockMethod };
export type { DatabaseKind, TlsMode, TlsState, PasswordState, ParsedDatabaseUrl, ConnectionTest, EarlierConnectionsStatus };

export const databasesKey = ["databases"] as const;
export const listDatabases = () => referenceInvoke<DatabaseView[]>("databases_list");
/** The saved databases and what this device runs for them, read when the page opens and every 1.5 seconds while it stays open. */
export const databasesQuery = queryOptions({ queryKey: databasesKey, queryFn: listDatabases, refetchInterval: 1500 });
/** Saves the database (a new one when its id is empty) and answers it as the list shows it from then on: pass that as the next `expected`. */
export const saveDatabase = (database: SavedDatabase, expected: SavedDatabase | null) => referenceInvoke<SavedDatabase>("databases_save", { database, expected });
export const deleteDatabase = (expected: SavedDatabase) => referenceInvoke<void>("databases_delete", { expected });
/** Offers the database on its local port. */
export const startDatabase = (id: string) => referenceInvoke<void>("databases_start", { id });
/** Closes the database's local port and its connections. */
export const stopDatabase = (id: string) => referenceInvoke<void>("databases_stop", { id });
/** Opens the Request-a-grant window for the grant the database needs and answers when the grant is active, or fails with the sentence of why not. */
export const requestDatabaseGrant = (id: string) => referenceInvoke<void>("databases_request_grant", { id });
/** Opens the Request-a-grant window for the grant the host the database is reached through needs, and answers when the grant is active, or fails with the sentence of why not. */
export const requestRouteGrant = (id: string) => referenceInvoke<void>("databases_request_route_grant", { id });
/** The password apps sign in to the database's local port with; the first ask makes it, so it is there before the database starts. */
export const databasePassword = (id: string) => referenceInvoke<string>("databases_port_password", { id });
/** Replaces the port's password and answers the new one. Connections that are open go on; new ones need it. */
export const rotateDatabasePassword = (id: string) => referenceInvoke<string>("databases_rotate_port_password", { id });
/** How this computer confirms an unlock: "system" asks for Touch ID or the Mac's password itself; "dialog" needs the page's own confirmation first. */
export const unlockMethod = () => referenceInvoke<UnlockMethod>("os_unlock_method");
/** Unlocks writes on a running prod database's local port for 15 minutes and answers when they lock again, in milliseconds since the Unix epoch. Pass `confirmedInApp` once the page's own dialog was confirmed; where the system asks, it is not enough. */
export const unlockDatabaseWrites = (id: string, confirmedInApp: boolean) => referenceInvoke<number>("databases_unlock_writes", { id, confirmedInApp });
/** Locks writes on the database's local port again before the 15 minutes are up. */
export const lockDatabaseWrites = (id: string) => referenceInvoke<void>("databases_lock_writes", { id });
/** Closes the database's idle locked connections, so that their apps connect again (unlocked while writes are), and answers how many it closed. */
export const reconnectLockedConnections = (id: string) => referenceInvoke<number>("databases_reconnect_locked", { id });

/**
 * A database as the New database and Edit database dialog holds it while it is filled in. A new one has no environment until the person
 * chooses one, since nothing tells Lunport whether it is prod; a saved one always has its own.
 */
export type DatabaseDraft = Omit<SavedDatabase, "environment"> & { environment: DatabaseEnvironment | null };

/** A database to fill in: PostgreSQL over the public address, with no environment chosen yet, offered on no local port. */
export function newDatabase(): DatabaseDraft {
  return {
    id: "",
    name: "",
    engine: "postgres",
    project: "",
    region: "",
    instance: "",
    environment: null,
    network: "public",
    account: null,
    default_database: "postgres",
    pam: null,
    local_port: null,
  };
}

/** What Cloud SQL calls the instance: `project:region:instance`. */
export function connectionName(d: Pick<SavedDatabase, "project" | "region" | "instance">): string {
  return `${d.project}:${d.region}:${d.instance}`;
}

/** The three parts of a pasted connection name, each trimmed, or null when the text is not exactly three parts with something in each. Their values are judged when the database is saved. */
export function parseConnectionName(text: string): { project: string; region: string; instance: string } | null {
  const parts = text.split(":").map((part) => part.trim());
  if (parts.length !== 3 || parts.some((part) => part === "")) return null;
  const [project, region, instance] = parts;
  return { project, region, instance };
}

/**
 * The PostgreSQL instances `account` (none: gcloud's active account) can list in `project`, for the New database dialog's picker. Read
 * once the project reads as one, and kept for a minute. Not retried, and read even when the webview thinks it is offline, as the
 * accounts are: the answer comes from this app's backend, which says in its own sentence when Google cannot be reached or the Cloud SQL
 * Admin API is not enabled in the project.
 */
export const databaseInstancesQuery = (account: string | null, project: string) =>
  queryOptions({
    queryKey: ["gcp", "sql-instances", account, project],
    queryFn: () => referenceInvoke<InstanceSummary[]>("databases_list_instances", { account, project }),
    enabled: isProjectId(project),
    staleTime: 60_000,
    retry: false,
    networkMode: "always",
  });

/** The first local port from 6543 up that none of `used` holds: what the editor proposes when a database is offered to other apps. */
export function suggestPort(used: number[]): number {
  const taken = new Set(used);
  let port = 6543;
  while (taken.has(port)) port += 1;
  return port;
}

/** The databases of `rows` other than the one with identity `id`, which hold the ports its editor must not propose. A new database has no row of its own. */
export const otherDatabases = (rows: DatabaseView[], id: string): SavedDatabase[] => rows.filter((row) => row.database.id !== id).map((row) => row.database);

/** The query key of the grant a database needs, under the keys of the hosts' grants. */
export const databasePamStatusKey = (id: string) => ["gcp", "pam-status", "database", id] as const;
/** A database's grant as its row keeps it: read when the row shows, and kept as a host's grant is (`pamStatusOptions`). */
export const databasePamStatusQuery = (id: string) =>
  queryOptions({
    queryKey: databasePamStatusKey(id),
    queryFn: () => referenceInvoke<PamStatusView>("databases_pam_status", { id }),
    ...pamStatusOptions,
  });

/** The library host `d` is reached through: its `via_host` over its private IP; none for a database on its public IP. */
export function routeHost(d: Pick<SavedDatabase, "network" | "via_host">): string | null {
  return d.network === "private" ? (d.via_host ?? null) : null;
}

/** The grant the host a database is reached through asks for: the host to read it for, the alias of the host the database goes through, and the grant check. */
export type RouteHostGrant = { hostId: string; alias: string; pam: PamCheck };

/**
 * The grant the host `database` is reached through needs. A connection to a host applies the Google Cloud IAP route of its first hop only
 * (`firstHop`), so the grant is that route's grant check and is read for that hop, while the alias is the one of the host the database
 * names. None for a database on its public address, for a host this computer has not got (or whose jump hosts go round in a circle),
 * and for a first hop with no route or a route with no grant check.
 */
export function routeHostGrant(overview: RecordOverview, database: SavedDatabase): RouteHostGrant | null {
  const via = routeHost(database);
  const host = via ? overview.hosts.find((candidate) => candidate.id === via) : undefined;
  if (!host) return null;
  const hostId = firstHop(overview, host.id);
  const pam = transportFor(overview, hostId)?.kind.pam;
  return hostId && pam ? { hostId, alias: host.payload.alias, pam } : null;
}

/** Whether a password saved for this database reaches the person's other devices: the library holds the database. */
export const passwordSyncs = (row: { synced: boolean } | null, overview: RecordOverview): boolean =>
  row ? row.synced : overview.central_mode === true && Boolean(overview.account);

/** A library host a database can be reached through: its identity and its alias. */
export type JumpHost = { id: string; alias: string };
const byAlias = (a: JumpHost, b: JumpHost) => a.alias.localeCompare(b.alias) || a.id.localeCompare(b.id);

/** Every host of the library, as the editor's Route field offers them: by alias, then by id. */
export function libraryHosts(overview: RecordOverview): JumpHost[] {
  return overview.hosts.map((host) => ({ id: host.id, alias: host.payload.alias })).sort(byAlias);
}

/**
 * The hosts an instance of `project` without a public IP is reached through unless another is chosen: those whose own Google Cloud IAP
 * route is in that project (a host reached through another one is judged by its own route, not its first hop's), by alias, then by id.
 */
export function jumpHostCandidates(overview: RecordOverview, project: string): JumpHost[] {
  return libraryHosts(overview).filter((host) => {
    const route = transportFor(overview, host.id)?.kind;
    return route?.type === "gcp_iap" && route.project === project;
  });
}

/** What the page shows of the way to a database: the alias of the host it goes through, and whether that way begins with IAP. */
export type RouteSummary = { alias: string | null; iap: boolean };

/**
 * The way to `database`: the alias of the host it is reached through, none for a database on its public IP and for a host this computer
 * has not got; and whether the connection to that host begins with a Google Cloud IAP route, which is the route of its first hop
 * (`firstHop`), the only hop a route applies to.
 */
export function routeSummary(overview: RecordOverview, database: SavedDatabase): RouteSummary {
  const via = routeHost(database);
  const host = via === null ? undefined : overview.hosts.find((candidate) => candidate.id === via);
  if (!host) return { alias: null, iap: false };
  return { alias: host.payload.alias, iap: transportFor(overview, firstHop(overview, host.id))?.kind.type === "gcp_iap" };
}

/** What the page says of a host a database is reached through that is not in the library. */
export const HOST_UNAVAILABLE = "Host unavailable";

/** What a database's row says while it starts, by the step its start is at; `alias` is the host it is reached through, when known. */
export function stepSentence(step: DatabaseStep, alias: string | null): string {
  switch (step) {
    case "grant":
      return "Requesting grant…";
    case "connect":
      return alias === null ? "Connecting through the host…" : `Connecting through ${alias}…`;
    case "certificate":
      return "Getting the Cloud SQL certificate…";
  }
}

/** How far a start got along a part of the way: not yet, now, past it, or failed there. */
export type RoutePartState = "idle" | "active" | "done" | "failed";
/** One part of the way to a database, as its card draws it. */
export type RoutePart = { label: string; state: RoutePartState };

/**
 * Where each part of the way sits among the steps of a start: Lunport asks for the grant, IAP and the host are the connect step, the
 * instance's address is fetched between that step and the certificate, and Cloud SQL is reached with the certificate.
 */
const STEP_AT: Record<DatabaseStep, number> = { grant: 0, connect: 1, certificate: 3 };
const ADDRESS_AT = 2;

/**
 * The way to `database`, part by part: Lunport; IAP when the way to the host begins with it (`route.iap`); the host (`route.alias`, or
 * `HOST_UNAVAILABLE` for one this computer has not got) for a database reached through one; the instance's address once a start fetched
 * it, else which address it is; and Cloud SQL, with TLS and IAM sign-in. A running database has gone the whole way. A starting one is at
 * the part of its step, past the parts before it; one that failed failed there, or at Lunport when no step was reached. In every other
 * phase no part is under way. The address is not kept: once it is cleared (a refused dial, a grant that ended) the part says which
 * address it is again, until a connection fetches it anew.
 */
export function routeParts(database: SavedDatabase, live: DatabaseLive, route: RouteSummary): RoutePart[] {
  const through = routeHost(database) !== null;
  const parts: [string, number][] = [
    ["Lunport", STEP_AT.grant],
    ...(through && route.iap ? [["IAP", STEP_AT.connect] as [string, number]] : []),
    ...(through ? [[route.alias ?? HOST_UNAVAILABLE, STEP_AT.connect] as [string, number]] : []),
    [live.address ?? (through ? "Private IP" : "Public IP"), ADDRESS_AT],
    ["Cloud SQL (TLS, IAM)", STEP_AT.certificate],
  ];
  const state = (at: number): RoutePartState => {
    if (live.phase === "running") return "done";
    if (live.phase === "starting" && live.step) return at < STEP_AT[live.step] ? "done" : at === STEP_AT[live.step] ? "active" : "idle";
    if (live.phase === "error") {
      const failedAt = STEP_AT[live.step ?? "grant"];
      return at < failedAt ? "done" : at === failedAt ? "failed" : "idle";
    }
    return "idle";
  };
  return parts.map(([label, at]) => ({ label, state: state(at) }));
}

/** How a phase reads in the Status column. */
export const databasePhases: Record<DatabasePhase, string> = { stopped: "Stopped", starting: "Starting", running: "Running", stopping: "Stopping", error: "Failed" };
const engines: Record<DatabaseEngine, string> = { postgres: "PostgreSQL", mysql: "MySQL", sqlite: "SQLite" };

/** Whether the database's port is starting, running or stopping on this computer: it is not changed then. */
export const databaseBusy = (row: DatabaseView) => ["starting", "running", "stopping"].includes(row.live.phase);

/**
 * Where the database comes from, as the row names it: `PostgreSQL · project · region · instance` for a Cloud SQL instance,
 * `user@host:port · database` for a server, and ` · via {alias}` after it for a database reached through a host whose alias is known.
 */
export function databaseRoute(d: SavedDatabase, alias?: string | null): string {
  const place = d.server ? `${d.server.user}@${serverAddress(d)} · ${d.default_database}` : `${engines[d.engine]} · ${d.project} · ${d.region} · ${d.instance}`;
  return routeHost(d) !== null && alias != null ? `${place} · via ${alias}` : place;
}

/** The port apps reach the database on: the one that runs, else the one saved; none for a database that is not offered on a port. */
export const databasePort = (row: DatabaseView): number | null => row.live.port ?? row.database.local_port;

/** Where apps reach the database on this computer: the port that runs, else the one saved; "Not shared" for a database with none. */
export function localAddress(row: DatabaseView): string {
  const port = databasePort(row);
  return port === null ? "Not shared" : `127.0.0.1:${port}`;
}

/** Whether the page has connection details to give for the database: it is offered on a port, and its record is not gone. */
export const hasConnectionDetails = (row: DatabaseView): boolean => !row.removed && databasePort(row) !== null;

/** What the address names as the database user while no Google account is known. Lunport signs in as the real user whatever an app sends. */
export const UNKNOWN_IAM_USER = "your-google-account";
const SERVICE_ACCOUNT_SUFFIX = ".gserviceaccount.com";

/**
 * The database user the address names, as the backend names the IAM user of an account: the email, and for a service account the email
 * without a trailing `.gserviceaccount.com`. The account is the database's own, else the one gcloud is signed in as (`active`); with
 * neither known it is `UNKNOWN_IAM_USER`, so that the address still copies.
 */
export function iamUserFor(account: string | null, active: string | null): string {
  const email = account ?? active;
  if (!email) return UNKNOWN_IAM_USER;
  return email.endsWith(SERVICE_ACCOUNT_SUFFIX) ? email.slice(0, -SERVICE_ACCOUNT_SUFFIX.length) : email;
}

/**
 * The address apps connect to: `postgresql://user@127.0.0.1:port/database`, with the user and the database encoded. It holds no password:
 * that is copied on its own. The database must have a local port (`hasConnectionDetails`); the card draws no address for one without.
 */
export const connectionUrl = (db: SavedDatabase, iamUser: string): string =>
  `postgresql://${encodeURIComponent(iamUser)}@127.0.0.1:${db.local_port}/${encodeURIComponent(db.default_database)}`;

/**
 * The address a JDBC app connects to on `port`: `jdbc:postgresql://127.0.0.1:port/database?user=user`, with the database and the user
 * percent-encoded, since pgJDBC requires reserved characters such as `@` encoded. Like `connectionUrl` it holds no password.
 */
export const jdbcUrl = (db: SavedDatabase, port: number, iamUser: string): string =>
  `jdbc:postgresql://127.0.0.1:${port}/${encodeURIComponent(db.default_database)}?user=${encodeURIComponent(iamUser)}`;

/**
 * How many whole seconds of the writable window are left at `now`, rounded up so that the last part of a second still counts as one
 * (the countdown never reads zero while writes are on). None while writes are locked, once the window has ended, and for a time that
 * is not one. Both times are in milliseconds since the Unix epoch.
 */
export function writableSecondsLeft(untilMs: number | null, now: number): number | null {
  if (untilMs === null || !(untilMs > now)) return null;
  return Math.ceil((untilMs - now) / 1000);
}

/** The time left of the writable window as `mm:ss`, such as `14:59`; none while writes are locked or once the window has ended. */
export function writableLeft(untilMs: number | null, now: number): string | null {
  const seconds = writableSecondsLeft(untilMs, now);
  if (seconds === null) return null;
  return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}

/** The id of the card that holds a database's connection details, which the button that shows or hides it controls. */
export const databaseDetailsId = (databaseId: string) => `database-details-${databaseId}`;

/** The connections open through the port, as the Status column counts them. */
export const connectionsLine = (count: number) => `${count} active connection${count === 1 ? "" : "s"}`;

/** How long before a grant ends a database's row starts to warn that it is ending. */
export const GRANT_ENDING_SOON_MS = 5 * 60_000;

/** What a database's row says of its grant, how it is drawn, whether it offers Request grant and what else it says under the line. */
export type DatabaseGrantLine = {
  text: string;
  /** `held`: in force; `warning`: missing or about to end; `plain`: nothing to act on (waiting for an approver, could not be checked). */
  tone: "held" | "warning" | "plain";
  request: boolean;
  note?: string;
};

/**
 * The grant line of a database whose grant check is `pam`, from the grant that was read. A held grant reads as a tunnel's row says it
 * (`tunnelGrantLine`) until it has `GRANT_ENDING_SOON_MS` left, then as how many minutes are left, rounded up, in the warning color.
 * PAM takes no request with the scope of a grant that is still active, so a grant that is held offers no request, however little
 * time it has left: the line says that a new one can be requested when it ends. A grant that is missing, or whose end has passed (so it
 * is no longer held), is in the warning color and offers the request. One that waits for its approver, or could not be read, offers
 * none: PAM refuses a second request while one waits, and a read that failed says why.
 */
export function databaseGrantLine(status: PamStatusView, pam: PamCheck, now = Date.now()): DatabaseGrantLine {
  const text = tunnelGrantLine(status, pam, now);
  if (grantHeld(status, now)) {
    const left = status.state === "active" && status.active_until_ms != null ? status.active_until_ms - now : null;
    if (left !== null && left <= GRANT_ENDING_SOON_MS) {
      return { text: `Grant ends in ${Math.ceil(left / 60_000)} min`, tone: "warning", request: false, note: "You can request a new grant when this one ends." };
    }
    return { text, tone: "held", request: false };
  }
  const missing = status.state !== "approval_awaited" && status.state !== "error";
  return { text, tone: missing ? "warning" : "plain", request: missing };
}

/**
 * Runs one change the Databases page makes and answers the sentence it failed with, or null. Whatever came of it the list is read
 * again: a delete can fail once the record is already gone (its password could not be removed from the keychain), and a row that still
 * showed the deleted database would only be refused when tried again.
 */
export async function runDatabaseAction(client: QueryClient, run: () => Promise<void>): Promise<string | null> {
  try {
    await run();
    return null;
  } catch (failure) {
    return revealHidden(errorMessage(failure));
  } finally {
    await client.invalidateQueries({ queryKey: databasesKey, refetchType: "all" });
  }
}

// ---- Databases on a server ----

/** What a saved database is, as its fields say: a SQLite file when it has a file, a MySQL or PostgreSQL server when it has a server, else a Cloud SQL instance. */
export const databaseKind = (d: SavedDatabase): DatabaseKind =>
  d.file ? "sqlite" : d.server ? (d.engine === "mysql" ? "mysql" : "postgres") : "cloud_sql";

/** How each kind of database is named. */
export const kindLabels: Record<DatabaseKind, string> = { cloud_sql: "Cloud SQL", postgres: "PostgreSQL", mysql: "MySQL / MariaDB", sqlite: "SQLite" };
/** How each TLS mode of a server is named. */
export const tlsLabels: Record<TlsMode, string> = { disable: "Off", prefer: "Prefer", require: "Require", verify_ca: "Verify CA", verify_full: "Verify full" };
/** How a connection to a server turned out, as the page says it. */
export const tlsStateLabels: Record<TlsState, string> = { verified: "TLS · verified", unverified: "TLS · not verified", plain: "Not encrypted" };
/** The words libpq's `sslmode` has for each TLS mode. */
const sslModes: Record<TlsMode, string> = { disable: "disable", prefer: "prefer", require: "require", verify_ca: "verify-ca", verify_full: "verify-full" };

/**
 * A server database to fill in: reached directly, with no environment chosen yet, on the engine's usual port, TLS when the server offers
 * it, and none of Cloud SQL's fields. Its id is empty until it is saved, as a new Cloud SQL database's is.
 */
export function newServerDatabase(engine: "postgres"): DatabaseDraft {
  return {
    id: "",
    name: "",
    engine,
    project: "",
    region: "",
    instance: "",
    environment: null,
    network: "public",
    account: null,
    default_database: "",
    pam: null,
    local_port: null,
    server: { host: "", port: 5432, user: "", tls: "prefer" },
  };
}

/** The host as a URL names it: an IPv6 address in brackets. */
const urlHost = (host: string) => (host.includes(":") && !host.startsWith("[") ? `[${host}]` : host);

/** Where the server is: `host:port`, such as `db.example.com:5432`; empty for a database that is not on a server. */
export const serverAddress = (d: SavedDatabase): string => (d.server ? `${urlHost(d.server.host)}:${d.server.port}` : "");

/**
 * The address apps connect to the server with: `postgresql://user@host:port/database`, the user and the database percent-encoded, and
 * `?sslmode=` after it when the TLS mode is not libpq's default, `prefer`. It never holds a password, which is not one of its arguments.
 * Empty for a database that is not on a server.
 */
export function serverUrl(d: SavedDatabase): string {
  if (!d.server) return "";
  const url = `postgresql://${encodeURIComponent(d.server.user)}@${serverAddress(d)}/${encodeURIComponent(d.default_database)}`;
  return d.server.tls === "prefer" ? url : `${url}?sslmode=${sslModes[d.server.tls]}`;
}

/** Reads a pasted PostgreSQL connection URL into the editor's fields, the password it carried among them. Nothing is saved and nothing connects. */
export const parseDatabaseUrl = (text: string) => referenceInvoke<ParsedDatabaseUrl>("databases_parse_url", { text });
/**
 * Tests the draft `database` as it is filled in: reaches the server, negotiates TLS, signs in and closes, saving and remembering nothing.
 * The draft must carry an environment, since the backend takes it as a saved database. Without `password` it signs in with the one this
 * device holds for the saved database, or with none. `testId` names the test for `cancelDatabaseTest`.
 */
export const testDatabase = (testId: string, database: SavedDatabase, password: string | null) =>
  referenceInvoke<ConnectionTest>("databases_test", { testId, database, password });
/** Cancels the connection test `testId`; it then fails with "The test was cancelled." */
export const cancelDatabaseTest = (testId: string) => referenceInvoke<void>("databases_cancel_test", { testId });
/** The query key of the password state of a saved server, under the databases' key so that every change the page makes reads it again. */
export const loginStateKey = (id: string) => [...databasesKey, "login", id] as const;
/** Whether this device has a password to sign in to the saved server with, and whether it still belongs to the server the record names. */
export const loginState = (id: string) => referenceInvoke<PasswordState>("databases_login_state", { id });
/**
 * What became of the PostgreSQL connections an earlier version kept on this device, in this run of Lunport: read when the Databases
 * page opens, and every three seconds while something waits, so that the page's notice goes once they are imported. Under the databases'
 * key so that every change the page makes reads it again.
 */
export const earlierConnectionsQuery = queryOptions({
  queryKey: [...databasesKey, "earlier-connections"] as const,
  queryFn: () => referenceInvoke<EarlierConnectionsStatus>("databases_earlier_connections"),
  refetchInterval: (query) => (query.state.data ?? "none") === "none" ? false : 3000,
});
/** What the Databases page says while connections of an earlier version wait to be imported; nothing when none waits. */
export const earlierConnectionsNotice = (status: EarlierConnectionsStatus | undefined): string | null =>
  status === "waiting_for_sync" ? "PostgreSQL connections saved in an earlier version of Lunport are imported once this device has synced."
  : status === "left" ? "Some PostgreSQL connections saved in an earlier version of Lunport could not be imported. Lunport tries again the next time it starts."
  : null;
/** What the Databases page says beside its search of what syncs: the records do, and a local port is started on each device by itself. */
export const databasesSyncHint = (account: boolean): string =>
  account ? "Databases sync · Local ports start separately on each device" : "Databases sync when you connect an account";
/** Keeps the password the saved server is signed in to with: in the keychain with `save`, else in memory until Lunport quits. */
export const setLogin = (id: string, password: string, save: boolean) => referenceInvoke<void>("databases_set_login", { id, password, save });
/** Lets go of the password the saved server is signed in to with, remembered or saved. */
export const forgetLogin = (id: string) => referenceInvoke<void>("databases_forget_login", { id });
