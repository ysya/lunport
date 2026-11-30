import { Lock, LockKeyhole, LockOpen, TriangleAlert } from "lucide-react";
import type { DatabaseEnvironment } from "@/bindings/DatabaseEnvironment";
import type { ReadOnlyMode } from "@/bindings/ReadOnlyMode";
import { HOST_UNAVAILABLE, routeHost, serverAddress, tlsStateLabels, type DatabaseGrantLine, type RouteSummary, type SavedDatabase, type TlsState } from "@/lib/databases";
import { revealHidden } from "@/lib/reveal-hidden";

const ENVIRONMENT_LABELS: Record<DatabaseEnvironment, string> = { prod: "PROD", staging: "STAGING", dev: "DEV" };

/** What the read-only label of a server's console explains when pointed at. */
export const TRANSACTION_TITLE = "Each statement runs in its own read-only transaction. A determined statement can get around it; use a read-only database user for real protection.";

export function readOnlyLabel(mode: ReadOnlyMode): string {
  return mode === "locked" ? "Read-only (locked)" : "Read-only (not locked)";
}

/** What the read-only label explains when pointed at: only a server's per-statement transactions have something to add. */
export function readOnlyTitle(mode: ReadOnlyMode): string | undefined {
  return mode === "transaction" ? TRANSACTION_TITLE : undefined;
}

/** What a server's status bar says once the record's connection settings differ from those the session opened with. */
export const SETTINGS_CHANGED = "The database's settings changed. Reconnect to use them.";

/** What a server session depends on: where the server is, who signs in, the database, the host it goes through, the encryption, the CA and the options. */
const sessionSettings = (database: SavedDatabase) => {
  const server = database.server;
  return JSON.stringify([server?.host, server?.port, server?.user, database.default_database, routeHost(database), server?.tls, server?.ca_pem ?? "", server?.options ?? ""]);
};

/** Whether the record `now` names other connection settings than `openedWith`, the record the session opened with; a record missing on either side is not a change. */
export function settingsChanged(openedWith: SavedDatabase | null, now: SavedDatabase | null): boolean {
  return openedWith !== null && now !== null && sessionSettings(openedWith) !== sessionSettings(now);
}

/** How the console reaches the instance: its public IP, or the library host it goes through. */
function routeLabel(database: SavedDatabase, route: RouteSummary): string {
  if (database.network === "public") return "Public IP";
  return route.alias ? `via ${revealHidden(route.alias)}` : HOST_UNAVAILABLE;
}

/** How a server's connection is encrypted, each with its icon and what it means, so that no state is told by colour alone. */
const TLS_LOOKS: Record<TlsState, { icon: typeof Lock; title: string }> = {
  verified: { icon: Lock, title: "The connection is encrypted and the server's certificate was checked." },
  unverified: { icon: LockOpen, title: "The connection is encrypted, but the server's certificate was not checked." },
  plain: { icon: TriangleAlert, title: "The connection is not encrypted." },
};

/**
 * The line under the console of a database on a server: its environment, `user@host:port · database` (the user the session signed in as
 * once it is open, else the record's), the host it goes through, how the connection is encrypted once it is open, and the read-only mode;
 * `database` and `route` are those the session opened with. When the record's connection settings changed since, it says so.
 */
function ServerStatusBar({ environment, database, route, user, readOnly, tls, changed }: {
  environment: DatabaseEnvironment;
  database: SavedDatabase | null;
  route: RouteSummary;
  user: string | null;
  readOnly: ReadOnlyMode;
  tls: TlsState | null;
  changed: boolean;
}) {
  const server = database?.server;
  const through = database !== null && routeHost(database) !== null;
  const look = tls === null ? null : TLS_LOOKS[tls];
  return <footer className="console-status" data-environment={environment} aria-label="Console status">
    <span className="console-status-environment">{ENVIRONMENT_LABELS[environment]}</span>
    {database && server && <span>{revealHidden(`${user ?? server.user}@${serverAddress(database)} · ${database.default_database}`)}</span>}
    {through && <span className="console-status-via">{route.alias ? `via ${revealHidden(route.alias)}` : HOST_UNAVAILABLE}</span>}
    {tls !== null && look && <span className="console-status-tls" data-tls={tls} title={look.title}>
      <look.icon className="size-3" aria-hidden="true" />{tlsStateLabels[tls]}
    </span>}
    <span title={readOnlyTitle(readOnly)}>{readOnlyLabel(readOnly)}</span>
    {changed && <span className="console-status-changed"><TriangleAlert className="size-3" aria-hidden="true" />{SETTINGS_CHANGED}</span>}
  </footer>;
}

/**
 * The line under a console: its environment, the instance, the account signed in, the read-only mode, the grant when the database
 * needs one, and the route. Its colors follow the environment. A database on a server has a line of its own (`ServerStatusBar`); a console
 * whose database is not listed yet is taken for a server's when it runs in per-statement transactions, which only a server's does.
 */
export function ConsoleStatusBar({ environment, database, route, iamUser, readOnly, grant, tls = null, changed = false }: {
  environment: DatabaseEnvironment;
  database: SavedDatabase | null;
  route: RouteSummary;
  /** The account the session signed in as; none until it has. */
  iamUser: string | null;
  readOnly: ReadOnlyMode;
  /** The grant line, for a database with a grant check whose grant has been read. */
  grant: DatabaseGrantLine | null;
  /** How a server's connection turned out once the session is open; none for Cloud SQL. */
  tls?: TlsState | null;
  /** Whether a server's record names other connection settings than those its session opened with; Cloud SQL's line does not say. */
  changed?: boolean;
}) {
  if (database?.server || (database === null && readOnly === "transaction")) {
    return <ServerStatusBar environment={environment} database={database} route={route} user={iamUser} readOnly={readOnly} tls={tls} changed={changed} />;
  }
  return <footer className="console-status" data-environment={environment} aria-label="Console status">
    <span className="console-status-environment">{ENVIRONMENT_LABELS[environment]}</span>
    {database && <span>{revealHidden(`${database.instance} · ${database.project}`)}</span>}
    {iamUser && <span>{revealHidden(`${iamUser} · IAM`)}</span>}
    <span>{readOnlyLabel(readOnly)}</span>
    {grant && <span className="console-status-grant" data-tone={grant.tone} title={grant.note}>
      <LockKeyhole className="size-3" aria-hidden="true" />{revealHidden(grant.text)}
    </span>}
    {database && <span className="console-status-route">{routeLabel(database, route)}</span>}
  </footer>;
}
