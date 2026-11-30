import { ChevronDown, Lock, LockKeyhole, LockOpen, TriangleAlert } from "lucide-react";
import { Popover } from "radix-ui";
import { Button } from "@/components/ui/button";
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

/** What a server's connection details say once the record's connection settings differ from those the session opened with. */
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

function routeLabel(database: SavedDatabase, route: RouteSummary): string {
  if (database.network === "public") return "Public IP";
  return route.alias ? "via " + revealHidden(route.alias) : HOST_UNAVAILABLE;
}

/** How a server's connection is encrypted, each with its icon and what it means, so that no state is told by colour alone. */
const TLS_LOOKS: Record<TlsState, { icon: typeof Lock; title: string }> = {
  verified: { icon: Lock, title: "The connection is encrypted and the server's certificate was checked." },
  unverified: { icon: LockOpen, title: "The connection is encrypted, but the server's certificate was not checked." },
  plain: { icon: TriangleAlert, title: "The connection is not encrypted." },
};

export type ConsoleStatusBarProps = {
  environment: DatabaseEnvironment;
  database: SavedDatabase | null;
  route: RouteSummary;
  /** The account the session signed in as; none until it has. */
  iamUser: string | null;
  /** The session's read-only mode; none until it is open. */
  readOnly: ReadOnlyMode | null;
  /** The read-only mode the tab asked for, which tells a server's console from Cloud SQL's before the session is open. */
  requested?: ReadOnlyMode | null;
  /** The grant line, for a database with a grant check whose grant has been read. */
  grant: DatabaseGrantLine | null;
  /** How a server's connection turned out once the session is open; none for Cloud SQL. */
  tls?: TlsState | null;
  /** Whether a server's record names other connection settings than those its session opened with; Cloud SQL's details do not say. */
  changed?: boolean;
  /** Reconnects the session with the record's settings, as the console's Reconnect does; offered beside the changed-settings notice. */
  onReconnect?: () => void;
};

/**
 * Whether a console is a server's: its record names a server, or, while the record is not listed, it runs (or asked to run) in
 * per-statement transactions, which only a server's console does.
 */
const isServer = ({ database, readOnly, requested = null }: Pick<ConsoleStatusBarProps, "database" | "readOnly" | "requested">) =>
  Boolean(database?.server) || (database === null && (readOnly ?? requested) === "transaction");

/**
 * What a server's connection details hold: `user@host:port · database` (the user the session signed in as once it is open, else the
 * record's), the host it goes through, how the connection is encrypted once it is open, and the read-only mode; `database` and `route`
 * are those the session opened with. When the record's connection settings changed since, it says so and offers to reconnect.
 */
function ServerDetails({ database, route, user, readOnly, tls, changed, onReconnect }: {
  database: SavedDatabase | null;
  route: RouteSummary;
  user: string | null;
  readOnly: ReadOnlyMode | null;
  tls: TlsState | null;
  changed: boolean;
  onReconnect?: () => void;
}) {
  const server = database?.server;
  const through = database !== null && routeHost(database) !== null;
  const look = tls === null ? null : TLS_LOOKS[tls];
  return <>
    <dl>
      {database && server && <><dt>Server</dt><dd>{revealHidden(`${user ?? server.user}@${serverAddress(database)} · ${database.default_database}`)}</dd></>}
      {through && <><dt>Route</dt><dd className="console-status-via">{route.alias ? `via ${revealHidden(route.alias)}` : HOST_UNAVAILABLE}</dd></>}
      {tls !== null && look && <><dt>Encryption</dt><dd>
        <span className="console-status-tls" data-tls={tls} title={look.title}><look.icon className="size-3" aria-hidden="true" />{tlsStateLabels[tls]}</span>
      </dd></>}
      {readOnly !== null && <><dt>Mode</dt><dd><span title={readOnlyTitle(readOnly)}>{readOnlyLabel(readOnly)}</span></dd></>}
    </dl>
    {changed && <div className="console-status-changed-row">
      <p className="console-status-changed"><TriangleAlert className="size-3" aria-hidden="true" />{SETTINGS_CHANGED}</p>
      {onReconnect && <Button size="sm" variant="outline" onClick={onReconnect}>Reconnect</Button>}
    </div>}
  </>;
}

/** What the Connection details popover holds for a session: exported so that a test can render it without opening the popover. */
export function ConnectionDetails(props: ConsoleStatusBarProps) {
  const { database, route, iamUser, readOnly, grant, tls = null, changed = false, onReconnect } = props;
  if (isServer(props)) return <ServerDetails database={database} route={route} user={iamUser} readOnly={readOnly} tls={tls} changed={changed} onReconnect={onReconnect} />;
  return <dl>
    {database && <>
      <dt>Instance</dt><dd>{revealHidden(database.instance)}</dd>
      <dt>Project</dt><dd>{revealHidden(database.project)}</dd>
    </>}
    <dt>IAM account</dt><dd>{iamUser ? revealHidden(iamUser) : "Not signed in"}</dd>
    {database && <><dt>Route</dt><dd>{routeLabel(database, route)}</dd></>}
    {grant && <><dt>Grant</dt><dd>{revealHidden(grant.text)}{grant.note && <p>{revealHidden(grant.note)}</p>}</dd></>}
  </dl>;
}

/**
 * The console's connection button in its toolbar: its environment and read-only mode, with the rest (the instance or server, the
 * account, the route, the grant, a server's encryption) in a Connection details popover. A server's button also warns, without being
 * opened, of a connection whose certificate was not checked or that is not encrypted, and of settings changed since the tab opened.
 * Its colors follow the environment.
 */
export function ConsoleStatusBar(props: ConsoleStatusBarProps) {
  const { environment, readOnly, grant, tls = null, changed = false } = props;
  const label = ENVIRONMENT_LABELS[environment];
  const lock = readOnly === null ? null : readOnlyLabel(readOnly);
  const server = isServer(props);
  const weakTls = server && tls !== null && tls !== "verified" ? tlsStateLabels[tls] : null;
  const settings = server && changed ? SETTINGS_CHANGED : null;
  return <div className="console-status" data-environment={environment}>
    {grant?.tone === "warning" && <span className="console-status-grant" title={grant.note}>{revealHidden(grant.text)}</span>}
    <Popover.Root>
      <Popover.Trigger asChild>
        <button type="button" className="console-status-trigger" data-mode={readOnly ?? undefined}
          aria-label={["Connection details", label, lock, weakTls, settings].filter(Boolean).join(", ")}>
          <span className="console-status-environment">{label}</span>
          {lock && <span className="console-lock" title={readOnly === null ? undefined : readOnlyTitle(readOnly)}>
            <LockKeyhole className="size-3" aria-hidden="true" />{lock}
          </span>}
          {weakTls && <span className="console-status-warning" data-tls={tls} title={tls === null ? undefined : TLS_LOOKS[tls].title}>
            <TriangleAlert className="size-3" aria-hidden="true" />{weakTls}
          </span>}
          {settings && <span className="console-status-warning" title={settings}><TriangleAlert className="size-3" aria-hidden="true" /></span>}
          <ChevronDown className="size-3" aria-hidden="true" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content className="console-connection-details" aria-label="Connection details" align="end" sideOffset={6} collisionPadding={8}>
          <ConnectionDetails {...props} />
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  </div>;
}
