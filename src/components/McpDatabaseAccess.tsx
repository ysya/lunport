import { useEffect, useRef, useState, type Ref } from "react";
import { useQuery } from "@tanstack/react-query";
import { Database } from "lucide-react";
import type { McpStatus } from "@/bindings/McpStatus";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { EnvironmentBadge, KindBadge } from "@/components/records/DatabaseBadges";
import { databaseKind, databasesQuery, routeHost, serverAddress, type DatabaseView, type SavedDatabase } from "@/lib/databases";
import { mcpGroupKey, mcpHostGroups, useSetMcpDatabaseAllowed } from "@/lib/mcp";
import type { RecordOverview } from "@/lib/records";
import { revealHidden } from "@/lib/reveal-hidden";
import { settingsSectionId } from "@/lib/settings-navigation";

/** What a read-only query on a PostgreSQL connection promises, said once AI tools may run SQL on it. */
const READ_ONLY_SENTENCE = "Read queries run in read-only transactions. That stops a statement's own writes, but not everything a statement can do, so use a database user that can only read.";

/** What a PostgreSQL connection's row says about its password, whether or not AI tools may run SQL on it. */
const NO_PASSWORD_SENTENCE = "SQL runs over Lunport's own connection to the server; no password is shared.";

/** Whether AI tools can be granted direct SQL on the database: a Cloud SQL database or a PostgreSQL connection, not a MySQL server or a SQLite file. */
const grantable = (database: SavedDatabase) => {
  const kind = databaseKind(database);
  return kind === "cloud_sql" || kind === "postgres";
};

/** Whether the search `needle` (lower case) is in the database's name, server address, project or instance. */
export function databaseAccessMatches(database: SavedDatabase, needle: string): boolean {
  return [database.name, serverAddress(database), database.project, database.instance].join(" ").toLowerCase().includes(needle);
}

/**
 * The AI access of one database: its direct SQL grant, the local port of a Cloud SQL database (a PostgreSQL connection has none), and the
 * host it is reached through, which must be allowed as well. Under a PostgreSQL connection whose grant is on, what read-only means there.
 */
export function McpDatabaseAccessSummary({ row, overview, status }: {
  row: Pick<DatabaseView, "database" | "blocked">;
  overview: RecordOverview;
  status?: McpStatus;
}) {
  const { database } = row;
  const hostId = routeHost(database);
  const host = hostId ? overview.hosts.find((entry) => entry.id === hostId) : undefined;
  const privateRoute = database.network === "private";
  const directHost = host && status?.allowed_hosts.includes(host.id);
  const group = host && status && mcpHostGroups(overview, host)
    .find((entry) => status.allowed_groups.includes(mcpGroupKey(entry.scope, entry.id)));
  const routeAllowed = !privateRoute || directHost || group;
  const sqlGrant = status?.allowed_databases?.includes(database.id);
  const blocked = !status ? "Status unavailable" : !status.enabled ? "Paused"
    : privateRoute && !host ? "Route unavailable" : !routeAllowed ? "Blocked by route" : null;
  const sql = !status ? "Status unavailable" : !sqlGrant ? "Not granted" : blocked ?? "Allowed";
  const port = database.local_port === null ? "No port configured"
    : blocked ?? (row.blocked ? "Needs sync review to start" : "Allowed");
  const source = directHost ? "Host grant" : group ? "Group " + revealHidden(group.payload.name) : "Host access required";
  const kind = databaseKind(database);
  const cloudSql = kind === "cloud_sql";
  // A server reached directly is named by its address already; only Cloud SQL has a public IP to name.
  const route = host ? "Via " + revealHidden(host.payload.alias) + (status ? " · " + source : "")
    : privateRoute ? "Route host unavailable" : cloudSql ? "Public IP" : null;

  return <div className="space-y-1.5 text-xs">
    <dl className="flex flex-wrap gap-x-5 gap-y-1">
      <div><dt className="text-muted-foreground">Direct SQL</dt><dd className="font-medium">{sql}</dd></div>
      {cloudSql && <div><dt className="text-muted-foreground">Local port</dt><dd className="font-medium">{port}</dd></div>}
    </dl>
    {route && <p className="break-words text-muted-foreground">{route}</p>}
    {kind === "postgres" && <p className="text-muted-foreground">{NO_PASSWORD_SENTENCE}</p>}
    {kind === "postgres" && sqlGrant && <p className="text-muted-foreground">{READ_ONLY_SENTENCE}</p>}
  </div>;
}

/**
 * One database in the list, with the switch that grants or withdraws its direct SQL through `setAllowed`. A Cloud SQL database is named by
 * its instance and project, a PostgreSQL connection by its server's address and its kind. No hooks: exported for the tests.
 */
export function McpDatabaseAccessRow({ row, overview, status, selected, busy, setAllowed, itemRef }: {
  row: DatabaseView;
  overview: RecordOverview;
  status?: McpStatus;
  selected: boolean;
  busy: boolean;
  setAllowed: (change: { id: string; allowed: boolean }) => void;
  itemRef?: Ref<HTMLLIElement>;
}) {
  const { database } = row;
  const name = revealHidden(database.name);
  const server = databaseKind(database) !== "cloud_sql";
  return <li
    ref={itemRef}
    tabIndex={selected ? -1 : undefined}
    className="flex flex-wrap items-start justify-between gap-3 px-4 py-3 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring data-[target=true]:bg-primary/5"
    data-target={selected || undefined}
  >
    <div className="min-w-44 flex-1 space-y-1.5">
      <h3 className="flex flex-wrap items-center gap-2 break-words text-sm font-medium">
        <Database className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />{name}
        <EnvironmentBadge environment={database.environment} />
      </h3>
      {server
        ? <p className="flex flex-wrap items-center gap-2 break-words text-xs text-muted-foreground">{revealHidden(serverAddress(database))}<KindBadge kind={databaseKind(database)} /></p>
        : <p className="break-words text-xs text-muted-foreground">{revealHidden(database.instance + " · " + database.project)}</p>}
      <McpDatabaseAccessSummary row={row} overview={overview} status={status} />
    </div>
    <label className="flex items-center gap-2 text-xs">
      Direct SQL grant
      <Switch
        aria-label={"Allow direct AI SQL on " + name}
        disabled={!status || busy}
        checked={status?.allowed_databases?.includes(database.id) ?? false}
        onCheckedChange={(allowed) => setAllowed({ id: database.id, allowed })}
      />
    </label>
  </li>;
}

/**
 * Settings → AI access → Resources → Databases: every saved database AI tools can be granted direct SQL on, Cloud SQL and PostgreSQL alike,
 * searchable, with the one `databaseId` names brought into view and focused.
 */
export function McpDatabaseAccess({ overview, status, databaseId }: {
  overview: RecordOverview;
  status?: McpStatus;
  databaseId: string | null;
}) {
  const query = useQuery(databasesQuery);
  const change = useSetMcpDatabaseAllowed();
  const [search, setSearch] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const selectedRef = useRef<HTMLLIElement>(null);
  const databases = (query.data ?? []).filter((row) => !row.removed && grantable(row.database));
  const targetExists = databases.some(({ database }) => database.id === databaseId);
  const needle = search.trim().toLowerCase();
  const visible = databases.filter(({ database }) => databaseAccessMatches(database, needle))
    .sort((a, b) => a.database.name.localeCompare(b.database.name));

  useEffect(() => {
    if (!databaseId || query.isPending) return;
    const frame = requestAnimationFrame(() => {
      const target = selectedRef.current ?? searchRef.current;
      target?.scrollIntoView({ block: "nearest" });
      target?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [databaseId, query.isPending, targetExists]);

  return <div id={settingsSectionId("Database access")} tabIndex={-1} className="space-y-3">
    <div className="space-y-2 px-4 pt-3">
      <p className="text-xs text-muted-foreground">Direct SQL grants allow reads and requests for writes. Every write requires approval. Local port management follows the database route.</p>
      <Input ref={searchRef} aria-label="Search database access" placeholder="Search databases…" value={search} onChange={(event) => setSearch(event.target.value)} />
    </div>
    {query.isError ? <div className="flex items-center gap-2 px-4 pb-3" role="alert">
      <p className="text-sm text-destructive">Could not load databases.</p>
      <Button size="sm" variant="outline" onClick={() => void query.refetch()}>Retry</Button>
    </div> : query.isPending ? <p role="status" className="px-4 pb-3 text-sm text-muted-foreground">Loading databases…</p>
      : visible.length === 0 ? <p className="px-4 pb-3 text-sm text-muted-foreground">{needle ? "No databases match this search." : "No saved databases."}</p>
        : <ul aria-label="Database access" className="divide-y border-t">
          {visible.map((row) => {
            const selected = row.database.id === databaseId;
            return <McpDatabaseAccessRow
              key={row.database.id}
              row={row}
              overview={overview}
              status={status}
              selected={selected}
              busy={change.isPending}
              setAllowed={change.mutate}
              itemRef={selected ? selectedRef : undefined}
            />;
          })}
        </ul>}
  </div>;
}
