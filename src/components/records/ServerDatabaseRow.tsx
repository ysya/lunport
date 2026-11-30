import { ChevronDown, ChevronUp, SquareTerminal, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { HOST_UNAVAILABLE, databaseDetailsId, databaseKind, databaseRoute, routeHost, type DatabaseView } from "@/lib/databases";
import { revealHidden } from "@/lib/reveal-hidden";
import { cn } from "@/lib/utils";
import { EnvironmentBadge, KindBadge } from "./DatabaseBadges";

/** The id of the details pane beside the list for a database, which its row's name and details button control. */
export const detailsPanelId = (id: string) => `${databaseDetailsId(id)}-panel`;

/** What the page says of a database whose kind this version of Lunport cannot open, saved by a later version on another device. */
export const UNSUPPORTED_KIND = "Lunport cannot open this kind of database yet.";

/** What a row of a database with no local port shows in the Local address column. */
const NO_LOCAL_ADDRESS = "—";

type RowDetails = { open: boolean; toggle: () => void };

/** The name that selects the database's details, its environment and its kind. */
function NameCell({ row, details }: { row: DatabaseView; details: RowDetails }) {
  const { database } = row;
  const name = revealHidden(database.name);
  return <div className="flex min-w-0 items-center gap-2">
    <button type="button" className="min-w-0 truncate text-left font-medium hover:text-primary" title={name} aria-expanded={details.open} aria-controls={detailsPanelId(database.id)} onClick={details.toggle}>{name}</button>
    <EnvironmentBadge environment={row.environment} />
    <KindBadge kind={databaseKind(database)} />
  </div>;
}

function DetailsButton({ row, details }: { row: DatabaseView; details: RowDetails }) {
  return <Button size="icon-sm" variant="ghost" aria-label={`Connection details for ${revealHidden(row.database.name)}`} aria-expanded={details.open} aria-controls={detailsPanelId(row.database.id)} onClick={details.toggle}>
    {details.open ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
  </Button>;
}

/** The Status column: nothing runs for such a database, so it says only that a sync review holds its changes back, as a Cloud SQL row does. */
function StatusCell({ row }: { row: DatabaseView }) {
  return <td className="px-4 py-3">{row.blocked && <span className="block text-xs text-muted-foreground">Sync review needed</span>}</td>;
}

function LocalAddressCell({ row }: { row: DatabaseView }) {
  return <td className="database-address-column max-w-60 px-4 py-3">
    <span className="block font-mono text-xs text-muted-foreground">{NO_LOCAL_ADDRESS}</span>
    <span className="mt-1 block text-xs text-muted-foreground">{row.synced ? "Synced database" : "On this computer"}</span>
  </td>;
}

/**
 * A database on a PostgreSQL server. It has no local port, so there is nothing to start or stop: its row says where the server is, and
 * the host it is reached through, by `hostAlias`, or that the host is unavailable when the library has not got it, in words beside the
 * warning colour. Open console opens the console tab. No hooks: exported for the tests.
 */
export function ServerDatabaseRow({ row, hostAlias, details, openConsole }: { row: DatabaseView; hostAlias: string | null; details: RowDetails; openConsole: () => void }) {
  const { database } = row;
  const name = revealHidden(database.name);
  const place = revealHidden(databaseRoute(database, hostAlias));
  const unavailable = routeHost(database) !== null && hostAlias === null;
  return <tr className={cn("border-b last:border-0 hover:bg-muted/20", details.open && "bg-primary/5")}>
    <td className="max-w-72 px-4 py-3">
      <NameCell row={row} details={details} />
      <span className="mt-1 block truncate text-xs text-muted-foreground" title={place}>{place}</span>
      {unavailable && <span className="mt-1 flex items-center gap-1 text-xs text-warning"><TriangleAlert className="size-3 shrink-0" aria-hidden="true" />{HOST_UNAVAILABLE}</span>}
    </td>
    <LocalAddressCell row={row} />
    <StatusCell row={row} />
    <td className="px-3 py-3"><div className="flex items-center justify-end gap-1">
      <DetailsButton row={row} details={details} />
      <Button size="sm" variant="outline" aria-label={`Open console for ${name}`} onClick={openConsole}><SquareTerminal className="size-3" />Open console</Button>
    </div></td>
  </tr>;
}

/**
 * A database of a kind this version of Lunport cannot open (a MySQL server or a SQLite file a later version saved): its name, environment
 * and kind, and that Lunport cannot open it yet. It can be selected, and its details only delete it. No hooks: exported for the tests.
 */
export function UnsupportedDatabaseRow({ row, details }: { row: DatabaseView; details: RowDetails }) {
  return <tr className={cn("border-b last:border-0 hover:bg-muted/20", details.open && "bg-primary/5")}>
    <td className="max-w-72 px-4 py-3">
      <NameCell row={row} details={details} />
      <span className="mt-1 block text-xs text-muted-foreground">{UNSUPPORTED_KIND}</span>
    </td>
    <LocalAddressCell row={row} />
    <StatusCell row={row} />
    <td className="px-3 py-3"><div className="flex items-center justify-end gap-1">
      <DetailsButton row={row} details={details} />
    </div></td>
  </tr>;
}
