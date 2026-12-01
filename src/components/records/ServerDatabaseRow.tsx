import type { MouseEvent } from "react";
import { SquareTerminal, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { HOST_UNAVAILABLE, databaseDetailsId, databaseKind, databaseRoute, routeHost, tlsLabels, type DatabaseView } from "@/lib/databases";
import { revealHidden } from "@/lib/reveal-hidden";
import { cn } from "@/lib/utils";
import { EnvironmentBadge, KindBadge } from "./DatabaseBadges";

/** The id of the details a database's row opens in the details pane. */
export const detailsPanelId = (id: string) => `${databaseDetailsId(id)}-panel`;

/** What the page says of a database whose kind this version of Lunport cannot open, saved by a later version on another device. */
export const UNSUPPORTED_KIND = "Lunport cannot open this kind of database yet.";

/** Whether the row's details are open, and what opens them. */
export type RowDetails = { open: boolean; select: () => void };

const within = (target: EventTarget, selector: string) => (target as Partial<Element>).closest?.(selector) != null;

/**
 * What a click on a row does, anywhere but on a control of its own: `run`. The row's name is the button a keyboard reaches; the rest of
 * the row is the same target for a pointer, as a key's row is.
 */
export const onRow = (run?: () => void) => (event: MouseEvent<HTMLElement>) => {
  if (run && !within(event.target, "button, a, input")) run();
};

/** What a double click on a row does, anywhere but among its buttons at the end: `run`, as a double click on a host connects to it. */
export const onRowTwice = (run?: () => void) => (event: MouseEvent<HTMLElement>) => {
  if (run && !within(event.target, "[data-row-actions]")) run();
};

/** The classes of a row of the list; one whose details can open shows that it can be chosen. */
export const rowClass = (selectable: boolean) => cn("database-row border-b last:border-0", selectable && "is-selectable");

/** The name that selects the database's details, its environment and its kind. */
function NameCell({ row, details }: { row: DatabaseView; details: RowDetails }) {
  const { database } = row;
  const name = revealHidden(database.name);
  return <div className="flex min-w-0 items-center gap-2">
    <button type="button" className="min-w-0 truncate text-left font-medium hover:text-primary" title={name} aria-pressed={details.open} aria-controls={detailsPanelId(database.id)} onClick={details.select}>{name}</button>
    <EnvironmentBadge environment={row.environment} />
    <KindBadge kind={databaseKind(database)} />
  </div>;
}

/** Whether the record syncs with the library or stays on this computer, under what a row's Connection column says. */
export function SyncedLine({ row }: { row: DatabaseView }) {
  return <span className="mt-1 block text-xs text-muted-foreground">{row.removed ? "Removed elsewhere" : row.synced ? "Synced database" : "On this computer"}</span>;
}

/**
 * The Connection column of a database with no local port. Nothing runs for it, so it says how the connection is encrypted (`line`,
 * none for a kind this version cannot open), that a sync review holds its changes back, as a Cloud SQL row does, and whether it syncs.
 */
function ConnectionCell({ row, line }: { row: DatabaseView; line?: string }) {
  return <td className="max-w-64 px-4 py-3">
    {line && <span className="block">{line}</span>}
    {row.blocked && <span className="mt-1 block text-xs text-muted-foreground">Sync review needed</span>}
    <SyncedLine row={row} />
  </td>;
}

/**
 * A database on a PostgreSQL server. It has no local port, so there is nothing to start or stop: its row says where the server is, and
 * the host it is reached through, by `hostAlias`, or that the host is unavailable when the library has not got it, in words beside the
 * warning colour, and its Connection column the encryption mode it is saved with. A click on the row opens its details, and Open or a
 * double click opens it in the workspace. No hooks: exported for the tests.
 */
export function ServerDatabaseRow({ row, hostAlias, details, openConsole }: { row: DatabaseView; hostAlias: string | null; details: RowDetails; openConsole: () => void }) {
  const { database } = row;
  const name = revealHidden(database.name);
  const place = revealHidden(databaseRoute(database, hostAlias));
  const unavailable = routeHost(database) !== null && hostAlias === null;
  return <tr className={rowClass(true)} data-selected={details.open} onClick={onRow(details.select)} onDoubleClick={onRowTwice(openConsole)}>
    <td className="max-w-72 px-4 py-3">
      <NameCell row={row} details={details} />
      <span className="mt-1 block truncate text-xs text-muted-foreground" title={place}>{place}</span>
      {unavailable && <span className="mt-1 flex items-center gap-1 text-xs text-warning"><TriangleAlert className="size-3 shrink-0" aria-hidden="true" />{HOST_UNAVAILABLE}</span>}
    </td>
    <ConnectionCell row={row} line={database.server ? `Encryption: ${tlsLabels[database.server.tls]}` : undefined} />
    <td className="px-3 py-3" data-row-actions><div className="flex items-center justify-end gap-1">
      <Button size="sm" variant="outline" aria-label={`Open ${name}`} onClick={openConsole}><SquareTerminal className="size-3" />Open</Button>
    </div></td>
  </tr>;
}

/**
 * A database of a kind this version of Lunport cannot open (a MySQL server or a SQLite file a later version saved): its name, environment
 * and kind, and that Lunport cannot open it yet. It can be selected, and its details only delete it. No hooks: exported for the tests.
 */
export function UnsupportedDatabaseRow({ row, details }: { row: DatabaseView; details: RowDetails }) {
  return <tr className={rowClass(true)} data-selected={details.open} onClick={onRow(details.select)}>
    <td className="max-w-72 px-4 py-3">
      <NameCell row={row} details={details} />
      <span className="mt-1 block text-xs text-muted-foreground">{UNSUPPORTED_KIND}</span>
    </td>
    <ConnectionCell row={row} />
    <td className="px-3 py-3" />
  </tr>;
}
