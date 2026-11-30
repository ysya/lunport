import "./databases.css";
import { useLayoutEffect, useRef, useState } from "react";
import { useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { ChevronDown, ChevronUp, Database, LoaderCircle, LockKeyhole, PencilLine, Play, Plus, Search, Square, SquareTerminal, Trash2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PageHeader } from "@/components/app/PageHeader";
import { AlertDialog, AlertDialogContent, AlertDialogHeader, AlertDialogTitle, AlertDialogDescription, AlertDialogFooter, AlertDialogAction, AlertDialogCancel } from "@/components/ui/alert-dialog";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { TaskDialogContent } from "@/components/app/TaskDialog";
import { toast } from "sonner";
import { useTerminalStore } from "@/stores/terminals";
import { revealHidden } from "@/lib/reveal-hidden";
import { cn, errorMessage } from "@/lib/utils";
import type { RecordOverview } from "@/lib/records";
import { useLastNonNull } from "@/lib/use-last-non-null";
import { useNow } from "@/lib/use-now";
import { gcloudAccountsQuery, pamStatusQuery, type PamCheck, type PamStatusView } from "@/lib/transports";
import {
  HOST_UNAVAILABLE,
  connectionsLine,
  databaseBusy,
  databaseKind,
  databaseDetailsId,
  databaseGrantLine,
  databasePamStatusKey,
  databasePamStatusQuery,
  databasePhases,
  databaseRoute,
  databasesQuery,
  databasesSyncHint,
  deleteDatabase,
  earlierConnectionsNotice,
  earlierConnectionsQuery,
  hasConnectionDetails,
  iamUserFor,
  kindLabels,
  localAddress,
  newDatabase,
  newServerDatabase,
  otherDatabases,
  requestDatabaseGrant,
  requestRouteGrant,
  routeHost,
  routeHostGrant,
  routeSummary,
  passwordSyncs,
  runDatabaseAction,
  saveDatabase,
  serverAddress,
  setLogin,
  startDatabase,
  stepSentence,
  stopDatabase,
  type DatabaseDraft,
  type DatabaseView,
  type RouteHostGrant,
  type RouteSummary,
  type SavedDatabase,
} from "@/lib/databases";
import { DatabaseAccessCard, WritesOnMarker } from "./DatabaseAccessCard";
import { useMcpStatus } from "@/lib/mcp";
import { useUiStore } from "@/stores/ui";
import { McpDatabaseAccessSummary } from "@/components/McpDatabaseAccess";
import { EnvironmentBadge, KindBadge } from "./DatabaseBadges";
import { DatabaseEditor } from "./DatabaseEditor";
import { DatabaseTypePicker, type NewDatabaseKind } from "./DatabaseTypePicker";
import { ServerDatabaseEditor } from "./ServerDatabaseEditor";
import type { Login } from "./server-database-editor";
import { ServerDatabaseRow, SyncedLine, UnsupportedDatabaseRow, detailsPanelId } from "./ServerDatabaseRow";
import { ServerDatabaseDetails, UnsupportedDatabaseDetails } from "./ServerDatabaseDetails";
import type { TunnelRule } from "@/lib/tunnels";

/**
 * A grant line in a database's details, from the grant `read` found: the line itself, in the warning color when the grant is missing or
 * about to end, Request grant beside it when one can be requested, and under it what else it has to say (`databaseGrantLine`). `led`
 * leads the line, and `subject` is what the button names. A read that fails shows its error in place of whatever an earlier read found,
 * as a host's details pane does.
 */
function GrantLine({ read, pam, subject, led = "", busy, request }: { read: UseQueryResult<PamStatusView>; pam: PamCheck; subject: string; led?: string; busy: boolean; request: () => void }) {
  const now = useNow(1000);
  const status = read.isError ? null : (read.data ?? null);
  const grant = status ? databaseGrantLine(status, pam, now) : null;
  const line = revealHidden(led + (grant ? grant.text : read.isError ? errorMessage(read.error) : "Checking the grant…"));
  const tone = grant?.tone === "held" ? "text-primary" : grant?.tone === "warning" ? "text-warning" : "text-muted-foreground";
  return <>
    <span className={`mt-1 flex min-w-0 items-center gap-1 text-xs ${tone}`}>
      <LockKeyhole className="size-3 shrink-0" aria-hidden="true" /><span className="truncate" title={line}>{line}</span>
      {grant?.request && <Button size="xs" variant="outline" className="ml-1 shrink-0 text-foreground" aria-label={`Request grant for ${revealHidden(subject)}`} disabled={busy} onClick={request}>Request grant</Button>}
    </span>
    {grant?.note && <span className="mt-0.5 block text-xs text-muted-foreground">{grant.note}</span>}
  </>;
}

/**
 * The grant a database needs, read while its details are shown and every minute through the database's `databasePamStatusQuery`.
 * Drawn only for a database with a grant check. A grant that is missing is in the warning color and comes with Request grant; one that
 * ends within five minutes is in the warning color too, and says that a new one can be requested when it ends, since PAM takes no request
 * while a grant is active.
 */
function DatabaseGrant({ id, name, pam, busy, request }: { id: string; name: string; pam: PamCheck; busy: boolean; request: () => void }) {
  const read = useQuery(databasePamStatusQuery(id));
  return <GrantLine read={read} pam={pam} subject={name} busy={busy} request={request} />;
}

/** The grant of the host a database is reached through, with the request that its button makes. */
type RouteGrantRequest = RouteHostGrant & { request: () => void };

/**
 * The grant the host a database is reached through needs, beside the database's own and read the same way, through the
 * `pamStatusQuery` of the host's first hop: the host's details pane and the tunnels through it share that read. It says what the
 * database's line does, led by the host's alias, and comes with a Request grant of its own, since the host's grant is not the database's.
 * Drawn only for a host whose first hop has a route with a grant check (`routeHostGrant`).
 */
export function RouteGrant({ hostId, alias, pam, busy, request }: RouteGrantRequest & { busy: boolean }) {
  const read = useQuery(pamStatusQuery(hostId));
  return <GrantLine read={read} pam={pam} subject={alias} led={`${alias}: `} busy={busy} request={request} />;
}

/**
 * What AI tools on this device may do with the database, summarized, and the way to Settings → AI access, where its direct SQL grant is
 * turned on or off. Drawn in the details of a Cloud SQL database and of a server alike.
 */
function DatabaseAiAccess({ row, overview }: { row: DatabaseView; overview: RecordOverview }) {
  const status = useMcpStatus();
  const manage = useUiStore((state) => state.openDatabaseAiSettings);
  return <section className="space-y-2 rounded-lg border p-3" aria-label="AI access">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-sm font-medium">AI access</h3>
      <Button size="sm" variant="outline" onClick={(event) => {
        event.currentTarget.focus();
        manage(row.database.id);
      }}>Manage AI access</Button>
    </div>
    <McpDatabaseAccessSummary row={row} overview={overview} status={status.isError ? undefined : status.data} />
  </section>;
}

/**
 * Opens a read-only console tab for the database in the workspace; a refusal (too many tabs) is shown as a toast. The console connects on
 * its own, so the local port is not involved. A Cloud SQL console holds Cloud SQL's read-only lock and is named by its instance; a server's
 * runs each statement in a read-only transaction and is named by the server's address. It returns the id of the tab it opened, none when
 * the workspace refused it.
 */
export function openDatabaseConsole(row: DatabaseView): string | undefined {
  const { database } = row;
  const server = databaseKind(database) === "postgres";
  try {
    return useTerminalStore.getState().open({
      kind: "database", databaseId: database.id, name: database.name,
      address: server ? serverAddress(database) : `${database.instance} · ${database.project}`,
      environment: row.environment, readOnly: server ? "transaction" : "locked",
    });
  } catch (error) {
    toast.error(errorMessage(error));
    return undefined;
  }
}

/**
 * One saved database. Its name and detail button select its details. A database that runs here although its record is gone (deleted on
 * another device) is shown by its name and Stop alone: there is nothing to change in it, no grant to read for it, and stopping it is what
 * removes it from the list. A row given `details` can select or close the details beside the list. A prod database whose writable window is
 * open says so in its Connection column, with the time left, whether its details are open or not. A database that runs here as it was saved before
 * another device changed it says that its port applies the change once it is started again, and its badge and its lock follow the
 * environment its port locks by (`row.environment`), which stays prod until then. A database reached
 * through a host names it after where it is, by `hostAlias`; one whose host is not in the library (no alias) says that the host is
 * unavailable, in the warning color. Every row that is not removed has Open, which opens the database in the workspace whatever its
 * port is doing. The Connection column says what the port is doing beside its local address, or only "Not shared" for a database
 * that offers no port; while a database starts it says the step its start is at. No hooks: exported for the tests.
 */
export function DatabaseRow({ row, hostAlias, busy, toggle, details }: { row: DatabaseView; hostAlias: string | null; busy: boolean; toggle: () => void; details?: { open: boolean; toggle: () => void } }) {
  const { database, live } = row;
  const name = revealHidden(database.name);
  const route = revealHidden(databaseRoute(database, hostAlias));
  const unavailable = routeHost(database) !== null && hostAlias === null;
  const address = localAddress(row);
  const active = databaseBusy(row);
  const changing = live.phase === "starting" || live.phase === "stopping";
  // A port that runs can be stopped whatever the record holds now (another device may have cleared its port); starting needs a saved one.
  const controllable = active || database.local_port !== null;
  const verb = active ? "Stop" : live.phase === "error" ? "Retry" : "Start";
  const note =
    live.phase === "running" ? connectionsLine(live.connections)
    : live.phase === "starting" && live.step ? revealHidden(stepSentence(live.step, hostAlias))
    : row.blocked && !row.removed ? "Sync review needed"
    : null;
  return <tr className={cn("border-b last:border-0 hover:bg-muted/20", details?.open && "bg-primary/5")}>
    <td className="max-w-72 px-4 py-3">
      <div className="flex min-w-0 items-center gap-2">
        {row.removed ? <span className="truncate font-medium" title={name}>{name}</span> : <button type="button" className="min-w-0 truncate text-left font-medium hover:text-primary" title={name} aria-expanded={details?.open} aria-controls={detailsPanelId(database.id)} onClick={details?.toggle}>{name}</button>}
        {!row.removed && <EnvironmentBadge environment={row.environment} />}
        {!row.removed && <KindBadge kind="cloud_sql" />}
      </div>
      {row.removed ? <span className="mt-1 block text-xs text-warning">Deleted on another device. Stop this running database to remove it here.</span> : <>
        <span className="mt-1 block truncate text-xs text-muted-foreground" title={route}>{route}</span>
        {unavailable && <span className="mt-1 block text-xs text-warning">{HOST_UNAVAILABLE}</span>}
        {row.changed && <span className="mt-1 block text-xs text-warning">The database changed on another device. Stop and start it again to apply it.</span>}
      </>}
    </td>
    <td className="max-w-64 px-4 py-3">
      {/* The address goes under the status where the list is too narrow for both on one line. */}
      <span className="flex min-w-0 flex-wrap items-center gap-x-1.5">
        {controllable && <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          {changing ? <LoaderCircle className="size-3 shrink-0 animate-spin" /> : <span className={`size-1.5 shrink-0 rounded-full ${live.phase === "running" ? "bg-success" : live.phase === "error" ? "bg-destructive" : "bg-muted-foreground/50"}`} />}
          {databasePhases[live.phase]}
        </span>}
        <span className={controllable ? "whitespace-nowrap font-mono text-xs text-muted-foreground" : "text-muted-foreground"}>{address}</span>
      </span>
      {live.phase === "error" && live.error ? <span className="mt-1 block max-w-64 text-xs text-destructive">{revealHidden(live.error)}</span> : note && <span className="mt-1 block text-xs text-muted-foreground">{note}</span>}
      {row.environment === "prod" && live.writable_until_ms !== null && <WritesOnMarker until={live.writable_until_ms} />}
      <SyncedLine row={row} />
    </td>
    <td className="px-3 py-3"><div className="flex items-center justify-end gap-1">
      {details && <Button size="icon-sm" variant="ghost" aria-label={`Connection details for ${name}`} aria-expanded={details.open} aria-controls={detailsPanelId(database.id)} onClick={details.toggle}>{details.open ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}</Button>}
      {!row.removed && <Button size="sm" variant="outline" aria-label={`Open ${name}`} onClick={() => openDatabaseConsole(row)}><SquareTerminal className="size-3" />Open</Button>}
      {controllable && <Button size="sm" variant={active ? "outline" : "secondary"} aria-label={`${verb} ${name}`} disabled={busy || live.phase === "stopping"} onClick={toggle}>{active ? <Square className="size-3" /> : <Play className="size-3" />}{verb}</Button>}
    </div></td>
  </tr>;
}

/**
 * The question Stop asks before it stops a database that has connections open through its port, which close with it: open while `row` is
 * the database asked about. Cancel and Escape close it, except while a change is under way. No hooks: exported for the tests.
 */
export function StopDatabaseDialog({ row, busy, onCancel, onStop }: { row: DatabaseView | null; busy: boolean; onCancel: () => void; onStop: (row: DatabaseView) => void }) {
  return <AlertDialog open={row !== null} onOpenChange={(open) => { if (!open && !busy) onCancel(); }}><AlertDialogContent>
    <AlertDialogHeader><AlertDialogTitle>Stop {row && revealHidden(row.database.name)}?</AlertDialogTitle><AlertDialogDescription>{row && `${connectionsLine(row.live.connections)} will close.`}</AlertDialogDescription></AlertDialogHeader>
    <AlertDialogFooter><AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel><Button variant="destructive" disabled={busy} onClick={() => { if (row) onStop(row); }}>Stop database</Button></AlertDialogFooter>
  </AlertDialogContent></AlertDialog>;
}

/**
 * The connection details of a database that is offered on a port, with the database user its address names (`iamUserFor`): the database's
 * own account, else the one gcloud is signed in as, and the way to the instance (`route`). gcloud's accounts are read only for a database
 * that names no account of its own, and only while its details are open.
 */
export function DatabaseAccess({ row, route }: { row: DatabaseView; route: RouteSummary }) {
  const accounts = useQuery({ ...gcloudAccountsQuery, enabled: row.database.account === null });
  return <DatabaseAccessCard view={row} iamUser={iamUserFor(row.database.account, accounts.data?.active ?? null)} route={route} />;
}

/**
 * Saves `next` over `expected` and then keeps the password typed for it (`login`), under the id the save answered: a new database has
 * none before. A password that could not be kept leaves the record saved, and `lost` says so; a failed save fails as it is.
 */
export async function saveWithLogin(next: SavedDatabase, expected: SavedDatabase | null, login: Login | null): Promise<{ saved: SavedDatabase; lost: string | null }> {
  const saved = await saveDatabase(next, expected);
  if (!login) return { saved, lost: null };
  try {
    await setLogin(saved.id, login.password, login.save);
    return { saved, lost: null };
  } catch (failure) {
    return { saved, lost: `The database was saved, but its password was not: ${revealHidden(errorMessage(failure))}` };
  }
}

/** What the page's search looks in: the database's name, its kind, its server's host, and a Cloud SQL instance's project, region and name. */
export function databaseSearchText({ database }: DatabaseView): string {
  return `${database.name} ${kindLabels[databaseKind(database)]} ${database.server?.host ?? ""} ${database.project} ${database.region} ${database.instance}`.toLowerCase();
}

/** The width of the list and its details from which the details stand beside the list; under it they open over the page. */
export const DETAILS_BESIDE_FROM = 1100;

/**
 * The database whose details are shown, of those the list can select (`selectable`). `selectedId` is the one the person chose, null once
 * they closed the details, undefined before they chose. Where the details stand beside the list (`beside`), the first database is shown
 * until they choose, and again when the chosen one is gone or filtered out. Where the details open over the page, only a database the
 * person chose is shown, so that nothing covers the list by itself.
 */
export function shownDatabase(selectable: DatabaseView[], selectedId: string | null | undefined, beside: boolean): DatabaseView | null {
  if (selectedId === null) return null;
  return selectable.find((row) => row.database.id === selectedId) ?? (beside ? selectable[0] ?? null : null);
}

/**
 * The Databases page. `createIapHost` opens the host editor for a new host that connects through IAP, which the editor's New IAP host asks
 * for; `createTunnel` opens the Tunnels page with the new-tunnel editor filled in with a draft, which a server's Create tunnel… asks for.
 */
export function DatabasesPanel({ overview, createIapHost, createTunnel }: { overview: RecordOverview; createIapHost: () => void; createTunnel?: (draft: TunnelRule) => void }) {
  const query = useQuery(databasesQuery);
  // What became of the connections an earlier version kept on this device; a read that fails says nothing.
  const earlier = earlierConnectionsNotice(useQuery(earlierConnectionsQuery).data);
  const client = useQueryClient();
  // The list and its details, measured to say whether the details stand beside the list or open over the page. A window too narrow
  // for both never has them under the list, where they were out of sight below it.
  const [workspace, setWorkspace] = useState<HTMLDivElement | null>(null);
  const [beside, setBeside] = useState(true);
  useLayoutEffect(() => {
    if (!workspace) return;
    const measure = () => setBeside(workspace.clientWidth >= DETAILS_BESIDE_FROM);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(workspace);
    return () => observer.disconnect();
  }, [workspace]);
  const [search, setSearch] = useState("");
  const [busy, setBusy] = useState(false);
  const flight = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<DatabaseView | null>(null);
  // The running database whose Stop asks first, because connections are open through its port.
  const [stopping, setStopping] = useState<DatabaseView | null>(null);
  // The database the person chose to see the details of (`shownDatabase`): undefined before they chose, null once they closed them.
  const [selectedId, setSelectedId] = useState<string | null | undefined>(undefined);
  // The database in the editor, the one it is compared against when saved (none for a new one), its kind (none while New database asks
  // for it) and which opening of the dialog this is, while the dialog is open. The opening keys the editor, so that one that is still
  // mounted never shows the draft of an earlier opening.
  const [editing, setEditing] = useState<{ key: number; kind: NewDatabaseKind | null; initial: DatabaseDraft; expected: SavedDatabase | null } | null>(null);
  const openings = useRef(0);
  const [editorError, setEditorError] = useState<string | null>(null);
  // Whether what is in the editor differs from what it opened with, and whether closing it is being asked about.
  const [dirty, setDirty] = useState(false);
  const [discarding, setDiscarding] = useState(false);
  // What follows once the changes are discarded and the editor is closed: the host editor, for New IAP host.
  const afterDiscard = useRef<(() => void) | null>(null);
  // The dialog takes a moment to animate out once `editing` is null; its title and body keep what they showed until then.
  const shown = useLastNonNull(editing);
  const rows = query.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = rows.filter((r) => databaseSearchText(r).includes(needle));
  const selectable = visible.filter((row) => !row.removed);
  const selected = shownDatabase(selectable, selectedId, beside);
  // The database whose details are open over the page, kept so that closing them hands the focus back to its row.
  const overPage = useRef<string | null>(null);
  if (!beside && selected) overPage.current = selected.database.id;
  // What had the focus when the editor opened (New database, or Edit in the details), which has it again once the editor closes.
  const editorOpener = useRef<HTMLElement | null>(null);
  const selectedVia = selected ? routeHostGrant(overview, selected.database) : null;
  const selectedKind = selected ? databaseKind(selected.database) : null;
  // One change at a time. Whatever came of it the list is read again, and the sentence it failed with is shown: in the dialog for a
  // save, which stays open with what was typed, and on the page for the rest. A save that worked closes the dialog.
  const action = async (run: () => Promise<void>, inEditor = false) => {
    if (flight.current) return false;
    flight.current = true; setBusy(true); setError(null); setEditorError(null);
    const failure = await runDatabaseAction(client, run);
    if (!inEditor) setError(failure);
    else if (failure === null) { setEditing(null); setDirty(false); }
    else setEditorError(failure);
    flight.current = false; setBusy(false);
    return true;
  };
  // A new database, which first asks for its kind, or a saved one of its own kind, which is also what its save is compared against:
  // nothing is saved over a version the list does not show.
  const edit = (row: DatabaseView | null) => {
    editorOpener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setEditorError(null);
    setDirty(false);
    openings.current += 1;
    setEditing({ key: openings.current, ...(row
      ? { kind: databaseKind(row.database) === "postgres" ? "postgres" : "cloud_sql", initial: row.database, expected: row.database }
      : { kind: null, initial: newDatabase(), expected: null }) });
  };
  // The kind chosen for a new database opens its editor in the same dialog.
  const choose = (kind: NewDatabaseKind) => setEditing((current) => current && { ...current, kind, initial: kind === "postgres" ? newServerDatabase("postgres") : newDatabase() });
  // Cancel, the X, Escape and a click outside all close the dialog from here: not while a save is under way, and only once the person
  // has said that changes may be lost. New IAP host closes it the same way, and `then` opens the host editor once it is closed: never over
  // it, and not at all when the person keeps editing.
  const closeEditor = (then?: () => void) => {
    if (flight.current) return;
    if (dirty) { afterDiscard.current = then ?? null; setDiscarding(true); }
    else { setEditing(null); then?.(); }
  };
  const discard = () => {
    const then = afterDiscard.current;
    afterDiscard.current = null;
    setDiscarding(false); setDirty(false); setEditing(null);
    then?.();
  };
  // The record stays saved when its password could not be kept: the dialog closes as for any save (pressing Save again would add a second
  // database), and the page says that the password was not kept.
  const save = (next: SavedDatabase, login: Login | null = null) => { if (editing) void (async () => {
    let lost: string | null = null;
    const ran = await action(async () => {
      const result = await saveWithLogin(next, editing.expected, login);
      setSearch("");
      setSelectedId(result.saved.id);
      lost = result.lost;
    }, true);
    if (ran && lost) setError(lost);
  })(); };
  // The grant is read again so that the selected details show what was requested.
  const requestGrant = (id: string) => void action(async () => {
    try { await requestDatabaseGrant(id); }
    finally { await client.invalidateQueries({ queryKey: databasePamStatusKey(id) }); }
  });
  // The same for the grant of the host the database is reached through, which its first hop's query holds.
  const requestHostGrant = (id: string, hostId: string) => void action(async () => {
    try { await requestRouteGrant(id); }
    finally { await client.invalidateQueries({ queryKey: pamStatusQuery(hostId).queryKey }); }
  });
  const toggleDetails = (id: string) => setSelectedId(selected?.database.id === id ? null : id);
  // A delete can fail once the record is gone, and a dialog that stayed open would offer to delete it again: it closes either way, and
  // the failure is shown on the page beside the list that was read again.
  const remove = (row: DatabaseView) => void action(async () => {
    try { await deleteDatabase(row.database); }
    finally { setDeleting(null); }
  });
  // Start starts at once. Stop asks first while connections are open through the port, since they close with it, and stops at once
  // otherwise. The question closes once the stop is done, whether it worked or not.
  const toggle = (row: DatabaseView) => {
    if (databaseBusy(row) && row.live.connections > 0) setStopping(row);
    else void action(() => databaseBusy(row) ? stopDatabase(row.database.id) : startDatabase(row.database.id));
  };
  const stop = (row: DatabaseView) => void action(async () => {
    try { await stopDatabase(row.database.id); }
    finally { setStopping(null); }
  });
  // The question counts the connections the list shows now, which may have changed since Stop was pressed.
  const askedToStop = stopping && (rows.find((row) => row.database.id === stopping.database.id) ?? stopping);
  // What the details of the shown database hold, beside the list or over the page.
  const details = selected && (selectedKind === "postgres" ? <ServerDatabaseDetails row={selected} alias={routeSummary(overview, selected.database).alias} busy={busy}
          grant={selectedVia && <section className="space-y-2 rounded-lg border p-3" aria-label="Access grants">
            <h3 className="text-xs font-medium text-muted-foreground">Access grants</h3>
            <RouteGrant {...selectedVia} busy={busy} request={() => requestHostGrant(selected.database.id, selectedVia.hostId)} />
          </section>}
          aiAccess={<DatabaseAiAccess row={selected} overview={overview} />}
          canCreateTunnel={!!createTunnel && !(overview.account && overview.shared_writes_blocked)}
          run={(work) => void action(work)} createTunnel={(draft) => createTunnel?.(draft)}
          edit={() => edit(selected)} remove={() => setDeleting(selected)} close={() => setSelectedId(null)} />
        : selectedKind !== "cloud_sql" ? <UnsupportedDatabaseDetails row={selected} busy={busy} remove={() => setDeleting(selected)} close={() => setSelectedId(null)} />
        : <>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 space-y-1">
            <h2 className="break-words text-base font-semibold">{revealHidden(selected.database.name)}</h2>
            <p className="text-xs text-muted-foreground">{revealHidden(databaseRoute(selected.database, routeSummary(overview, selected.database).alias))}</p>
          </div>
          <Button size="icon-sm" variant="ghost" aria-label="Close database details" onClick={() => setSelectedId(null)}><X className="size-4" /></Button>
        </div>
        {(selected.database.pam || selectedVia) && <section className="space-y-2 rounded-lg border p-3" aria-label="Access grants">
          <h3 className="text-xs font-medium text-muted-foreground">Access grants</h3>
          {selected.database.pam && <DatabaseGrant id={selected.database.id} name={selected.database.name} pam={selected.database.pam} busy={busy} request={() => requestGrant(selected.database.id)} />}
          {selectedVia && <RouteGrant {...selectedVia} busy={busy} request={() => requestHostGrant(selected.database.id, selectedVia.hostId)} />}
        </section>}
        {!selected.removed && <DatabaseAiAccess row={selected} overview={overview} />}
        {selected.database.local_port !== null && (
          selected.live.phase === "stopped" || selected.live.phase === "error"
            ? <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-primary/5 p-3 text-sm">
                <p>{selected.live.phase === "error" ? "Retry this database, then copy its connection URL and password." : "Start this database, then copy its connection URL and password."}</p>
                <Button size="sm" disabled={busy} onClick={() => toggle(selected)}>{selected.live.phase === "error" ? "Retry" : "Start"}</Button>
              </div>
            : selected.live.phase === "running"
              ? <p className="rounded-lg bg-primary/5 p-3 text-sm">Copy the connection URL and password to use this database.</p>
              : null
        )}
        {hasConnectionDetails(selected)
          ? <DatabaseAccess row={selected} route={routeSummary(overview, selected.database)} />
          : <div id={databaseDetailsId(selected.database.id)} className="rounded-lg border bg-muted/30 p-4 text-sm text-muted-foreground">
              {selected.removed ? "This database was deleted on another device. Stop it to remove it here." : "No local port is shared. Edit this database to let other apps connect."}
            </div>}
        {!selected.removed && <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" aria-label={`Edit ${revealHidden(selected.database.name)}`} disabled={databaseBusy(selected) || busy || selected.blocked} onClick={() => edit(selected)}><PencilLine className="size-3.5" />Edit</Button>
          <Button variant="outline" size="sm" aria-label={`Delete ${revealHidden(selected.database.name)}`} disabled={databaseBusy(selected) || busy || selected.blocked} onClick={() => setDeleting(selected)}><Trash2 className="size-3.5" />Delete</Button>
        </div>}
        </>);
  return <div className="databases-panel space-y-5">
    <PageHeader title="Databases" count={rows.length} description="Databases you open in Lunport's console, and Cloud SQL connections Lunport signs in to for your other apps."
      actions={<Button id="new-database-button" onClick={() => edit(null)} disabled={busy || !!overview.account && overview.shared_writes_blocked}><Plus className="size-4" />New database</Button>} />
    <div className="flex flex-wrap items-center gap-3">
      <div className="relative min-w-48 flex-1"><Search className="pointer-events-none absolute left-3 top-2.5 size-4 text-muted-foreground" /><Input id="databases-search" aria-label="Search databases" placeholder="Search databases…" className="pl-9" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
      <span className="text-xs text-muted-foreground">{databasesSyncHint(!!overview.account)}</span>
    </div>
    {earlier && <p role="status" className="rounded-lg border bg-muted/30 p-3 text-sm text-muted-foreground">{earlier}</p>}
    {(error || query.error) && <p role="alert" className="rounded-lg border border-destructive/30 p-3 text-sm text-destructive">{error ?? revealHidden(String(query.error))}<Button variant="ghost" size="sm" onClick={() => void query.refetch()}>Refresh</Button></p>}
    {query.isPending ? <p role="status" className="py-12 text-center text-sm text-muted-foreground">Loading databases…</p> : rows.length === 0 ?
      <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed px-6 py-14 text-center">
        <Database className="size-7 text-muted-foreground" /><h2 className="font-medium">Your databases, within reach</h2>
        <p className="max-w-sm text-sm text-muted-foreground">Save a PostgreSQL server to query it in Lunport's console, or a Cloud SQL instance that Lunport offers to your other apps on a local port, signed in with your Google account.</p>
      </div> : <div ref={setWorkspace} className={cn("database-workspace", beside && selected && "has-details")}>
      <div className="database-list overflow-x-auto rounded-lg border">
      <table className="w-full text-left text-sm"><thead className="border-b bg-muted/30 text-xs text-muted-foreground"><tr><th className="px-4 py-3 font-medium">Database</th><th className="px-4 py-3 font-medium">Connection</th><th className="px-4 py-3"><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>{visible.map((row) => {
          const id = row.database.id;
          const open = selected?.database.id === id;
          const route = routeSummary(overview, row.database);
          const kind = databaseKind(row.database);
          if (!row.removed && kind === "postgres") return <ServerDatabaseRow key={id} row={row} hostAlias={route.alias} details={{ open, toggle: () => toggleDetails(id) }} openConsole={() => openDatabaseConsole(row)} />;
          if (!row.removed && kind !== "cloud_sql") return <UnsupportedDatabaseRow key={id} row={row} details={{ open, toggle: () => toggleDetails(id) }} />;
          return <DatabaseRow key={id} row={row} hostAlias={route.alias} busy={busy}
              toggle={() => toggle(row)}
              details={!row.removed ? { open, toggle: () => toggleDetails(id) } : undefined} />;
        })}</tbody></table>
      {!visible.length && <p className="p-8 text-center text-sm text-muted-foreground">No databases match this search.</p>}
      </div>
      {beside && selected && <aside id={detailsPanelId(selected.database.id)} className="database-detail space-y-4" aria-label="Database details">{details}</aside>}
    </div>}
    {/* Where the list leaves no room beside it, the details open over the page from its right edge, and close with their X, Escape or a
        click outside. The dialogs they open (Edit, Delete, Stop, Forget password) open above them. */}
    <Dialog open={!beside && selected !== null} onOpenChange={(open) => { if (!open) setSelectedId(null); }}>
      <DialogContent showCloseButton={false} aria-describedby={undefined} className="database-detail-sheet" onCloseAutoFocus={(event) => {
        const id = overPage.current;
        overPage.current = null;
        const row = id === null ? null : document.querySelector<HTMLElement>(`button[aria-controls="${CSS.escape(detailsPanelId(id))}"]`);
        if (row) { event.preventDefault(); row.focus(); }
      }}>
        <DialogTitle className="sr-only">Database details</DialogTitle>
        {selected && <div id={detailsPanelId(selected.database.id)} className="space-y-4">{details}</div>}
      </DialogContent>
    </Dialog>
    <Dialog open={editing !== null} onOpenChange={(open) => { if (!open) closeEditor(); }}><TaskDialogContent className="sm:max-w-xl" onCloseAutoFocus={(event) => {
      const opener = editorOpener.current;
      editorOpener.current = null;
      if (opener?.isConnected) { event.preventDefault(); opener.focus(); }
    }}>
      <DialogHeader><DialogTitle>{shown?.expected ? "Edit database" : "New database"}</DialogTitle><DialogDescription>{
        shown?.kind === null ? "Choose the kind of database to add."
        : shown?.kind === "postgres" ? "Lunport connects to the server directly or through a host of your library, and keeps its password in the keychain if you choose."
        : "Lunport signs in with your Google account, asks for a PAM grant when the database needs one, and can open a local port for your other apps."
      }</DialogDescription>
        {shown?.kind && <p className="text-xs text-muted-foreground">Type: {kindLabels[shown.kind]}</p>}</DialogHeader>
      {shown && (shown.kind === null
        ? <DatabaseTypePicker key={shown.key} onChoose={choose} onCancel={() => closeEditor()} />
        : shown.kind === "postgres"
          ? <ServerDatabaseEditor key={shown.key} initial={shown.initial} existing={otherDatabases(rows, shown.initial.id)} overview={overview} syncs={passwordSyncs(rows.find((row) => row.database.id === shown.initial.id) ?? null, overview)} busy={busy} error={editorError} onSave={save} onCancel={() => closeEditor()} createIapHost={() => closeEditor(createIapHost)} onDirty={setDirty} />
          : <DatabaseEditor key={shown.key} initial={shown.initial} existing={otherDatabases(rows, shown.initial.id)} overview={overview} busy={busy} error={editorError} onSave={(next) => save(next)} onCancel={() => closeEditor()} createIapHost={() => closeEditor(createIapHost)} onDirty={setDirty} />)}
    </TaskDialogContent></Dialog>
    <AlertDialog open={discarding} onOpenChange={setDiscarding}><AlertDialogContent><AlertDialogHeader><AlertDialogTitle>Discard database changes?</AlertDialogTitle><AlertDialogDescription>Your unsaved changes will be lost.</AlertDialogDescription></AlertDialogHeader><AlertDialogFooter><AlertDialogCancel>Keep editing</AlertDialogCancel><AlertDialogAction onClick={discard}>Discard</AlertDialogAction></AlertDialogFooter></AlertDialogContent></AlertDialog>
    <StopDatabaseDialog row={askedToStop} busy={busy} onCancel={() => setStopping(null)} onStop={stop} />
    <AlertDialog open={!!deleting} onOpenChange={(open) => { if (!open && !busy) setDeleting(null); }}><AlertDialogContent><AlertDialogHeader><AlertDialogTitle>Delete {deleting && revealHidden(deleting.database.name)}?</AlertDialogTitle><AlertDialogDescription>{deleting?.synced ? (databaseKind(deleting.database) === "cloud_sql" ? "This removes the saved database from your synced devices. A database already running on another device keeps running there until it is stopped." : "This removes the saved database from your synced devices.") : "This removes the saved database."}</AlertDialogDescription></AlertDialogHeader><AlertDialogFooter><AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel><Button variant="destructive" disabled={busy} onClick={() => { if (deleting) remove(deleting); }}>Delete database</Button></AlertDialogFooter></AlertDialogContent></AlertDialog>
  </div>;
}
