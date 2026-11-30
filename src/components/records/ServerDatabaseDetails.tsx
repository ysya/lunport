import { useState, type ReactNode } from "react";
import { queryOptions, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftRight, Copy, KeyRound, PencilLine, Trash2, TriangleAlert, X } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { copyText } from "@/lib/clipboard";
import {
  HOST_UNAVAILABLE,
  databaseKind,
  databaseRoute,
  forgetLogin,
  kindLabels,
  loginState,
  loginStateKey,
  routeHost,
  serverAddress,
  serverUrl,
  tlsLabels,
  type DatabaseView,
  type PasswordState,
  type SavedDatabase,
} from "@/lib/databases";
import { revealHidden } from "@/lib/reveal-hidden";
import type { TunnelRule } from "@/lib/tunnels";
import { errorMessage } from "@/lib/utils";
import { hasPassword, tlsDescriptions } from "./server-database-editor";
import { UNSUPPORTED_KIND } from "./ServerDatabaseRow";

/*
 * The details pane of a database on a PostgreSQL server, beside the list: the way to it, how it is encrypted, the grant of the host it is
 * reached through, the address apps connect with, the password this device holds for it, AI SQL access, a tunnel to it and Edit and
 * Delete. It has no local port, no port password and no write lock: those are Cloud SQL's.
 *
 * `ServerDatabaseDetails` reads the password state and does the work; `ServerDatabaseDetailsView` is the pane without hooks, for the tests.
 */

/** Whether this device holds a password for the saved server, read while its details are shown. */
export const loginStateQuery = (id: string) => queryOptions({ queryKey: loginStateKey(id), queryFn: () => loginState(id) });

/** What the Password part says of the password this device holds for the server. */
export const passwordStateLines = (state: PasswordState, syncs: boolean): string => ({
  saved: syncs ? "A password is saved. It syncs to your devices." : "A password is saved in the keychain.",
  remembered: "Remembered until Lunport quits.",
  none: "No password is saved. Lunport asks when you connect.",
  stale: "The saved password belongs to earlier settings of this database. Lunport asks when you connect.",
  refused: "The saved password was refused. Lunport asks when you connect.",
  conflict: "This password was changed on two devices. Choose which to keep in Sync.",
  locked: "Unlock your library to use the saved password.",
})[state];
const CHECKING_PASSWORD = "Checking for a saved password…";
const COPY_FAILED = "Could not copy to the clipboard.";

/**
 * The tunnel Create tunnel… opens the editor with: named after the database, through the host the database is reached through, listening
 * on 127.0.0.1 on whatever port is free, to the server's host and port as the host reaches them. None for a server reached directly.
 */
export function tunnelDraftFor(database: SavedDatabase): TunnelRule | null {
  const host = routeHost(database);
  if (host === null || !database.server) return null;
  return {
    id: "", name: database.name, host_id: host,
    forward: { kind: "local", bind_address: "127.0.0.1", port: 0, target_host: database.server.host, target_port: database.server.port },
  };
}

/** What the pane's buttons do. */
export type ServerDetailsActions = {
  copyUrl: () => Promise<void> | void;
  /** Opens the question Forget password asks, or closes it. */
  askForget: (open: boolean) => void;
  forget: () => void;
  createTunnel: () => void;
  edit: () => void;
  remove: () => void;
  close: () => void;
};

const group = "space-y-1.5";
const label = "text-xs font-medium text-muted-foreground";

/**
 * The way to the server, part by part: Lunport, the host it is reached through (or that the host is unavailable, in the warning colour
 * with its icon), and the server's address.
 */
function RoutePart({ database, alias }: { database: SavedDatabase; alias: string | null }) {
  const through = routeHost(database) !== null;
  return <p className="flex flex-wrap items-center gap-x-1 text-sm">
    <span>Lunport</span>
    {through && <>
      <span aria-hidden="true">→</span>
      {alias !== null ? <span>{revealHidden(alias)}</span> : <span className="inline-flex items-center gap-1 text-warning"><TriangleAlert className="size-3 shrink-0" aria-hidden="true" />{HOST_UNAVAILABLE}</span>}
    </>}
    <span aria-hidden="true">→</span>
    <span className="font-mono text-xs">{revealHidden(serverAddress(database))}</span>
  </p>;
}

/**
 * The details pane drawn from the database as the list shows it. `alias` is the host it is reached through, none for one the library has
 * not got; `password` is what this device holds for it, none until it is read. `grant` and `aiAccess` are the host's grant line and the
 * AI SQL access section, which the page draws. Create tunnel… shows for a server reached through a host the library has. No hooks:
 * exported for the tests.
 */
export function ServerDatabaseDetailsView({ row, alias, password, passwordError, busy, grant, aiAccess, canCreateTunnel, forgetting, actions }: {
  row: DatabaseView;
  alias: string | null;
  password: PasswordState | null;
  passwordError: string | null;
  busy: boolean;
  grant: ReactNode;
  aiAccess: ReactNode;
  canCreateTunnel: boolean;
  forgetting: boolean;
  actions: ServerDetailsActions;
}) {
  const { database } = row;
  const server = database.server!;
  const name = revealHidden(database.name);
  const tunnel = routeHost(database) !== null && alias !== null;
  const passwordLine = passwordError !== null ? passwordError : password === null ? CHECKING_PASSWORD : passwordStateLines(password, row.synced);
  return <>
    <div className="flex items-start justify-between gap-3">
      <div className="min-w-0 space-y-1">
        <h2 className="break-words text-base font-semibold">{name}</h2>
        <p className="text-xs text-muted-foreground">{revealHidden(databaseRoute(database, alias))}</p>
      </div>
      <Button size="icon-sm" variant="ghost" aria-label="Close database details" onClick={actions.close}><X className="size-4" /></Button>
    </div>
    <section className="space-y-4 rounded-lg border bg-muted/30 p-4" aria-label={`Connection to ${name}`}>
      <div className={group}>
        <p className={label}>Route</p>
        <RoutePart database={database} alias={alias} />
      </div>
      <div className={group}>
        <p className={label}>Encryption</p>
        <p className="text-sm">{tlsLabels[server.tls]}</p>
        <p className="text-xs text-muted-foreground">{tlsDescriptions[server.tls]}</p>
      </div>
      {grant}
      <div className={group}>
        <p className={label}>Connection URL</p>
        <div className="flex flex-wrap items-center gap-2">
          <code className="min-w-0 flex-1 basis-64 select-text break-all rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs">{revealHidden(serverUrl(database))}</code>
          <Button variant="outline" size="sm" onClick={() => void actions.copyUrl()}><Copy />Copy URL</Button>
        </div>
      </div>
      <div className={group}>
        <p className={label}>Password</p>
        <p className={passwordError !== null ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>{revealHidden(passwordLine)}</p>
        {hasPassword(password) && <Button variant="outline" size="sm" disabled={busy} onClick={() => actions.askForget(true)}><KeyRound />Forget password</Button>}
      </div>
    </section>
    {aiAccess}
    {tunnel && <div>
      <Button variant="outline" size="sm" disabled={busy || !canCreateTunnel} onClick={actions.createTunnel}><ArrowLeftRight className="size-3.5" />Create tunnel…</Button>
    </div>}
    <div className="flex flex-wrap gap-2">
      <Button variant="outline" size="sm" aria-label={`Edit ${name}`} disabled={busy || row.blocked} onClick={actions.edit}><PencilLine className="size-3.5" />Edit</Button>
      <Button variant="outline" size="sm" aria-label={`Delete ${name}`} disabled={busy || row.blocked} onClick={actions.remove}><Trash2 className="size-3.5" />Delete</Button>
    </div>
    <AlertDialog open={forgetting} onOpenChange={(open) => { if (!open) actions.askForget(false); }}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{`Forget the password of ${name}?`}</AlertDialogTitle>
          <AlertDialogDescription>{row.synced ? "The saved password is removed from all your devices. Lunport asks for it the next time you connect." : "Lunport asks for it the next time you connect."}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction disabled={busy} onClick={actions.forget}>Forget password</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  </>;
}

/**
 * The details pane of a server database, with the password state this device holds for it. `run` is the page's own way of making a
 * change: one at a time, the list read again after it, and its failure said on the page. Forget password asks first, then lets go of the
 * password and reads the state again whatever came of it. Copy URL copies `serverUrl`, which never holds a password.
 */
export function ServerDatabaseDetails({ row, alias, busy, grant, aiAccess, canCreateTunnel, run, createTunnel, edit, remove, close }: {
  row: DatabaseView;
  alias: string | null;
  busy: boolean;
  grant: ReactNode;
  aiAccess: ReactNode;
  canCreateTunnel: boolean;
  run: (work: () => Promise<void>) => void;
  createTunnel: (draft: TunnelRule) => void;
  edit: () => void;
  remove: () => void;
  close: () => void;
}) {
  const client = useQueryClient();
  const id = row.database.id;
  const read = useQuery(loginStateQuery(id));
  const [forgetting, setForgetting] = useState(false);
  const actions: ServerDetailsActions = {
    copyUrl: async () => {
      try {
        await copyText(serverUrl(row.database));
        toast.success("URL copied.");
      } catch {
        toast.error(COPY_FAILED);
      }
    },
    askForget: setForgetting,
    forget: () => run(async () => {
      try { await forgetLogin(id); }
      finally {
        setForgetting(false);
        await client.invalidateQueries({ queryKey: loginStateKey(id) });
      }
    }),
    createTunnel: () => {
      const draft = tunnelDraftFor(row.database);
      if (draft) createTunnel(draft);
    },
    edit,
    remove,
    close,
  };
  return <ServerDatabaseDetailsView row={row} alias={alias} password={read.isError ? null : (read.data ?? null)}
    passwordError={read.isError ? errorMessage(read.error) : null} busy={busy} grant={grant} aiAccess={aiAccess}
    canCreateTunnel={canCreateTunnel} forgetting={forgetting} actions={actions} />;
}

/** The details of a database whose kind this version of Lunport cannot open: its name and kind, that it cannot be opened yet, and Delete. */
export function UnsupportedDatabaseDetails({ row, busy, remove, close }: { row: DatabaseView; busy: boolean; remove: () => void; close: () => void }) {
  const name = revealHidden(row.database.name);
  return <>
    <div className="flex items-start justify-between gap-3">
      <div className="min-w-0 space-y-1">
        <h2 className="break-words text-base font-semibold">{name}</h2>
        <p className="text-xs text-muted-foreground">{kindLabels[databaseKind(row.database)]}</p>
      </div>
      <Button size="icon-sm" variant="ghost" aria-label="Close database details" onClick={close}><X className="size-4" /></Button>
    </div>
    <p className="rounded-lg border bg-muted/30 p-4 text-sm text-muted-foreground">{UNSUPPORTED_KIND}</p>
    <div className="flex flex-wrap gap-2">
      <Button variant="outline" size="sm" aria-label={`Delete ${name}`} disabled={busy || row.blocked} onClick={remove}><Trash2 className="size-3.5" />Delete</Button>
    </div>
  </>;
}
