import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { LoaderCircle } from "lucide-react";
import { RadioGroup } from "radix-ui";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { TaskDialogBody } from "@/components/app/TaskDialog";
import type { RecordOverview } from "@/lib/records";
import { revealHidden } from "@/lib/reveal-hidden";
import { cn, errorMessage } from "@/lib/utils";
import {
  cancelDatabaseTest,
  forgetLogin,
  libraryHosts,
  loginState,
  loginStateKey,
  routeHost,
  testDatabase,
  tlsLabels,
  type DatabaseDraft,
  type DatabaseEnvironment,
  type PasswordState,
  type SavedDatabase,
  type TlsMode,
} from "@/lib/databases";
import type { ServerTarget } from "@/bindings/ServerTarget";
import { changed } from "./DatabaseEditor";
import { RecordField, selectClass } from "./form";
import { choice, segmented } from "./IapRouteFields";
import { routeHostPicker } from "./RouteHostPicker";
import {
  FIELDS,
  fieldProblem,
  hasPassword,
  savedPassword,
  keepOf,
  loginFor,
  openingState,
  passwordLines,
  portOf,
  readOnBlur,
  readUrl,
  serverOf,
  serverRecord,
  showsCa,
  withPassword,
  withTestResult,
  testFailureLine,
  testRecord,
  testResultLine,
  tlsDescriptions,
  touch,
  verifies,
  withDraft,
  withUrlRead,
  type Field,
  type Keep,
  type Login,
  type ServerEditorState,
  type TestRun,
} from "./server-database-editor";

/*
 * The dialog that adds a PostgreSQL server to the library or changes one: a connection URL that fills in the fields, where the server is
 * and who signs in, the password and where it is kept, what the database is used for, the way it is reached (directly, or through a host
 * of the library), and its encryption. Each field says what is wrong with it once it loses focus; the backend judges the values again
 * when the database is saved and says why in a sentence, which the dialog shows. The password never enters the saved record: the page
 * keeps it once the record is saved.
 *
 * `ServerDatabaseEditor` keeps the state and runs what reaches the backend; `ServerDatabaseEditorView` is the dialog's body and footer
 * without hooks, and decides every change to the state, so that the tests can press it.
 */

/** What Save says of a connection that goes through a host before one is chosen. */
const NO_HOST = "Choose a host to connect through.";
const environments: [DatabaseEnvironment, string][] = [["dev", "Dev"], ["staging", "Staging"], ["prod", "Prod"]];
const tlsModes = Object.keys(tlsLabels) as TlsMode[];
const ID = "server-database";

/** `server` with an optional text field set, or left out when it is empty, so that a field typed and cleared reads as unchanged. */
function withOptional(server: ServerTarget, key: "ca_pem" | "options", value: string): ServerTarget {
  const { [key]: _dropped, ...rest } = server;
  return value === "" ? rest : { ...rest, [key]: value };
}

export type ServerDatabaseEditorViewProps = {
  state: ServerEditorState;
  /** What this device holds for the saved database's password; none for a new database, and while it is read. */
  passwordState: PasswordState | null;
  /** Forget password: under way, or the sentence it failed with. */
  forget: { busy: boolean; error: string | null };
  busy: boolean;
  /** The sentence the last save failed with. */
  error: string | null;
  /** The library, whose hosts the connection can go through. */
  overview: RecordOverview;
  /** Whether a password saved for this database syncs to the person's other devices (`passwordSyncs`). */
  syncs: boolean;
  /** Every change to the state, as a function of the state it is made to, so that two changes from one event both land. */
  onState: (update: (current: ServerEditorState) => ServerEditorState) => void;
  /** Reads the Connection URL's text into the fields. */
  onReadUrl: (text: string) => void;
  onTest: () => void;
  onCancelTest: () => void;
  onForget: () => void;
  onSave: (database: SavedDatabase, login: Login | null) => void;
  onCancel: () => void;
  /** New IAP host: the page closes the dialog as Cancel does and opens the host editor for a host that connects through IAP. */
  createIapHost: () => void;
};

/**
 * The dialog's body and its buttons, drawn from the state. No hooks: exported for the tests. Save is held back while no environment is
 * chosen and while a save is under way; pressed while a field is wrong it shows every field's sentence, and pressed while the route goes
 * through no host it says to choose one.
 */
export function ServerDatabaseEditorView(props: ServerDatabaseEditorViewProps) {
  const { state, passwordState, forget, busy, error, overview, syncs, onState, onReadUrl, onTest, onCancelTest, onForget, onSave, onCancel, createIapHost } = props;
  const { draft, portText, url, urlRead, password, shown, test } = state;
  const server = serverOf(draft);
  const saved = draft.id !== "";
  const keep = keepOf(password, state.keep);
  const host = routeHost(draft);
  const hosts = libraryHosts(overview);
  const missing = draft.network === "private" && host === null;
  const alert = state.hostMissing && missing ? NO_HOST : error;
  const redraft = (change: (current: DatabaseDraft) => DatabaseDraft) => onState((current) => withDraft(current, change(current.draft)));
  const patchServer = (change: (current: ServerTarget) => ServerTarget) => redraft((current) => ({ ...current, server: change(serverOf(current)) }));
  const problem = (field: Field) => (state.touched.includes(field) ? fieldProblem(draft, portText, field) : null);
  const errorId = (field: Field) => `${ID}-${field}-error`;
  /** What a checked field's control carries: the field it is for loses focus into `touched`, and is tied to its sentence. */
  const checked = (field: Field, hint: string | null = null) => ({
    onBlur: () => onState((current) => touch(current, field)),
    "aria-invalid": problem(field) !== null || undefined,
    "aria-describedby": [problem(field) !== null ? errorId(field) : null, hint].filter(Boolean).join(" ") || undefined,
  });
  const note = (field: Field) => {
    const sentence = problem(field);
    return sentence && <p id={errorId(field)} className="text-xs text-destructive">{sentence}</p>;
  };
  const running = test.state === "running";
  const keepIdle = saved && password === "";
  const testLine = test.state === "passed" || test.state === "failed" ? test.line : running ? "Testing the connection…" : null;
  return (
    <>
      <form
        id="server-database-editor"
        className="contents"
        onSubmit={(event) => {
          event.preventDefault();
          if (FIELDS.some((field) => fieldProblem(draft, portText, field) !== null)) {
            onState((current) => ({ ...current, touched: FIELDS }));
            return;
          }
          const record = serverRecord(draft, portText, state.opened);
          if (!record) return;
          if (missing) onState((current) => ({ ...current, hostMissing: true }));
          else onSave(record, loginFor(password, state.keep));
        }}
      >
        <TaskDialogBody>
          <fieldset disabled={busy} className="min-w-0 space-y-4">
            <RecordField label="Connection URL">
              <Input
                className="font-mono"
                value={url}
                autoFocus={!saved}
                placeholder="postgresql://app@db.example.com:5432/orders"
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                aria-describedby={`${ID}-url-note`}
                aria-invalid={urlRead.state === "failed" || undefined}
                onChange={(event) => { const value = event.target.value; onState((current) => ({ ...current, url: value, urlRead: { state: "idle" } })); }}
                onPaste={(event) => {
                  // The pasted text is read at once, in the place of whatever it replaces in the field.
                  event.preventDefault();
                  const field = event.currentTarget;
                  const start = field.selectionStart ?? field.value.length;
                  const end = field.selectionEnd ?? field.value.length;
                  const next = field.value.slice(0, start) + event.clipboardData.getData("text") + field.value.slice(end);
                  onState((current) => ({ ...current, url: next }));
                  if (next.trim() !== "") onReadUrl(next);
                }}
                onBlur={() => { if (readOnBlur(state)) onReadUrl(url); }}
              />
              <div id={`${ID}-url-note`} className="space-y-1 text-xs">
                {urlRead.state === "failed" ? (
                  <p role="alert" className="text-destructive">{urlRead.message}</p>
                ) : urlRead.state === "filled" ? (
                  <>
                    <p role="status" className="text-muted-foreground">Filled in from the URL.</p>
                    {urlRead.notes.length > 0 && (
                      <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                        {urlRead.notes.map((line, index) => <li key={index}>{revealHidden(line)}</li>)}
                      </ul>
                    )}
                  </>
                ) : urlRead.state === "reading" ? (
                  <p role="status" className="flex items-center gap-1.5 text-muted-foreground">
                    <LoaderCircle className="size-3 animate-spin" aria-hidden="true" />
                    Reading the URL…
                  </p>
                ) : (
                  <p className="text-muted-foreground">Optional. Paste a postgresql:// URL to fill in the fields below.</p>
                )}
              </div>
            </RecordField>
            <RecordField label="Name">
              <Input value={draft.name} maxLength={128} autoFocus={saved} placeholder="Orders" {...checked("name")} onChange={(event) => { const name = event.target.value; redraft((current) => ({ ...current, name })); }} />
              {note("name")}
            </RecordField>
            <div className="grid gap-4 sm:grid-cols-[1fr_7rem]">
              <RecordField label="Host">
                <Input className="font-mono" value={server.host} placeholder="db.example.com" autoCorrect="off" autoCapitalize="off" spellCheck={false} {...checked("host")}
                  onChange={(event) => { const value = event.target.value; patchServer((current) => ({ ...current, host: value })); }} />
                {note("host")}
              </RecordField>
              <RecordField label="Port">
                <Input className="font-mono" value={portText} inputMode="numeric" {...checked("port")}
                  onChange={(event) => {
                    const portText = event.target.value;
                    onState((current) => withDraft({ ...current, portText }, { ...current.draft, server: { ...serverOf(current.draft), port: portOf(portText) ?? 0 } }));
                  }} />
                {note("port")}
              </RecordField>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <RecordField label="Database">
                <Input value={draft.default_database} maxLength={63} placeholder="orders" autoCorrect="off" autoCapitalize="off" spellCheck={false} {...checked("database")}
                  onChange={(event) => { const value = event.target.value; redraft((current) => ({ ...current, default_database: value })); }} />
                {note("database")}
              </RecordField>
              <RecordField label="User">
                <Input value={server.user} maxLength={128} placeholder="app" autoCorrect="off" autoCapitalize="off" spellCheck={false} {...checked("user")}
                  onChange={(event) => { const value = event.target.value; patchServer((current) => ({ ...current, user: value })); }} />
                {note("user")}
              </RecordField>
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${ID}-password`}>Password</Label>
              <div className="flex gap-2">
                {/* No autocomplete="off": paste and password managers fill this field. */}
                <Input
                  id={`${ID}-password`}
                  type={shown ? "text" : "password"}
                  value={password}
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  aria-describedby={`${ID}-password-note`}
                  onChange={(event) => {
                    const value = event.target.value;
                    onState((current) => withPassword(current, value));
                  }}
                />
                <Button type="button" variant="outline" aria-controls={`${ID}-password`} onClick={() => onState((current) => ({ ...current, shown: !current.shown }))}>
                  {shown ? "Hide" : "Show"}
                </Button>
              </div>
              {/* A saved database's empty field changes nothing: the line under it says what is kept, and the choice waits for a password. */}
              <RadioGroup.Root aria-label="Keep the password" value={keep} disabled={keepIdle} aria-disabled={keepIdle || undefined} onValueChange={(next) => onState((current) => ({ ...current, keep: next as Keep }))} className={segmented}>
                <RadioGroup.Item value="save" className={choice}>Save password</RadioGroup.Item>
                <RadioGroup.Item value="ask" className={choice}>Ask when connecting</RadioGroup.Item>
              </RadioGroup.Root>
              <div id={`${ID}-password-note`} className="space-y-1 text-xs text-muted-foreground">
                {saved && passwordState && <p>{passwordLines(passwordState, syncs)}</p>}
                {keep === "save" && !keepIdle && <p>{syncs ? "Saved passwords sync to your devices, end-to-end encrypted." : "Kept in this computer's keychain."}</p>}
                {keep === "ask" && password !== "" && <p>Lunport keeps this password until it quits, then asks again.</p>}
                {saved && syncs && savedPassword(passwordState) && <p>Forget password removes it on all your devices.</p>}
                {/* A remembered password can hide one the library holds, which Forget password removes as well. */}
                {saved && syncs && passwordState === "remembered" && <p>Forget password also removes a saved one on all your devices.</p>}
                {forget.error && <p role="alert" className="text-destructive">{forget.error}</p>}
              </div>
              {saved && hasPassword(passwordState) && (
                <Button type="button" variant="outline" size="sm" className="w-fit" disabled={forget.busy} onClick={onForget}>
                  {forget.busy && <LoaderCircle className="size-3 animate-spin" />}
                  Forget password
                </Button>
              )}
              {saved && syncs && !keepIdle && keep === "ask" && savedPassword(passwordState) && <p className="text-xs text-muted-foreground">This removes the saved password on all your devices.</p>}
            </div>
            <div className="space-y-2">
              <p className="text-sm font-medium">Environment</p>
              <RadioGroup.Root aria-label="Environment" aria-describedby={draft.environment === null ? `${ID}-environment-note` : undefined} value={draft.environment} onValueChange={(environment) => redraft((current) => ({ ...current, environment: environment as DatabaseEnvironment }))} className={segmented}>
                {environments.map(([value, label]) => (
                  <RadioGroup.Item key={value} value={value} className={choice}>
                    {label}
                  </RadioGroup.Item>
                ))}
              </RadioGroup.Root>
              {draft.environment === null && <p id={`${ID}-environment-note`} className="text-xs text-muted-foreground">Choose Dev, Staging or Prod.</p>}
            </div>
            <div className="space-y-2">
              <p className="text-sm font-medium">Route</p>
              <RadioGroup.Root aria-label="Route" value={draft.network} disabled={busy} className={segmented}
                onValueChange={(network) => {
                  onState((current) => {
                    const next: DatabaseDraft = network === "public" ? { ...current.draft, network: "public", via_host: undefined } : { ...current.draft, network: "private" };
                    return { ...withDraft(current, next), routeSearch: "" };
                  });
                }}>
                <RadioGroup.Item value="public" className={choice}>Direct</RadioGroup.Item>
                <RadioGroup.Item value="private" className={choice}>Through a host</RadioGroup.Item>
              </RadioGroup.Root>
              {draft.network === "private" && <>
                <p className="text-xs text-muted-foreground">
                  Lunport forwards a local port through this host while you use the database. Other programs on this computer can reach that port, so the database's own sign-in is what protects it.
                </p>
                {routeHostPicker({
                  overview,
                  host,
                  suggested: { label: "Library hosts", hosts },
                  search: state.routeSearch,
                  onSearch: (routeSearch) => onState((current) => ({ ...current, routeSearch })),
                  onPick: (id) => redraft((current) => ({ ...current, network: "private", via_host: id })),
                  busy,
                  createIapHost: missing && hosts.length === 0 ? createIapHost : undefined,
                })}
              </>}
            </div>
            <details open={state.advanced} onToggle={(event) => { const open = event.currentTarget.open; onState((current) => (current.advanced === open ? current : { ...current, advanced: open })); }} className="rounded-lg border p-3">
              <summary className="cursor-pointer text-sm font-medium">Advanced</summary>
              <div className="mt-3 space-y-3">
                <RecordField label="Encryption">
                  <select className={selectClass} value={server.tls} aria-describedby={`${ID}-tls-note`} onChange={(event) => { const tls = event.target.value as TlsMode; patchServer((current) => ({ ...current, tls })); }}>
                    {tlsModes.map((mode) => <option key={mode} value={mode}>{tlsLabels[mode]}</option>)}
                  </select>
                  <p id={`${ID}-tls-note`} className="text-xs text-muted-foreground">{tlsDescriptions[server.tls]}</p>
                </RecordField>
                {showsCa(draft) && (
                  <RecordField label="CA certificate">
                    <Textarea className="max-h-40 font-mono text-xs" value={server.ca_pem ?? ""} rows={4} placeholder="-----BEGIN CERTIFICATE-----" {...checked("ca", !verifies(server.tls) || !problem("ca") ? `${ID}-ca-note` : null)}
                      onChange={(event) => { const value = event.target.value; patchServer((current) => withOptional(current, "ca_pem", value)); }} />
                    {note("ca")}
                    {verifies(server.tls) ? (
                      !problem("ca") && <p id={`${ID}-ca-note`} className="text-xs text-muted-foreground">Leave it empty to check the certificate against the system's trusted certificates.</p>
                    ) : (
                      <>
                        <p id={`${ID}-ca-note`} className="text-xs text-muted-foreground">This mode does not check the server's certificate, so the CA is not used.</p>
                        <Button type="button" variant="outline" size="sm" className="w-fit" onClick={() => patchServer((current) => withOptional(current, "ca_pem", ""))}>
                          Remove certificate
                        </Button>
                      </>
                    )}
                  </RecordField>
                )}
                <RecordField label="Options">
                  <Input className="font-mono" value={server.options ?? ""} placeholder="-c search_path=app" aria-describedby={`${ID}-options-note`} autoCorrect="off" autoCapitalize="off" spellCheck={false}
                    onChange={(event) => { const value = event.target.value; patchServer((current) => withOptional(current, "options", value)); }} />
                  <p id={`${ID}-options-note`} className="text-xs text-muted-foreground">Sent to the server when Lunport signs in.</p>
                </RecordField>
              </div>
            </details>
          </fieldset>
        </TaskDialogBody>
      </form>
      <DialogFooter>
        <div className="flex min-w-0 flex-1 basis-60 flex-col gap-1 sm:flex-row sm:items-center sm:gap-2">
          {running ? (
            <Button type="button" variant="outline" className="w-fit" onClick={onCancelTest}>Cancel test</Button>
          ) : (
            <Button type="button" variant="outline" className="w-fit" disabled={busy}
              onClick={() => { if (missing) onState((current) => ({ ...current, hostMissing: true })); else onTest(); }}>Test connection</Button>
          )}
          {testLine && (
            <p role="status" className={cn("min-w-0 text-xs", test.state === "failed" ? "text-destructive" : "text-muted-foreground")}>
              {revealHidden(testLine)}
            </p>
          )}
        </div>
        {alert && (
          <p role="alert" className="min-w-0 flex-1 basis-60 self-center text-sm text-destructive">
            {alert}
          </p>
        )}
        <Button type="button" variant="outline" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" form="server-database-editor" disabled={busy || draft.environment === null}>
          {busy && <LoaderCircle className="size-3 animate-spin" />}
          Save database
        </Button>
      </DialogFooter>
    </>
  );
}

export type ServerDatabaseEditorProps = {
  /** The database to start from: a new one, or the saved one that is being changed. */
  initial: DatabaseDraft;
  /** The other saved databases. A PostgreSQL connection offers no local port, so none is proposed from them. */
  existing: SavedDatabase[];
  /** The library, whose hosts a connection can go through. */
  overview: RecordOverview;
  /** Whether a password saved for this database syncs (`passwordSyncs`). */
  syncs: boolean;
  busy: boolean;
  /** The sentence the last save failed with, if it did. */
  error: string | null;
  /** Told the record to save and the password typed, with where to keep it; `login` is null when none was typed, which leaves a saved one alone. */
  onSave: (database: SavedDatabase, login: Login | null) => void;
  onCancel: () => void;
  /** New IAP host: closes the dialog as Cancel does, then opens the host editor for a host that connects through IAP. */
  createIapHost: () => void;
  /** Told after every change whether the editor now differs from what it opened with, a typed password or URL counting, so that closing it can ask first. */
  onDirty?: (dirty: boolean) => void;
};

/**
 * The body and buttons of the New database / Edit database dialog for a PostgreSQL server, over `initial`. A saved database's password
 * state is read when the dialog opens. A connection test runs under an id of its own; one still running when the dialog closes is
 * cancelled, and a result that comes back for a test that is no longer the latest is dropped.
 */
export function ServerDatabaseEditor({ initial, overview, syncs, busy, error, onSave, onCancel, createIapHost, onDirty }: ServerDatabaseEditorProps) {
  const [opened] = useState(initial);
  const [state, setState] = useState(() => openingState(initial));
  const [forget, setForget] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null });
  const saved = initial.id !== "";
  const client = useQueryClient();
  const login = useQuery({ queryKey: loginStateKey(initial.id), queryFn: () => loginState(initial.id), enabled: saved, retry: false });
  const alive = useRef(true);
  // The test that runs, whose result is shown; any other that comes back was cancelled or replaced.
  const testing = useRef<string | null>(null);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      const id = testing.current;
      testing.current = null;
      if (id) void cancelDatabaseTest(id).catch(() => undefined);
    };
  }, []);
  useEffect(() => {
    onDirty?.(changed(state.draft, opened) || state.password !== "" || state.url !== "");
  }, [state.draft, state.password, state.url, opened, onDirty]);
  const finish = (id: string, test: TestRun) => {
    if (!alive.current || testing.current !== id) return;
    testing.current = null;
    setState((current) => withTestResult(current, id, test));
  };
  // A change that affects the connection drops the running test from the state: its answer is no longer wanted, so it is cancelled.
  useEffect(() => {
    const id = testing.current;
    if (id !== null && !(state.test.state === "running" && state.test.id === id)) {
      testing.current = null;
      void cancelDatabaseTest(id).catch(() => undefined);
    }
  }, [state.test]);
  const runTest = () => {
    const id = crypto.randomUUID();
    testing.current = id;
    setState((current) => ({ ...current, test: { state: "running", id } }));
    testDatabase(id, testRecord(state.draft, state.portText), state.password === "" ? null : state.password).then(
      (result) => finish(id, { state: "passed", line: testResultLine(result) }),
      (failure) => finish(id, { state: "failed", line: testFailureLine(revealHidden(errorMessage(failure))) }),
    );
  };
  const cancelTest = () => {
    const id = testing.current;
    if (id) void cancelDatabaseTest(id).catch(() => undefined);
  };
  const read = (text: string) => {
    setState((current) => ({ ...current, urlRead: { state: "reading" } }));
    void readUrl(text).then((outcome) => {
      if (alive.current) setState((current) => withUrlRead(current, text, outcome));
    });
  };
  const forgetPassword = () => {
    setForget({ busy: true, error: null });
    forgetLogin(initial.id).then(
      () => {
        if (!alive.current) return;
        setForget({ busy: false, error: null });
        void client.invalidateQueries({ queryKey: loginStateKey(initial.id) });
      },
      (failure) => { if (alive.current) setForget({ busy: false, error: revealHidden(errorMessage(failure)) }); },
    );
  };
  return (
    <ServerDatabaseEditorView
      state={state}
      passwordState={saved ? (login.data ?? null) : null}
      forget={forget}
      busy={busy}
      error={error}
      overview={overview}
      syncs={syncs}
      onState={setState}
      onReadUrl={read}
      onTest={runTest}
      onCancelTest={cancelTest}
      onForget={forgetPassword}
      onSave={onSave}
      onCancel={onCancel}
      createIapHost={createIapHost}
    />
  );
}
