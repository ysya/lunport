import { QueryClient } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { RadioGroup } from "radix-ui";
import type { ReactElement, ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { CommandItem } from "@/components/ui/command";
import { buttonsIn, buttonTag, DISABLED, elementsOf, text, textIn } from "@/components/keychain/test-markup";
import { referenceInvoke } from "@/lib/ipc";
import { renderHook } from "@/lib/test-ipc";
import { loginStateKey, newServerDatabase, type DatabaseDraft, type ParsedDatabaseUrl, type PasswordState, type SavedDatabase } from "@/lib/databases";
import { hostPayload, hostView, recordOverview } from "./fixtures";
import { RecordField } from "./form";
import { ServerDatabaseEditor, ServerDatabaseEditorView, type ServerDatabaseEditorViewProps } from "./ServerDatabaseEditor";
import {
  affectsConnection,
  fieldProblem,
  loginFor,
  openingState,
  readUrl,
  serverRecord,
  testFailureLine,
  testRecord,
  testResultLine,
  withDraft,
  withPassword,
  withTestResult,
  withUrlRead,
  type ServerEditorState,
} from "./server-database-editor";

vi.mock("@/lib/ipc", () => ({ referenceInvoke: vi.fn() }));
beforeEach(() => vi.mocked(referenceInvoke).mockReset());
const invoke = vi.mocked(referenceInvoke);

/*
 * There is no DOM here, so the editor is drawn two ways: as static markup (its words and the state of its controls), and as the element
 * tree of its hook-free view, whose callbacks the tests press. `editor` keeps the state the dialog keeps, with the same transitions.
 */

const PASSWORD = "s3cret-Pa55";
const WEB_1 = "00000000000000b1";
const LIBRARY = recordOverview({ hosts: [hostView({ id: WEB_1, payload: hostPayload({ alias: "web-1" }) })] });

/** A dev PostgreSQL connection as the list holds it. */
const SAVED: SavedDatabase = {
  id: "00000000000000c1",
  name: "Orders",
  engine: "postgres",
  project: "",
  region: "",
  instance: "",
  environment: "dev",
  network: "public",
  account: null,
  default_database: "orders",
  pam: null,
  local_port: null,
  server: { host: "db.example.com", port: 5432, user: "app", tls: "prefer" },
};

const PARSED: ParsedDatabaseUrl = {
  engine: "postgres",
  server: { host: "db.example.com", port: 6432, user: "app", tls: "verify_full", options: "-c search_path=app" },
  database: "orders",
  password: PASSWORD,
  notes: ["application_name is accepted but has no effect."],
};

type Options = { passwordState?: PasswordState | null; syncs?: boolean; error?: string | null; busy?: boolean; state?: Partial<ServerEditorState> };

function editor(initial: DatabaseDraft, options: Options = {}) {
  const kept = { state: { ...openingState(initial), ...options.state } };
  const reads: Promise<void>[] = [];
  const onSave = vi.fn();
  const onTest = vi.fn();
  const onCancelTest = vi.fn();
  const onForget = vi.fn();
  const props = (): ServerDatabaseEditorViewProps => ({
    state: kept.state,
    passwordState: options.passwordState ?? null,
    forget: { busy: false, error: null },
    busy: options.busy ?? false,
    error: options.error ?? null,
    overview: LIBRARY,
    syncs: options.syncs ?? false,
    onState: (update) => { kept.state = update(kept.state); },
    onReadUrl: (value) => {
      kept.state = { ...kept.state, urlRead: { state: "reading" } };
      reads.push(readUrl(value).then((outcome) => { kept.state = withUrlRead(kept.state, value, outcome); }));
    },
    onTest,
    onCancelTest,
    onForget,
    onSave,
    onCancel: vi.fn(),
    createIapHost: vi.fn(),
  });
  const tree = () => ServerDatabaseEditorView(props());
  const markup = () => renderToStaticMarkup(<>{tree()}</>);
  const settled = () => Promise.all(reads);
  return { kept, onSave, onTest, onCancelTest, onForget, tree, markup, settled };
}

const propsOf = <T,>(element: ReactElement) => element.props as unknown as T;
function fieldOf(tree: ReactNode, label: string): ReactElement {
  const field = elementsOf(tree, RecordField).find((element) => propsOf<{ label: string }>(element).label === label);
  if (!field) throw new Error(`no ${label} field`);
  return field;
}
const hasField = (tree: ReactNode, label: string) => elementsOf(tree, RecordField).some((element) => propsOf<{ label: string }>(element).label === label);
function controlOf(tree: ReactNode, label: string): ReactElement {
  const control = [Input, Textarea, "select"].flatMap((type) => elementsOf(fieldOf(tree, label), type))[0];
  if (!control) throw new Error(`no control in the ${label} field`);
  return control;
}
type Control = { value: string; onChange: (event: { target: { value: string } }) => void; onBlur: () => void; autoFocus?: boolean; "aria-describedby"?: string };
const control = (tree: ReactNode, label: string) => propsOf<Control>(controlOf(tree, label));
const typeInto = (tree: ReactNode, label: string, value: string) => control(tree, label).onChange({ target: { value } });
const valueOf = (tree: ReactNode, label: string) => control(tree, label).value;
/** The password input, which sits beside its Show button rather than straight in a field. */
const passwordInput = (tree: ReactNode) => propsOf<Control & { type: string; id: string }>(elementsOf(tree, Input).find((input) => propsOf<{ id?: string }>(input).id === "server-database-password")!);
function groupOf(tree: ReactNode, label: string) {
  const found = elementsOf(tree, RadioGroup.Root).find((element) => propsOf<Record<string, unknown>>(element)["aria-label"] === label);
  if (!found) throw new Error(`no ${label} control`);
  return propsOf<{ value: string; onValueChange: (value: string) => void }>(found);
}
const press = (tree: ReactNode, label: string) => buttonsIn(tree).find((button) => textIn(button) === label)!.props.onClick!();
/** Pastes `value` into the empty Connection URL field. */
function paste(tree: ReactNode, value: string) {
  const preventDefault = vi.fn();
  propsOf<{ onPaste: (event: unknown) => void }>(controlOf(tree, "Connection URL")).onPaste({
    clipboardData: { getData: () => value },
    preventDefault,
    currentTarget: { value: "", selectionStart: 0, selectionEnd: 0 },
  });
  expect(preventDefault, "the pasted text is not left in the field as it was").toHaveBeenCalled();
}
function submit(tree: ReactNode) {
  propsOf<{ onSubmit: (event: { preventDefault: () => void }) => void }>(elementsOf(tree, "form")[0]).onSubmit({ preventDefault: vi.fn() });
}

describe("the PostgreSQL connection editor", () => {
  it("pasting a URL fills the fields", async () => {
    invoke.mockResolvedValueOnce(PARSED);
    const dialog = editor(newServerDatabase("postgres"));
    paste(dialog.tree(), "postgresql://app:s3cret-Pa55@db.example.com:6432/orders?sslmode=verify-full&options=-c%20search_path%3Dapp");
    await dialog.settled();
    expect(invoke).toHaveBeenCalledWith("databases_parse_url", { text: expect.stringContaining("db.example.com") });
    const tree = dialog.tree();
    expect(valueOf(tree, "Host")).toBe("db.example.com");
    expect(valueOf(tree, "Port")).toBe("6432");
    expect(valueOf(tree, "User")).toBe("app");
    expect(valueOf(tree, "Database")).toBe("orders");
    expect(valueOf(tree, "Encryption")).toBe("verify_full");
    expect(valueOf(tree, "Options")).toBe("-c search_path=app");
    // The password moves to its own field, to be kept in the keychain, and the URL that carried it is cleared.
    expect(passwordInput(tree).value).toBe(PASSWORD);
    expect(passwordInput(tree).type).toBe("password");
    expect(groupOf(tree, "Keep the password").value).toBe("save");
    expect(valueOf(tree, "Connection URL")).toBe("");
    const html = dialog.markup();
    expect(text(html)).toContain("Filled in from the URL.");
    expect(text(html)).toContain("application_name is accepted but has no effect.");
    expect(html).not.toContain("postgresql://app:");
    // Blurring the empty field reads nothing again.
    control(dialog.tree(), "Connection URL").onBlur();
    expect(invoke).toHaveBeenCalledTimes(1);
  });

  it("a bad URL leaves the fields", async () => {
    invoke.mockRejectedValueOnce("Enter a URL that starts with postgresql://.");
    const dialog = editor({ ...newServerDatabase("postgres"), name: "Orders" });
    const before = dialog.kept.state.draft;
    typeInto(dialog.tree(), "Connection URL", "mysql://db.example.com/orders");
    // Typing reads nothing; leaving the field does.
    expect(invoke).not.toHaveBeenCalled();
    control(dialog.tree(), "Connection URL").onBlur();
    await dialog.settled();
    expect(dialog.kept.state.draft).toBe(before);
    expect(passwordInput(dialog.tree()).value).toBe("");
    const html = text(dialog.markup());
    expect(html).toContain("Enter a URL that starts with postgresql://.");
    expect(html).not.toContain("Filled in from the URL.");
    // The sentence is tied to the field, and the same text is not read twice.
    expect(control(dialog.tree(), "Connection URL")["aria-describedby"]).toBe("server-database-url-note");
    control(dialog.tree(), "Connection URL").onBlur();
    expect(invoke).toHaveBeenCalledTimes(1);
  });

  it("advanced opens for a verify mode", () => {
    const plain = editor(SAVED);
    expect(propsOf<{ open: boolean }>(elementsOf(plain.tree(), "details")[0]).open).toBe(false);
    const verified = editor({ ...SAVED, server: { ...SAVED.server!, tls: "verify_ca" } });
    expect(propsOf<{ open: boolean }>(elementsOf(verified.tree(), "details")[0]).open).toBe(true);
    // Options alone open it too, and choosing Prefer again does not close it under the person.
    const options = editor({ ...SAVED, server: { ...SAVED.server!, options: "-c search_path=app" } });
    expect(propsOf<{ open: boolean }>(elementsOf(options.tree(), "details")[0]).open).toBe(true);
    typeInto(verified.tree(), "Encryption", "prefer");
    expect(propsOf<{ open: boolean }>(elementsOf(verified.tree(), "details")[0]).open).toBe(true);
    // Each mode says what it does.
    expect(text(verified.markup())).toContain("Encrypts when the server offers it; does not check the server's certificate.");
  });

  it("CA field shows only for verify modes", () => {
    const dialog = editor(SAVED);
    for (const [tls, shown] of [["disable", false], ["prefer", false], ["require", false], ["verify_ca", true], ["verify_full", true]] as const) {
      typeInto(dialog.tree(), "Encryption", tls);
      expect(hasField(dialog.tree(), "CA certificate"), tls).toBe(shown);
    }
    typeInto(dialog.tree(), "CA certificate", "not a certificate");
    control(dialog.tree(), "CA certificate").onBlur();
    expect(text(dialog.markup())).toContain("Paste the CA certificate as PEM (8 KiB at most).");
    // Cleared, the field goes with the mode again.
    typeInto(dialog.tree(), "CA certificate", "");
    typeInto(dialog.tree(), "Encryption", "require");
    expect(hasField(dialog.tree(), "CA certificate")).toBe(false);
  });

  const CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
  const NOT_USED = "This mode does not check the server's certificate, so the CA is not used.";

  it("a_saved_ca_is_kept_under_any_mode", () => {
    const withCa: SavedDatabase = { ...SAVED, server: { ...SAVED.server!, tls: "require", ca_pem: CA } };
    const dialog = editor(withCa);
    typeInto(dialog.tree(), "Name", "Orders (replica)");
    submit(dialog.tree());
    expect(dialog.onSave).toHaveBeenCalledWith({ ...withCa, name: "Orders (replica)" }, null);
    // The mode never decides it: a CA typed under a verify mode stays when the mode changes.
    const typed = editor({ ...SAVED, server: { ...SAVED.server!, tls: "verify_ca" } });
    typeInto(typed.tree(), "CA certificate", CA);
    typeInto(typed.tree(), "Encryption", "disable");
    expect(serverRecord(typed.kept.state.draft, "5432")?.server?.ca_pem).toBe(CA);
    expect(serverRecord(SAVED, "5432")?.server).not.toHaveProperty("ca_pem");
  });

  it("the_ca_field_shows_when_a_ca_is_set", () => {
    const dialog = editor({ ...SAVED, server: { ...SAVED.server!, tls: "require", ca_pem: CA } });
    expect(propsOf<{ open: boolean }>(elementsOf(dialog.tree(), "details")[0]).open).toBe(true);
    expect(valueOf(dialog.tree(), "CA certificate")).toBe(CA);
    expect(text(dialog.markup())).toContain(NOT_USED);
    // Under a verify mode the CA is used, and the line is not shown.
    typeInto(dialog.tree(), "Encryption", "verify_full");
    expect(hasField(dialog.tree(), "CA certificate")).toBe(true);
    expect(text(dialog.markup())).not.toContain(NOT_USED);
    expect(buttonsIn(dialog.tree()).some((button) => textIn(button) === "Remove certificate")).toBe(false);
  });

  it("removing_the_certificate_clears_it", () => {
    const dialog = editor({ ...SAVED, server: { ...SAVED.server!, tls: "prefer", ca_pem: CA } });
    press(dialog.tree(), "Remove certificate");
    expect(dialog.kept.state.draft.server).not.toHaveProperty("ca_pem");
    expect(hasField(dialog.tree(), "CA certificate")).toBe(false);
    submit(dialog.tree());
    expect((dialog.onSave.mock.calls[0][0] as SavedDatabase).server).toEqual(SAVED.server);
  });

  it("the saved-password line follows the state", () => {
    const lines: [PasswordState, string, boolean][] = [
      ["saved", "A password is saved in the keychain.", true],
      ["remembered", "Remembered until Lunport quits.", true],
      ["none", "No password is saved.", false],
      ["stale", "The saved password belongs to earlier settings of this database. Enter it again.", true],
      ["refused", "The saved password was refused. Enter the current one.", true],
      ["conflict", "This password was changed on two devices. Choose which to keep in Sync.", true],
      ["locked", "Unlock your library to use the saved password.", false],
    ];
    for (const [state, line, forget] of lines) {
      const dialog = editor(SAVED, { passwordState: state });
      const html = text(dialog.markup());
      expect(html, state).toContain(line);
      for (const [, other] of lines.filter(([candidate]) => candidate !== state)) expect(html, state).not.toContain(other);
      expect(buttonsIn(dialog.tree()).some((button) => textIn(button) === "Forget password"), state).toBe(forget);
      expect(passwordInput(dialog.tree()).value).toBe("");
    }
    const dialog = editor(SAVED, { passwordState: "saved" });
    press(dialog.tree(), "Forget password");
    expect(dialog.onForget).toHaveBeenCalledTimes(1);
    // A new database says nothing of a saved password.
    expect(text(editor(newServerDatabase("postgres")).markup())).not.toContain("No password is saved.");
  });

  it("says where a saved password goes", () => {
    const note = (options: Options) => text(editor(SAVED, options).markup());
    expect(note({})).toContain("Save password");
    expect(note({})).not.toContain("Save in keychain");
    // A password to save, under Save password.
    const typed = (syncs: boolean) => text(editor(SAVED, { syncs, state: { password: "typed", keep: "save" } }).markup());
    expect(typed(true)).toContain("Saved passwords sync to your devices, end-to-end encrypted.");
    expect(typed(true)).not.toContain("Kept in this computer's keychain.");
    expect(typed(false)).toContain("Kept in this computer's keychain.");
    expect(typed(false)).not.toContain("Saved passwords sync");
    // The line for a saved password.
    expect(note({ passwordState: "saved", syncs: true })).toContain("A password is saved. It syncs to your devices.");
    expect(note({ passwordState: "saved", syncs: false })).toContain("A password is saved in the keychain.");
    expect(note({ passwordState: "conflict", syncs: true })).toContain("This password was changed on two devices. Choose which to keep in Sync.");
    expect(note({ passwordState: "locked", syncs: true })).toContain("Unlock your library to use the saved password.");
    // Ask when connecting with a saved password removes it everywhere.
    const removes = "This removes the saved password on all your devices.";
    for (const state of ["saved", "stale", "refused", "conflict"] as const) {
      expect(note({ passwordState: state, syncs: true, state: { keep: "ask", password: "typed" } }), state).toContain(removes);
      expect(note({ passwordState: state, syncs: false, state: { keep: "ask", password: "typed" } }), state).not.toContain(removes);
    }
    for (const state of ["remembered", "none", "locked"] as const) expect(note({ passwordState: state, syncs: true, state: { keep: "ask", password: "typed" } }), state).not.toContain(removes);
    expect(note({ passwordState: "saved", syncs: true, state: { keep: "save", password: "typed" } })).not.toContain(removes);
    // Nothing is typed, so the choice waits and this line is not shown.
    expect(note({ passwordState: "saved", syncs: true })).not.toContain(removes);
    // Beside Forget password, whatever is typed or chosen.
    const forgetLine = "Forget password removes it on all your devices.";
    for (const state of ["saved", "stale", "refused", "conflict"] as const) {
      expect(note({ passwordState: state, syncs: true }), state).toContain(forgetLine);
      expect(note({ passwordState: state, syncs: false }), state).not.toContain(forgetLine);
    }
    for (const state of ["remembered", "none", "locked"] as const) expect(note({ passwordState: state, syncs: true }), state).not.toContain(forgetLine);
    // A remembered password may hide a saved one, which Forget password removes too.
    const forgetRemembered = "Forget password also removes a saved one on all your devices.";
    expect(note({ passwordState: "remembered", syncs: true })).toContain(forgetRemembered);
    expect(note({ passwordState: "remembered", syncs: false })).not.toContain(forgetRemembered);
    for (const state of ["saved", "stale", "refused", "conflict", "none", "locked"] as const) expect(note({ passwordState: state, syncs: true }), state).not.toContain(forgetRemembered);
    // Forget password is offered for a conflict, not for a locked library.
    const forgets = (state: PasswordState) => buttonsIn(editor(SAVED, { passwordState: state }).tree()).some((button) => textIn(button) === "Forget password");
    expect(forgets("conflict")).toBe(true);
    expect(forgets("locked")).toBe(false);
  });

  it("forgetting the password reads the sign-in state again where the details read it too", async () => {
    invoke.mockImplementation(async (command: string) => (command === "databases_login_state" ? "saved" : undefined));
    const client = new QueryClient();
    const invalidated = vi.spyOn(client, "invalidateQueries");
    const view = renderHook(client, () => ServerDatabaseEditor({
      initial: SAVED, existing: [SAVED], overview: LIBRARY, syncs: false, busy: false, error: null, onSave: vi.fn(), onCancel: vi.fn(), createIapHost: vi.fn(),
    })) as ReactElement<ServerDatabaseEditorViewProps>;
    view.props.onForget();
    await vi.waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: loginStateKey(SAVED.id) }));
    expect(invoke).toHaveBeenCalledWith("databases_forget_login", { id: SAVED.id });
  });

  it("test result line", () => {
    expect(testResultLine({ tls: "verified", server_version: "16.4", elapsed_ms: 212 })).toBe("Connected · PostgreSQL 16.4 · TLS · verified · 212 ms");
    expect(testResultLine({ tls: "plain", server_version: "15.2", elapsed_ms: 9 })).toBe("Connected · PostgreSQL 15.2 · Not encrypted · 9 ms");
    expect(testFailureLine("Sign-in failed: password missing")).toBe("Sign-in failed: The server asks for a password. Enter it above.");
    expect(testFailureLine("Sign-in failed: Wrong password for app.")).toBe("Sign-in failed: Wrong password for app.");
    // While it runs the button cancels it; its result is shown once it is back.
    const running = editor(SAVED, { state: { test: { state: "running", id: "t1" } } });
    expect(buttonsIn(running.tree()).some((button) => textIn(button) === "Test connection")).toBe(false);
    press(running.tree(), "Cancel test");
    expect(running.onCancelTest).toHaveBeenCalledTimes(1);
    const idle = editor(SAVED);
    press(idle.tree(), "Test connection");
    expect(idle.onTest).toHaveBeenCalledTimes(1);
    const passed = editor(SAVED, { state: { test: { state: "passed", line: "Connected · PostgreSQL 16.4 · TLS · verified · 212 ms" } } });
    expect(text(passed.markup())).toContain("Connected · PostgreSQL 16.4 · TLS · verified · 212 ms");
    // A test needs an environment: a draft without one is tested as Dev.
    expect(testRecord({ ...SAVED, environment: null }, "5432").environment).toBe("dev");
    // A URL fills in no name, and a test before one is typed still runs.
    expect(testRecord({ ...SAVED, name: " " }, "5432").name).toBe("Connection test");
    expect(testRecord(SAVED, "5432").name).toBe("Orders");
  });

  it("save sends no password in the record", () => {
    const dialog = editor(newServerDatabase("postgres"), { state: { routeSearch: "" } });
    typeInto(dialog.tree(), "Name", " Orders ");
    typeInto(dialog.tree(), "Host", "db.example.com");
    typeInto(dialog.tree(), "Database", "orders");
    typeInto(dialog.tree(), "User", "app");
    passwordInput(dialog.tree()).onChange({ target: { value: PASSWORD } });
    expect(groupOf(dialog.tree(), "Keep the password").value).toBe("save");
    // No environment yet: Save is off and says why.
    expect(buttonTag(dialog.markup(), "Save database")).toContain(DISABLED);
    expect(text(dialog.markup())).toContain("Choose Dev, Staging or Prod.");
    groupOf(dialog.tree(), "Environment").onValueChange("staging");
    groupOf(dialog.tree(), "Route").onValueChange("private");
    elementsOf(dialog.tree(), CommandItem).map((item) => propsOf<{ onSelect: () => void }>(item))[0]?.onSelect();
    submit(dialog.tree());
    expect(dialog.onSave).toHaveBeenCalledTimes(1);
    const [record, login] = dialog.onSave.mock.calls[0] as [SavedDatabase, unknown];
    expect(JSON.stringify(record)).not.toContain(PASSWORD);
    expect(record).toEqual({
      id: "",
      name: "Orders",
      engine: "postgres",
      project: "",
      region: "",
      instance: "",
      environment: "staging",
      network: "private",
      via_host: WEB_1,
      account: null,
      default_database: "orders",
      pam: null,
      local_port: null,
      server: { host: "db.example.com", port: 5432, user: "app", tls: "prefer" },
    });
    expect(login).toEqual({ password: PASSWORD, save: true });
    // Ask when connecting keeps it until Lunport quits; an empty field leaves a saved one alone.
    expect(loginFor(PASSWORD, "ask")).toEqual({ password: PASSWORD, save: false });
    expect(loginFor("", null)).toBeNull();
    const saved = editor(SAVED);
    expect(groupOf(saved.tree(), "Keep the password").value).toBe("ask");
    submit(saved.tree());
    expect(saved.onSave).toHaveBeenCalledWith(SAVED, null);
  });

  it("checks each field when it loses focus and holds Save until they are right", () => {
    const dialog = editor(newServerDatabase("postgres"));
    expect(text(dialog.markup())).not.toContain("Enter the server's host name or address.");
    typeInto(dialog.tree(), "Host", "db example");
    control(dialog.tree(), "Host").onBlur();
    expect(text(dialog.markup())).toContain("Enter the server's host name or address.");
    expect(control(dialog.tree(), "Host")["aria-describedby"]).toBe("server-database-host-error");
    typeInto(dialog.tree(), "Port", "70000");
    control(dialog.tree(), "Port").onBlur();
    expect(text(dialog.markup())).toContain("Enter the server's port, from 1 to 65535.");
    groupOf(dialog.tree(), "Environment").onValueChange("dev");
    submit(dialog.tree());
    expect(dialog.onSave).not.toHaveBeenCalled();
    // Save shows every field's sentence.
    const html = text(dialog.markup());
    for (const sentence of ["Enter a database name (up to 128 characters).", "Enter the database user (up to 128 characters).", "Enter the database to open, such as postgres."]) expect(html).toContain(sentence);
    expect(fieldProblem({ ...SAVED, name: "x".repeat(129) }, "5432", "name")).toBe("Enter a database name (up to 128 characters).");
    expect(fieldProblem({ ...SAVED, default_database: "d".repeat(64) }, "5432", "database")).toBe("Enter the database to open, such as postgres.");
    expect(fieldProblem(SAVED, "5432.5", "port")).toBe("Enter the server's port, from 1 to 65535.");
    for (const field of ["name", "host", "port", "user", "database", "ca"] as const) expect(fieldProblem(SAVED, "5432", field), field).toBeNull();
  });

  it("the password radio follows the field until it is chosen, and the backend's sentence is shown", () => {
    const dialog = editor(newServerDatabase("postgres"), { error: "Enter the server's host name or address." });
    expect(groupOf(dialog.tree(), "Keep the password").value).toBe("ask");
    passwordInput(dialog.tree()).onChange({ target: { value: PASSWORD } });
    expect(groupOf(dialog.tree(), "Keep the password").value).toBe("save");
    groupOf(dialog.tree(), "Keep the password").onValueChange("ask");
    expect(text(dialog.markup())).toContain("Lunport keeps this password until it quits, then asks again.");
    // Show turns the field to text and back.
    press(dialog.tree(), "Show");
    expect(passwordInput(dialog.tree()).type).toBe("text");
    expect(text(dialog.markup())).toContain("Enter the server's host name or address.");
  });

  it("only a change that affects the connection drops a test result", () => {
    const base: DatabaseDraft = { ...SAVED, server: { ...SAVED.server!, ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", options: "-c search_path=app" } };
    const changes: [string, DatabaseDraft, boolean][] = [
      ["host", { ...base, server: { ...base.server!, host: "db2.example.com" } }, true],
      ["port", { ...base, server: { ...base.server!, port: 6432 } }, true],
      ["user", { ...base, server: { ...base.server!, user: "report" } }, true],
      ["database", { ...base, default_database: "billing" }, true],
      ["encryption", { ...base, server: { ...base.server!, tls: "require" } }, true],
      ["CA certificate", { ...base, server: { ...base.server!, ca_pem: undefined } }, true],
      ["options", { ...base, server: { ...base.server!, options: "-c search_path=public" } }, true],
      ["route", { ...base, network: "private", via_host: WEB_1 }, true],
      ["name", { ...base, name: "Orders (replica)" }, false],
      ["environment", { ...base, environment: "prod" }, false],
      ["nothing", { ...base }, false],
    ];
    for (const [what, after, affects] of changes) expect(affectsConnection(base, after), what).toBe(affects);
    const passed: ServerEditorState = { ...openingState(base), test: { state: "passed", line: "Connected · PostgreSQL 16.4 · TLS · verified · 212 ms" } };
    const running: ServerEditorState = { ...openingState(base), test: { state: "running", id: "t1" } };
    for (const [what, after, affects] of changes) {
      expect(withDraft(passed, after).test.state, what).toBe(affects ? "idle" : "passed");
      expect(withDraft(running, after).test.state, what).toBe(affects ? "idle" : "running");
    }
    // A typed password affects the connection too.
    expect(withPassword(passed, PASSWORD).test.state).toBe("idle");
    expect(withPassword(running, PASSWORD).test.state).toBe("idle");
    // So does a pasted URL whose only difference is its password.
    const read = withUrlRead(openingState(base), "postgresql://db.example.com", { parsed: PARSED });
    const shown: ServerEditorState = { ...read, test: { state: "passed", line: "Connected · PostgreSQL 16.4 · TLS · verified · 212 ms" } };
    expect(withUrlRead(shown, "postgresql://db.example.com", { parsed: PARSED }).test.state, "the same URL again").toBe("passed");
    const other = withUrlRead(shown, "postgresql://db.example.com", { parsed: { ...PARSED, password: "another one" } });
    expect(other.password).toBe("another one");
    expect(other.test.state).toBe("idle");
  });

  it("a result arriving for a superseded run shows nothing", () => {
    const running: ServerEditorState = { ...openingState(SAVED), test: { state: "running", id: "t1" } };
    const result = { state: "passed", line: "Connected · PostgreSQL 16.4 · TLS · verified · 212 ms" } as const;
    expect(withTestResult(running, "t1", result).test).toEqual(result);
    // The host changed while it ran: its answer no longer describes the fields.
    const moved = withDraft(running, { ...SAVED, server: { ...SAVED.server!, host: "db2.example.com" } });
    const after = withTestResult(moved, "t1", result);
    expect(after.test.state).toBe("idle");
    const dialog = editor(SAVED, { state: after });
    expect(text(dialog.markup())).not.toContain("Connected");
    // Nor does an answer for a run that a newer one replaced.
    expect(withTestResult({ ...running, test: { state: "running", id: "t2" } }, "t1", result).test).toEqual({ state: "running", id: "t2" });
  });

  it("saved records come back unchanged when nothing was edited", () => {
    const CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    for (const tls of ["require", "verify_full"] as const) {
      const record: SavedDatabase = { ...SAVED, network: "private", via_host: WEB_1, server: { host: "db.example.com", port: 6432, user: "app", tls, ca_pem: CA, options: " -c search_path=app " } };
      const opened = openingState(record);
      expect(serverRecord(opened.draft, String(record.server!.port), opened.draft), tls).toEqual(record);
    }
    // A field the person changed is saved without the spaces around it.
    const record: SavedDatabase = { ...SAVED, server: { ...SAVED.server!, options: " -c a=b " } };
    const opened = openingState(record).draft;
    const edited = { ...opened, name: " Orders 2 ", server: { ...opened.server!, options: " -c a=c " } };
    expect(serverRecord(edited, "5432", opened)).toMatchObject({ name: "Orders 2", server: { options: "-c a=c" } });
  });

  it("the CA hint claims a check only under a verify mode", () => {
    const CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    const verify = text(editor({ ...SAVED, server: { ...SAVED.server!, tls: "verify_ca" } }).markup());
    expect(verify).toContain("Leave it empty to check the certificate against the system's trusted certificates.");
    for (const tls of ["disable", "prefer", "require"] as const) {
      const html = text(editor({ ...SAVED, server: { ...SAVED.server!, tls, ca_pem: CA } }).markup());
      expect(html, tls).not.toContain("Leave it empty");
      expect(html, tls).toContain("This mode does not check the server's certificate, so the CA is not used.");
      expect(fieldProblem({ ...SAVED, server: { ...SAVED.server!, tls, ca_pem: "not a certificate" } }, "5432", "ca"), tls).toBe("Paste the CA certificate as PEM (8 KiB at most).");
    }
    // The hints are tied to their controls.
    const dialog = editor({ ...SAVED, server: { ...SAVED.server!, tls: "verify_ca" } });
    expect(control(dialog.tree(), "CA certificate")["aria-describedby"]).toBe("server-database-ca-note");
    expect(control(dialog.tree(), "Options")["aria-describedby"]).toBe("server-database-options-note");
    const fresh = editor(newServerDatabase("postgres"));
    expect(propsOf<Record<string, unknown>>(elementsOf(fresh.tree(), RadioGroup.Root).find((element) => propsOf<Record<string, unknown>>(element)["aria-label"] === "Environment")!)["aria-describedby"]).toBe("server-database-environment-note");
  });

  it("a saved database's keeping choice waits for a typed password", () => {
    const dialog = editor(SAVED, { passwordState: "saved" });
    const group = () => propsOf<Record<string, unknown>>(elementsOf(dialog.tree(), RadioGroup.Root).find((element) => propsOf<Record<string, unknown>>(element)["aria-label"] === "Keep the password")!);
    expect(group().disabled).toBe(true);
    expect(group()["aria-disabled"]).toBe(true);
    passwordInput(dialog.tree()).onChange({ target: { value: PASSWORD } });
    expect(group().disabled).toBe(false);
    // A new database's choice is open from the start.
    const fresh = editor(newServerDatabase("postgres"));
    expect(propsOf<Record<string, unknown>>(elementsOf(fresh.tree(), RadioGroup.Root).find((element) => propsOf<Record<string, unknown>>(element)["aria-label"] === "Keep the password")!).disabled).toBeFalsy();
    // Show changes its label only.
    const show = buttonsIn(dialog.tree()).find((button) => textIn(button) === "Show")!;
    expect(propsOf<Record<string, unknown>>(show)["aria-pressed"]).toBeUndefined();
  });

  it("testing through a host before one is chosen asks for the host", () => {
    const dialog = editor({ ...SAVED, network: "private" });
    press(dialog.tree(), "Test connection");
    expect(dialog.onTest).not.toHaveBeenCalled();
    expect(text(dialog.markup())).toContain("Choose a host to connect through.");
  });

  it("first focus goes to the URL for a new database and to Name for a saved one", () => {
    expect(control(editor(newServerDatabase("postgres")).tree(), "Connection URL").autoFocus).toBe(true);
    expect(control(editor(newServerDatabase("postgres")).tree(), "Name").autoFocus).toBeFalsy();
    expect(control(editor(SAVED).tree(), "Name").autoFocus).toBe(true);
    expect(text(editor(SAVED).markup())).not.toContain("Lunport forwards a local port through this host");
    const through = editor({ ...SAVED, network: "private", via_host: WEB_1 });
    expect(text(through.markup())).toContain(
      "Lunport forwards a local port through this host while you use the database. Other programs on this computer can reach that port, so the database's own sign-in is what protects it.",
    );
  });
});
