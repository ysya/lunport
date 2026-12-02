import { errorMessage } from "@/lib/utils";
import { revealHidden } from "@/lib/reveal-hidden";
import {
  parseDatabaseUrl,
  routeHost,
  tlsStateLabels,
  type ConnectionTest,
  type DatabaseDraft,
  type ParsedDatabaseUrl,
  type PasswordState,
  type SavedDatabase,
  type TlsMode,
} from "@/lib/databases";
import type { ServerTarget } from "@/bindings/ServerTarget";

/*
 * What the PostgreSQL connection editor decides without drawing anything: the sentence beside each field, the record it saves (which
 * never holds the password), what a pasted connection URL fills in, how a connection test reads, and the state the editor keeps.
 */

/** The fields that are checked when they lose focus. */
export type Field = "name" | "host" | "port" | "user" | "database" | "ca";
export const FIELDS: Field[] = ["name", "host", "port", "user", "database", "ca"];

/** The server a draft is on, or an empty one on PostgreSQL's usual port for a draft that has none yet. */
export const serverOf = (draft: DatabaseDraft): ServerTarget => draft.server ?? { host: "", port: 5432, user: "", tls: "prefer" };

/** Whether the TLS mode checks the server's certificate, and so uses a CA certificate. */
export const verifies = (tls: TlsMode) => tls === "verify_ca" || tls === "verify_full";

/** Whether the draft holds a CA certificate. */
export const holdsCa = (draft: DatabaseDraft) => !!serverOf(draft).ca_pem?.trim();

/** Whether the CA certificate field is shown: for a mode that checks the certificate, or while the draft holds one under any mode. */
export const showsCa = (draft: DatabaseDraft) => verifies(serverOf(draft).tls) || holdsCa(draft);

/** What each TLS mode does, in one line under the Encryption field. */
export const tlsDescriptions: Record<TlsMode, string> = {
  disable: "Nothing is encrypted.",
  prefer: "Encrypts when the server offers it; does not check the server's certificate.",
  require: "Always encrypts; does not check the server's certificate.",
  verify_ca: "Always encrypts and checks the certificate's issuer.",
  verify_full: "Always encrypts and checks the certificate's issuer and the server's name.",
};

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/;

/** A port as typed: a whole number from 1 to 65535, else none. */
export function portOf(text: string): number | null {
  if (!/^\d+$/.test(text.trim())) return null;
  const port = Number(text.trim());
  return port >= 1 && port <= 65535 ? port : null;
}

/**
 * The sentence beside `field` when what it holds cannot be saved, else null. The sentences are the backend's, which checks again on
 * save. `portText` is the port as typed, which the draft cannot hold while it is not a number.
 */
export function fieldProblem(draft: DatabaseDraft, portText: string, field: Field): string | null {
  const server = serverOf(draft);
  switch (field) {
    case "name":
      return draft.name.trim() === "" || [...draft.name].length > 128 ? "Enter a database name (up to 128 characters)." : null;
    case "host":
      return server.host.trim() === "" || /\s/.test(server.host.trim()) ? "Enter the server's host name or address." : null;
    case "port":
      return portOf(portText) === null ? "Enter the server's port, from 1 to 65535." : null;
    case "user":
      return server.user.trim() === "" || [...server.user].length > 128 ? "Enter the database user (up to 128 characters)." : null;
    case "database":
      return draft.default_database.trim() === "" || [...draft.default_database].length > 63 ? "Enter the database to open, such as postgres." : null;
    case "ca": {
      const pem = server.ca_pem?.trim() ?? "";
      return pem !== "" && !PEM_BLOCK.test(pem) ? "Paste the CA certificate as PEM (8 KiB at most)." : null;
    }
  }
}

/** Whether Advanced starts open: the encryption is not the usual `prefer`, or a CA certificate or options are set. */
export function advancedOpen(draft: DatabaseDraft): boolean {
  const server = serverOf(draft);
  return server.tls !== "prefer" || !!server.ca_pem?.trim() || !!server.options?.trim();
}

/**
 * The PostgreSQL connection as it is saved: none of Cloud SQL's fields, the host it goes through only when it goes through one, the CA
 * certificate exactly as the draft holds it (whatever the mode, so that an edit never drops one the person did not remove), and options
 * only when there are some. A text field the person changed from what the editor opened with (`opened`; none: every field) is saved
 * without the spaces around it; one left alone is saved as it was, so that a saved record comes back unchanged when nothing was edited.
 * It holds no password, which is not one of its arguments. None while no environment is chosen, which a record needs.
 */
export function serverRecord(draft: DatabaseDraft, portText: string, opened: DatabaseDraft | null = null): SavedDatabase | null {
  if (draft.environment === null) return null;
  const typed = serverOf(draft);
  const was = opened ? serverOf(opened) : null;
  const tidy = (now: string, then: string | undefined) => (opened !== null && now === then ? now : now.trim());
  const ca = typed.ca_pem ?? "";
  const options = tidy(typed.options ?? "", was?.options);
  const server: ServerTarget = {
    host: tidy(typed.host, was?.host),
    port: portOf(portText) ?? 0,
    user: tidy(typed.user, was?.user),
    tls: typed.tls,
    ...(ca.trim() !== "" ? { ca_pem: ca } : {}),
    ...(options.trim() !== "" ? { options } : {}),
  };
  const host = routeHost(draft);
  return {
    id: draft.id,
    name: tidy(draft.name, opened?.name),
    engine: "postgres",
    project: "",
    region: "",
    instance: "",
    environment: draft.environment,
    network: draft.network,
    ...(host === null ? {} : { via_host: host }),
    account: null,
    default_database: tidy(draft.default_database, opened?.default_database),
    pam: null,
    local_port: null,
    server,
  };
}

/**
 * The draft a connection test is given. The backend checks it as a saved database, so one with no environment yet is tested as Dev and
 * one with no name yet under a stand-in name; neither is saved.
 */
export const testRecord = (draft: DatabaseDraft, portText: string): SavedDatabase =>
  serverRecord({ ...draft, environment: draft.environment ?? "dev", name: draft.name.trim() || "Connection test" }, portText)!;

/** What the result line says of a test that connected, such as `Connected · PostgreSQL 16.4 · TLS · verified · 212 ms`. */
export const testResultLine = (test: ConnectionTest) =>
  `Connected · PostgreSQL ${test.server_version} · ${tlsStateLabels[test.tls]} · ${test.elapsed_ms} ms`;

const PASSWORD_MISSING = "Sign-in failed: password missing";

/** What the result line says of a test that failed: the backend's sentence, except for a server that asked for a password it was not given. */
export const testFailureLine = (sentence: string) =>
  sentence === PASSWORD_MISSING ? "Sign-in failed: The server asks for a password. Enter it above." : sentence;

/** What the Password field says of the password this device holds for a saved database. */
export const passwordLines = (state: PasswordState, syncs: boolean): string => ({
  saved: syncs ? "A password is saved. It syncs to your devices." : "A password is saved in the keychain.",
  remembered: "Remembered until Lunport quits.",
  none: "No password is saved.",
  stale: "The saved password belongs to earlier settings of this database. Enter it again.",
  refused: "The saved password was refused. Enter the current one.",
  conflict: "This password was changed on two devices. Choose which to keep in Sync.",
  locked: "Unlock your library to use the saved password.",
})[state];

/** Whether this device holds a password for the saved database that Forget password can let go of. */
export const hasPassword = (state: PasswordState | null) =>
  state === "saved" || state === "remembered" || state === "stale" || state === "refused" || state === "conflict";

/** Whether a password is saved for the database, so that choosing Ask when connecting removes it. */
export const savedPassword = (state: PasswordState | null) => state === "saved" || state === "stale" || state === "refused" || state === "conflict";

/** Where a typed password is kept: in the keychain, or in memory until Lunport quits (Ask when connecting). */
export type Keep = "save" | "ask";

/** The keeping chosen, or, until the person chooses, the keychain when a password is typed and asking when none is. */
export const keepOf = (password: string, chosen: Keep | null): Keep => chosen ?? (password === "" ? "ask" : "save");

/** The password the page keeps once the database is saved, and where; none when nothing was typed, which leaves a saved one alone. */
export type Login = { password: string; save: boolean };
export const loginFor = (password: string, chosen: Keep | null): Login | null =>
  password === "" ? null : { password, save: keepOf(password, chosen) === "save" };

/** `draft` filled in from a parsed connection URL: where the server is, who signs in, the database, the encryption, the CA and the options. */
export function withParsed(draft: DatabaseDraft, parsed: ParsedDatabaseUrl): DatabaseDraft {
  const { host, port, user, tls, ca_pem, options } = parsed.server;
  const server: ServerTarget = { host, port, user, tls, ...(ca_pem ? { ca_pem } : {}), ...(options ? { options } : {}) };
  return { ...draft, server, default_database: parsed.database };
}

/** What became of the Connection URL field's text: nothing yet, being read, read into the fields (with its notes), or refused. */
export type UrlRead =
  | { state: "idle" }
  | { state: "reading" }
  | { state: "filled"; notes: string[] }
  | { state: "failed"; message: string; text: string };

/** How a connection test stands: none yet, running as `id`, or its result line. */
export type TestRun = { state: "idle" } | { state: "running"; id: string } | { state: "passed"; line: string } | { state: "failed"; line: string };

/** What the editor keeps while it is open. The password lives here only, never in the draft. */
export type ServerEditorState = {
  /** The database the editor opened with, against which a saved field counts as changed. */
  opened: DatabaseDraft;
  draft: DatabaseDraft;
  /** The port as typed. */
  portText: string;
  /** The Connection URL field's text. */
  url: string;
  urlRead: UrlRead;
  password: string;
  /** Whether the password is shown as text. */
  shown: boolean;
  /** The keeping the person chose, or none yet. */
  keep: Keep | null;
  /** The fields that lost focus, or all of them once Save was pressed: they say what is wrong with them. */
  touched: Field[];
  advanced: boolean;
  /** Whether Save was pressed while the route goes through no host. */
  hostMissing: boolean;
  routeSearch: string;
  test: TestRun;
};

/** The state an editor opens with over `initial`: a saved database's password field is empty. */
export function openingState(initial: DatabaseDraft): ServerEditorState {
  return {
    opened: initial,
    draft: initial,
    portText: String(serverOf(initial).port),
    url: "",
    urlRead: { state: "idle" },
    password: "",
    shown: false,
    keep: null,
    touched: [],
    advanced: advancedOpen(initial),
    hostMissing: false,
    routeSearch: "",
    test: { state: "idle" },
  };
}

/** What a connection test depends on: where the server is, who signs in, the database, the encryption, the CA, the options and the route. */
const connectionOf = (draft: DatabaseDraft) => {
  const { host, port, user, tls, ca_pem, options } = serverOf(draft);
  return JSON.stringify([host, port, user, tls, ca_pem ?? "", options ?? "", draft.default_database, draft.network, routeHost(draft)]);
};

/** Whether going from `before` to `after` changes what a connection test depends on; the name and the environment do not. */
export const affectsConnection = (before: DatabaseDraft, after: DatabaseDraft) => connectionOf(before) !== connectionOf(after);

/**
 * `state` with the draft changed: Advanced opens when the change needs it. A change that affects the connection drops a test result,
 * shown or still to come, since it would describe other fields; the name and the environment leave it.
 */
export function withDraft(state: ServerEditorState, draft: DatabaseDraft): ServerEditorState {
  const test = affectsConnection(state.draft, draft) ? { state: "idle" as const } : state.test;
  return { ...state, draft, advanced: state.advanced || advancedOpen(draft), test };
}

/** `state` with the password typed: a test result, shown or still to come, no longer stands. */
export const withPassword = (state: ServerEditorState, password: string): ServerEditorState =>
  password === state.password ? state : { ...state, password, test: { state: "idle" } };

/** `state` once the test `id` answered: shown only while that test is still the one running, else dropped. */
export const withTestResult = (state: ServerEditorState, id: string, test: TestRun): ServerEditorState =>
  state.test.state === "running" && state.test.id === id ? { ...state, test } : state;

/** `state` with `field` having lost focus. */
export const touch = (state: ServerEditorState, field: Field): ServerEditorState =>
  state.touched.includes(field) ? state : { ...state, touched: [...state.touched, field] };

/** Reads the Connection URL's text with the backend: the result, or the sentence it was refused with. */
export async function readUrl(text: string): Promise<{ parsed: ParsedDatabaseUrl } | { message: string }> {
  try {
    return { parsed: await parseDatabaseUrl(text) };
  } catch (failure) {
    return { message: revealHidden(errorMessage(failure)) };
  }
}

/**
 * `state` once the URL `text` was read. A URL that was read fills the fields, lists its notes and, when it carried a password, puts it in
 * the Password field to be saved in the keychain; the URL field is then emptied, so that the password it may hold does not stay on screen.
 * One that was refused says why and changes no field.
 */
export function withUrlRead(state: ServerEditorState, text: string, outcome: { parsed: ParsedDatabaseUrl } | { message: string }): ServerEditorState {
  if ("message" in outcome) return { ...state, urlRead: { state: "failed", message: outcome.message, text } };
  const { parsed } = outcome;
  const filled: ServerEditorState = {
    ...withDraft(state, withParsed(state.draft, parsed)),
    portText: String(parsed.server.port),
    url: "",
    urlRead: { state: "filled", notes: parsed.notes },
  };
  return parsed.password !== null ? { ...withPassword(filled, parsed.password), keep: "save" } : filled;
}

/** Whether the URL field's text is to be read when it loses focus: there is some, and it is not what was just read or refused. */
export const readOnBlur = (state: ServerEditorState) =>
  state.url.trim() !== "" && state.urlRead.state !== "reading" && !(state.urlRead.state === "failed" && state.urlRead.text === state.url);
