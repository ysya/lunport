import { useCallback, useEffect, useState } from "react";
import { useTerminalStore, type SessionTab } from "@/stores/terminals";
import type { ConsoleSession, TablePreview } from "@/lib/database-console-session";

/** A table opened in a tab of its own, beside the console (`sessionId`) it reads through. */
export type RelationDocument = TablePreview & { id: string; sessionId: string };
/** The table tabs, and the one each console shows; a console showing none shows its SQL editor. */
export type WorkspaceDocuments = { relations: RelationDocument[]; selected: Record<string, string | undefined> };
/** The SQL editor's document. Every run the interface starts goes under a named document, so a table tab never takes the editor's results. */
export const SQL_DOCUMENT = "sql";

/** A change to state held by React, as its setter takes it. */
type Update<T> = (change: (current: T) => T) => void;

/** Shows in `session` the document its console shows: the table tab `relation`, or the SQL editor. */
export function showWorkspaceDocument(session: Pick<ConsoleSession, "showDocument">, relation: RelationDocument | undefined): void {
  if (relation) session.showDocument(relation.id, relation);
  else session.showDocument(SQL_DOCUMENT, null);
}

/** Opens `schema.relation` of console `sessionId` in a tab of its own, or selects the tab it already has. */
export function openRelation(current: WorkspaceDocuments, sessionId: string, schema: string, relation: string, id: string): WorkspaceDocuments {
  const existing = current.relations.find((doc) => doc.sessionId === sessionId && doc.schema === schema && doc.relation === relation);
  return {
    relations: existing ? current.relations : [...current.relations, { id, sessionId, schema, relation }],
    selected: { ...current.selected, [sessionId]: existing?.id ?? id },
  };
}

/** Closes table tab `doc`; its console shows its SQL editor again when the tab was the one it showed. */
export function closeRelation(current: WorkspaceDocuments, doc: RelationDocument): WorkspaceDocuments {
  const shown = current.selected[doc.sessionId] === doc.id;
  return {
    relations: current.relations.filter((candidate) => candidate.id !== doc.id),
    selected: shown ? { ...current.selected, [doc.sessionId]: undefined } : current.selected,
  };
}

/** Keeps only the table tabs of consoles still open. */
export function keepLive(current: WorkspaceDocuments, live: Set<string>): WorkspaceDocuments {
  const relations = current.relations.filter((doc) => live.has(doc.sessionId));
  if (relations.length === current.relations.length && Object.keys(current.selected).every((id) => live.has(id))) return current;
  return { relations, selected: Object.fromEntries(Object.entries(current.selected).filter(([id]) => live.has(id))) };
}

/** Opens `schema.relation` of console `sessionId` in a tab of its own, as `id`, and shows the console; a console that is gone opens nothing. */
export function browseRelation(update: Update<WorkspaceDocuments>, sessionId: string, schema: string, relation: string, id: string): void {
  if (!useTerminalStore.getState().tabs.some((tab) => tab.id === sessionId && tab.kind === "database")) return;
  update((current) => openRelation(current, sessionId, schema, relation, id));
  useTerminalStore.getState().activate(sessionId);
}

/** Closes table tab `doc` and releases its results in the session its console registered. */
export function closeRelationView(doc: RelationDocument, update: Update<WorkspaceDocuments>, sources: ReadonlyMap<string, Pick<ConsoleSession, "closeDocument">>): void {
  update((current) => closeRelation(current, doc));
  sources.get(doc.sessionId)?.closeDocument(doc.id);
}

/** Records `session` as console `id`'s, until the returned function is called; that call leaves a session registered after it. */
export function registerSource(update: Update<Map<string, ConsoleSession>>, id: string, session: ConsoleSession): () => void {
  update((current) => new Map(current).set(id, session));
  return () => update((current) => {
    if (current.get(id) !== session) return current;
    const next = new Map(current);
    next.delete(id);
    return next;
  });
}

/** The table tabs of the workspace's database consoles, and whether the database explorer beside them is folded away (`collapsed`). */
export function useDatabaseWorkspace(tabs: SessionTab[]) {
  const [documents, setDocuments] = useState<WorkspaceDocuments>({ relations: [], selected: {} });
  const [sources, setSources] = useState(new Map<string, ConsoleSession>());
  const [collapsed, setCollapsed] = useState(false);

  const register = useCallback((id: string, session: ConsoleSession) => registerSource(setSources, id, session), []);

  useEffect(() => {
    const live = new Set(tabs.map((tab) => tab.id));
    setDocuments((current) => keepLive(current, live));
  }, [tabs]);

  function openQuery(id: string) {
    setDocuments((current) => current.selected[id]
      ? { ...current, selected: { ...current.selected, [id]: undefined } }
      : current);
    useTerminalStore.getState().activate(id);
  }

  function browse(sessionId: string, schema: string, relation: string) {
    browseRelation(setDocuments, sessionId, schema, relation, crypto.randomUUID());
  }

  function findView(id: string | null) {
    return documents.relations.find((doc) => doc.id === id);
  }

  function activateView(id: string | null) {
    const doc = findView(id);
    if (doc) {
      setDocuments((current) => ({ ...current, selected: { ...current.selected, [doc.sessionId]: doc.id } }));
      useTerminalStore.getState().activate(doc.sessionId);
    } else if (id && tabs.some((tab) => tab.id === id && tab.kind === "database")) openQuery(id);
    else useTerminalStore.getState().activate(id);
  }

  function closeView(doc: RelationDocument) {
    closeRelationView(doc, setDocuments, sources);
  }

  return { ...documents, sources, register, collapsed, setCollapsed, openQuery, browse, findView, activateView, closeView };
}
