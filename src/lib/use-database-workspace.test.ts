import { afterEach, describe, expect, it, vi } from "vitest";
import type { ConsoleSession } from "@/lib/database-console-session";
import { useTerminalStore } from "@/stores/terminals";
import {
  browseRelation, closeRelationView, keepLive, registerSource, showWorkspaceDocument, SQL_DOCUMENT, type RelationDocument, type WorkspaceDocuments,
} from "./use-database-workspace";

const none: WorkspaceDocuments = { relations: [], selected: {} };

/** A state the functions under test change as React's setter would. */
function holder<T>(initial: T) {
  const box = { value: initial, update: (change: (current: T) => T) => { box.value = change(box.value); } };
  return box;
}

const openDatabase = (name = "orders") => useTerminalStore.getState().open({ kind: "database", databaseId: `db-${name}`, name, address: "db.example.com:5432", environment: "dev", readOnly: "transaction" });

afterEach(() => useTerminalStore.getState().reset());

describe("opening a table from a console", () => {
  it("opens it in a tab of its own, shows that tab and activates its console", () => {
    const d1 = openDatabase();
    useTerminalStore.getState().activate(null);
    const documents = holder(none);
    browseRelation(documents.update, d1, "public", "orders", "view-1");
    expect(documents.value.relations).toEqual([{ id: "view-1", sessionId: d1, schema: "public", relation: "orders" }]);
    expect(documents.value.selected).toEqual({ [d1]: "view-1" });
    expect(useTerminalStore.getState().activeId).toBe(d1);
  });

  it("selects the tab a table already has rather than opening it twice", () => {
    const d1 = openDatabase();
    const documents = holder(none);
    browseRelation(documents.update, d1, "public", "orders", "view-1");
    browseRelation(documents.update, d1, "audit", "orders", "view-2");
    browseRelation(documents.update, d1, "public", "orders", "view-3");
    expect(documents.value.relations.map((doc) => doc.id)).toEqual(["view-1", "view-2"]);
    expect(documents.value.selected).toEqual({ [d1]: "view-1" });
  });

  it("opens nothing for a console that is gone", () => {
    const documents = holder(none);
    browseRelation(documents.update, "gone", "public", "orders", "view-1");
    expect(documents.value).toBe(none);
  });
});

describe("the document a console shows", () => {
  it("is the table tab with its preview, or the SQL editor under a document of its own", () => {
    const session = { showDocument: vi.fn() };
    const table: RelationDocument = { id: "view-1", sessionId: "d1", schema: "public", relation: "orders" };
    showWorkspaceDocument(session, table);
    showWorkspaceDocument(session, undefined);
    expect(session.showDocument.mock.calls).toEqual([["view-1", table], [SQL_DOCUMENT, null]]);
  });
});

describe("closing a table tab", () => {
  const twoTabs = () => {
    const documents = holder(none);
    const d1 = openDatabase("orders");
    const d2 = openDatabase("ledger");
    browseRelation(documents.update, d1, "public", "orders", "view-1");
    browseRelation(documents.update, d2, "public", "orders", "view-2");
    return { documents, d1, d2 };
  };

  it("returns its console to the SQL editor and discards its document in the session the console registered", () => {
    const { documents, d1, d2 } = twoTabs();
    const sources = holder(new Map<string, ConsoleSession>());
    const first = { closeDocument: vi.fn() } as unknown as ConsoleSession;
    const second = { closeDocument: vi.fn() } as unknown as ConsoleSession;
    registerSource(sources.update, d1, first);
    registerSource(sources.update, d2, second);

    closeRelationView(documents.value.relations[0], documents.update, sources.value);
    expect(documents.value.relations.map((doc) => doc.id)).toEqual(["view-2"]);
    expect(documents.value.selected).toEqual({ [d1]: undefined, [d2]: "view-2" });
    expect(first.closeDocument).toHaveBeenCalledExactlyOnceWith("view-1");
    expect(second.closeDocument).not.toHaveBeenCalled();
  });

  it("keeps what its console shows when it was not the shown tab", () => {
    const documents = holder(none);
    const d1 = openDatabase();
    browseRelation(documents.update, d1, "public", "orders", "view-1");
    browseRelation(documents.update, d1, "public", "items", "view-2");
    closeRelationView(documents.value.relations[0], documents.update, new Map());
    expect(documents.value.selected).toEqual({ [d1]: "view-2" });
  });

  it("discards nothing in a session that unregistered or was replaced", () => {
    const { documents, d1 } = twoTabs();
    const sources = holder(new Map<string, ConsoleSession>());
    const old = { closeDocument: vi.fn() } as unknown as ConsoleSession;
    const unregister = registerSource(sources.update, d1, old);
    unregister();
    expect(sources.value.has(d1)).toBe(false);
    closeRelationView(documents.value.relations[0], documents.update, sources.value);
    expect(old.closeDocument).not.toHaveBeenCalled();

    // A remount registers its session before the earlier one's cleanup runs; that cleanup leaves the new one.
    const fresh = { closeDocument: vi.fn() } as unknown as ConsoleSession;
    const stale = registerSource(sources.update, d1, old);
    registerSource(sources.update, d1, fresh);
    stale();
    expect(sources.value.get(d1)).toBe(fresh);
  });
});

describe("table tabs of a closed console", () => {
  it("are dropped", () => {
    const documents = holder(none);
    const d1 = openDatabase("orders");
    const d2 = openDatabase("ledger");
    browseRelation(documents.update, d1, "public", "orders", "view-1");
    browseRelation(documents.update, d2, "public", "orders", "view-2");
    const opened = documents.value;
    expect(keepLive(opened, new Set([d2]))).toEqual({ relations: [opened.relations[1]], selected: { [d2]: "view-2" } });
    expect(keepLive(opened, new Set([d1, d2]))).toBe(opened);
  });
});
