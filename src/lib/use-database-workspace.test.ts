import { describe, expect, it, vi } from "vitest";
import { closeRelation, keepLive, openRelation, releaseRelation, shownDocument, SQL_DOCUMENT, type WorkspaceDocuments } from "./use-database-workspace";

const none: WorkspaceDocuments = { relations: [], selected: {} };

describe("table tabs of the database workspace", () => {
  it("opens a table in a tab of its own and shows it with its preview", () => {
    const opened = openRelation(none, "d1", "public", "orders", "view-1");
    expect(opened.relations).toEqual([{ id: "view-1", sessionId: "d1", schema: "public", relation: "orders" }]);
    expect(opened.selected).toEqual({ d1: "view-1" });
    expect(shownDocument(opened.relations[0])).toEqual({ id: "view-1", preview: opened.relations[0] });
  });

  it("selects the tab a table already has rather than opening it twice", () => {
    const first = openRelation(none, "d1", "public", "orders", "view-1");
    const other = openRelation(first, "d1", "audit", "orders", "view-2");
    const again = openRelation(other, "d1", "public", "orders", "view-3");
    expect(again.relations.map((doc) => doc.id)).toEqual(["view-1", "view-2"]);
    expect(again.selected).toEqual({ d1: "view-1" });
  });

  it("shows the SQL editor under a document of its own", () => {
    expect(shownDocument(undefined)).toEqual({ id: SQL_DOCUMENT, preview: null });
  });

  it("closing the shown table tab returns its console to the SQL editor and discards the tab's document", () => {
    const opened = openRelation(openRelation(none, "d1", "public", "orders", "view-1"), "d2", "public", "orders", "view-2");
    const doc = opened.relations[0];
    const closed = closeRelation(opened, doc);
    expect(closed.relations.map((candidate) => candidate.id)).toEqual(["view-2"]);
    expect(closed.selected).toEqual({ d1: undefined, d2: "view-2" });

    const closeDocument = vi.fn();
    releaseRelation(new Map([["d1", { closeDocument }], ["d2", { closeDocument: vi.fn() }]]), doc);
    expect(closeDocument).toHaveBeenCalledExactlyOnceWith("view-1");
  });

  it("closing a table tab that is not shown keeps what its console shows", () => {
    const opened = openRelation(openRelation(none, "d1", "public", "orders", "view-1"), "d1", "public", "items", "view-2");
    expect(closeRelation(opened, opened.relations[0]).selected).toEqual({ d1: "view-2" });
  });

  it("drops the table tabs of a console that closed", () => {
    const opened = openRelation(openRelation(none, "d1", "public", "orders", "view-1"), "d2", "public", "orders", "view-2");
    expect(keepLive(opened, new Set(["d2"]))).toEqual({ relations: [opened.relations[1]], selected: { d2: "view-2" } });
    expect(keepLive(opened, new Set(["d1", "d2"]))).toBe(opened);
  });
});
