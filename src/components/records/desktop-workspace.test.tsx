import { QueryClient } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHook, stubBackend } from "@/lib/test-ipc";
import { IN_APP_TERMINAL } from "@/lib/settings-logic";
import { openDesktopWindow, showSettings, useDesktopActions } from "@/lib/desktop-windows";
import { useTerminalStore } from "@/stores/terminals";
import { useUiStore } from "@/stores/ui";
import { hostView, recordOverview } from "./fixtures";
import { connectSavedHost } from "./operations";
import { WorkspaceWindow } from "./WorkspaceWindow";

vi.mock("@/lib/desktop-windows", async (load) => ({
  ...await load<typeof import("@/lib/desktop-windows")>(),
  useDesktopActions: vi.fn(),
}));

const host = hostView();
const overview = recordOverview({ hosts: [host] });

afterEach(() => {
  useTerminalStore.getState().reset();
  useUiStore.setState({ settingsOpen: false });
  vi.unstubAllGlobals();
});

describe("desktop workspace", () => {
  it("sends only the chosen connection ID to the workspace window", async () => {
    const calls = stubBackend(async () => undefined);
    await openDesktopWindow("workspace", { kind: "host", id: host.id, tmux: true });
    expect(calls).toEqual([["app_open_desktop_window", {
      destination: "workspace", action: { kind: "host", id: host.id, tmux: true },
    }]]);
    expect(useTerminalStore.getState().tabs).toEqual([]);
  });

  it.each(["connections", "main"])("opens Settings separately from %s and keeps host sessions in Workspace", async (label) => {
    const calls = stubBackend(async (command) => command === "records_status"
      ? { format: "records", blocked_reason: null, overview }
      : undefined);
    const internals = Reflect.get(window, "__TAURI_INTERNALS__");
    internals.metadata = { currentWindow: { label } };
    renderHook(new QueryClient(), () => WorkspaceWindow({ overview }));
    const [, handle] = vi.mocked(useDesktopActions).mock.lastCall!;

    showSettings("ai", "db-1");
    expect(calls).toEqual([["app_open_desktop_window", {
      destination: "settings", action: { kind: "settings", category: "ai", database_id: "db-1" },
    }]]);
    expect(useUiStore.getState().settingsOpen).toBe(false);

    await handle({ kind: "host", id: host.id, tmux: false });
    const { activeId, tabs } = useTerminalStore.getState();
    expect(tabs).toMatchObject([{ id: activeId, kind: "terminal", host: { id: host.id } }]);
    expect(useUiStore.getState().settingsOpen).toBe(false);
  });

  it("reuses the matching live shell but uses a new connection after it ends", async () => {
    await connectSavedHost(overview, host.id, IN_APP_TERMINAL, false, undefined, "workspace");
    const first = useTerminalStore.getState().tabs[0];
    await connectSavedHost(overview, host.id, IN_APP_TERMINAL, false, undefined, "workspace");
    expect(useTerminalStore.getState().tabs.map((tab) => tab.id)).toEqual([first.id]);
    useTerminalStore.getState().updateState(first.id, "ended");
    await connectSavedHost(overview, host.id, IN_APP_TERMINAL, false, undefined, "workspace");
    expect(useTerminalStore.getState().tabs).toHaveLength(2);
  });

  it("cannot reuse a shell for a profile no longer in the library", async () => {
    await connectSavedHost(overview, host.id, IN_APP_TERMINAL, false, undefined, "workspace");
    await expect(connectSavedHost(recordOverview({ hosts: [] }), host.id, IN_APP_TERMINAL, false, undefined, "workspace")).rejects.toThrow("missing");
  });
});
