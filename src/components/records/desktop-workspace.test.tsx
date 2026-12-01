import { afterEach, describe, expect, it, vi } from "vitest";
import { stubBackend } from "@/lib/test-ipc";
import { IN_APP_TERMINAL } from "@/lib/settings-logic";
import { openDesktopWindow } from "@/lib/desktop-windows";
import { useTerminalStore } from "@/stores/terminals";
import { hostView, recordOverview } from "./fixtures";
import { connectSavedHost } from "./operations";

const host = hostView();
const overview = recordOverview({ hosts: [host] });

afterEach(() => {
  useTerminalStore.getState().reset();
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
