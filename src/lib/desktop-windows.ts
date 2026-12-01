import { useEffect, useRef } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { toast } from "sonner";
import { useUiStore, type SettingsCategory } from "@/stores/ui";
import { tauriInvoke } from "./ipc";
import { errorMessage } from "./utils";

export type LibraryPage = "keys" | "import" | "account" | "activity" | "transfer";
export type ConnectionsAction =
  | { kind: "page"; page: LibraryPage }
  | { kind: "edit_host"; id: string }
  | { kind: "new_host" };
export type WorkspaceAction =
  | { kind: "host"; id: string; tmux: boolean }
  | { kind: "database"; id: string }
  | { kind: "quick_connect" };
type SettingsAction = { kind: "settings"; category: SettingsCategory; database_id?: string };
type DesktopAction = WorkspaceAction | ConnectionsAction | SettingsAction;

export function desktopWindowLabel(): string | null {
  try { return getCurrentWindow().label; }
  catch { return null; }
}

export function openDesktopWindow(destination: "workspace", action?: WorkspaceAction): Promise<void>;
export function openDesktopWindow(destination: "connections", action?: ConnectionsAction): Promise<void>;
export function openDesktopWindow(destination: "settings", action: SettingsAction): Promise<void>;
export function openDesktopWindow(destination: "workspace" | "connections" | "settings", action?: DesktopAction): Promise<void> {
  return tauriInvoke("app_open_desktop_window", { destination, action: action ?? null });
}

export function showConnections(action?: ConnectionsAction): void {
  void openDesktopWindow("connections", action).catch((error: unknown) => {
    toast.error("Could not open Connections", { description: errorMessage(error) });
  });
}

export function showWorkspace(action?: WorkspaceAction): void {
  void openDesktopWindow("workspace", action).catch((error: unknown) => {
    toast.error("Could not open Workspace", { description: errorMessage(error) });
  });
}

export function showSettings(category: SettingsCategory = "general", databaseId?: string): void {
  const source = desktopWindowLabel();
  if (source === "main" || source === "connections") {
    void openDesktopWindow("settings", { kind: "settings", category, database_id: databaseId }).catch((error: unknown) => {
      toast.error("Could not open Settings", { description: errorMessage(error) });
    });
    return;
  }
  const ui = useUiStore.getState();
  if (databaseId) ui.openDatabaseAiSettings(databaseId);
  else {
    ui.setSettingsCategory(category);
    ui.setSettingsOpen(true);
  }
}

export function useSettingsShortcut(enabled = true): void {
  useEffect(() => {
    if (!enabled) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.key !== "," || !(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) return;
      event.preventDefault();
      showSettings();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled]);
}

const takeDesktopActions = () => tauriInvoke<DesktopAction[]>("app_take_desktop_actions");

/** Subscribe before draining so a request sent before the destination finishes mounting still runs. */
export function useDesktopActions(enabled: boolean, handle: (action: DesktopAction) => void | Promise<void>): void {
  useWindowActions(enabled, "app://desktop-actions", takeDesktopActions, handle);
}

export function useWindowActions<T>(
  enabled: boolean,
  event: string,
  takeActions: () => Promise<T[]>,
  handle: (action: T) => void | Promise<void>,
): void {
  const latest = useRef(handle);
  latest.current = handle;

  useEffect(() => {
    if (!enabled) return;
    let disposed = false;
    let busy = false;
    let pending = false;
    const drain = async () => {
      busy = true;
      try {
        while (pending && !disposed) {
          pending = false;
          const actions = await takeActions();
          for (const action of actions) {
            if (disposed) return;
            try { await latest.current(action); }
            catch (error) { toast.error("Could not complete the window action", { description: errorMessage(error) }); }
          }
        }
      } catch (error) {
        if (!disposed) toast.error("Could not receive the window action", { description: errorMessage(error) });
      } finally {
        busy = false;
      }
    };
    const wake = () => {
      if (disposed) return;
      pending = true;
      if (!busy) void drain();
    };
    const subscription = listen(event, wake);
    void subscription.then(wake, (error) => {
      if (!disposed) toast.error("Could not receive window actions", { description: errorMessage(error) });
    });
    return () => {
      disposed = true;
      void subscription.then((unlisten) => unlisten(), () => {});
    };
  }, [enabled, event, takeActions]);
}
