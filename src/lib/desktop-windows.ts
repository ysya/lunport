import { useEffect, useRef } from "react";
import { listen } from "@tauri-apps/api/event";
import { toast } from "sonner";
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
  | { kind: "quick_connect" }
  | { kind: "settings"; ai: boolean; database_id?: string };
type DesktopAction = WorkspaceAction | ConnectionsAction;

export function openDesktopWindow(destination: "workspace", action?: WorkspaceAction): Promise<void>;
export function openDesktopWindow(destination: "connections", action?: ConnectionsAction): Promise<void>;
export function openDesktopWindow(destination: "workspace" | "connections", action?: DesktopAction): Promise<void> {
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

/** Subscribe before draining so a request sent before the destination finishes mounting still runs. */
export function useDesktopActions(enabled: boolean, handle: (action: DesktopAction) => void | Promise<void>): void {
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
          const actions = await tauriInvoke<DesktopAction[]>("app_take_desktop_actions");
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
    const subscription = listen("app://desktop-actions", wake);
    void subscription.then(wake, (error) => {
      if (!disposed) toast.error("Could not receive window actions", { description: errorMessage(error) });
    });
    return () => {
      disposed = true;
      void subscription.then((unlisten) => unlisten(), () => {});
    };
  }, [enabled]);
}
