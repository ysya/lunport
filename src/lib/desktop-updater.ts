import { useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { toast } from "sonner";
import { desktopWindowLabel, useWindowActions } from "./desktop-windows";
import { tauriInvoke } from "./ipc";
import type { UpdateChannel } from "./settings-logic";
import { checkForUpdates, installAvailableUpdate, restartAfterUpdate, useUpdaterState, type UpdaterState } from "./updater";
import { errorMessage } from "./utils";
import { useSettingsStore } from "@/stores/settings";

type UpdateAction =
  | { kind: "check" }
  | { kind: "install"; version: string; channel: UpdateChannel }
  | { kind: "restart" };
const actionEvent = "app://settings-updater-action";
const stateEvent = "app://settings-updater-state";
const takeActions = () => tauriInvoke<UpdateAction[]>("app_take_settings_updater_actions");

async function runUpdate(action: UpdateAction): Promise<void> {
  switch (action.kind) {
    case "check": return checkForUpdates({ silent: false });
    case "install": {
      const current = useUpdaterState.getState();
      if (current.version === action.version && current.channel === action.channel) {
        await installAvailableUpdate();
      }
      return;
    }
    case "restart": return restartAfterUpdate();
  }
}

export function runUpdateAction(action: UpdateAction): void {
  if (desktopWindowLabel() !== "settings") {
    void runUpdate(action);
    return;
  }
  void tauriInvoke("app_settings_updater_action", { action }).catch((error: unknown) => {
    toast.error("Could not perform the update action", { description: errorMessage(error) });
  });
}

/** Keep the updater resource and automatic checks in Workspace, even when it is hidden. */
export function usePublishUpdaterState(enabled: boolean): void {
  useWindowActions(enabled, actionEvent, takeActions, async (action) => {
    // The release-channel change in Settings can reach the command before the storage event.
    await useSettingsStore.persist?.rehydrate();
    await runUpdate(action);
  });

  useEffect(() => {
    if (!enabled) return;
    const publish = (snapshot: UpdaterState) => {
      void tauriInvoke("app_publish_settings_updater_state", { snapshot }).catch((error: unknown) => {
        console.warn("[updater] could not share update status:", error);
      });
    };
    const stop = useUpdaterState.subscribe(publish);
    publish(useUpdaterState.getState());
    return stop;
  }, [enabled]);
}

export function useReadUpdaterState(): void {
  useEffect(() => {
    let disposed = false;
    let revision = 0;
    const read = async () => {
      const request = ++revision;
      try {
        const state = await tauriInvoke<UpdaterState | null>("app_read_settings_updater_state");
        if (!disposed && request === revision && state) useUpdaterState.setState(state, true);
      } catch (error) {
        if (!disposed) console.warn("[updater] could not read update status:", error);
      }
    };
    const subscription = listen(stateEvent, read);
    void subscription.then(read, (error) => console.warn("[updater] could not watch update status:", error));
    return () => {
      disposed = true;
      void subscription.then((unlisten) => unlisten(), () => {});
    };
  }, []);
}
