import { useEffect } from "react";
import { referenceInvoke, listen } from "@/lib/ipc";

import { useSettingsStore } from "@/stores/settings";
import { useUiStore } from "@/stores/ui";

export function useGlobalHotkey(active = true): void {
  const enabled = useSettingsStore((s) => s.globalHotkey);

  useEffect(() => {
    if (!active) return;
    void referenceInvoke("app_set_global_hotkey", { enabled }).catch((e) =>
      console.warn("[hotkey] could not sync global hotkey:", e),
    );
  }, [active, enabled]);

  useEffect(() => {
    if (!active) return;
    const consume = () => {
      void referenceInvoke<boolean>("app_take_quick_connect").then((open) => {
        if (open) useUiStore.getState().setPaletteOpen(true);
      });
    };
    // Register before consuming: a shortcut during first mount is never lost.
    const unlisten = listen("app://quick-connect", consume);
    void unlisten.then(consume);
    return () => { void unlisten.then((stop) => stop()); };
  }, [active]);
}
