import { useEffect, useRef } from "react";

import { referenceInvoke } from "@/lib/ipc";
import { useIsDevelopment } from "@/lib/queries";
import { checkForUpdates } from "@/lib/updater";
import { SETTINGS_STORAGE_KEY, useSettingsStore } from "@/stores/settings";

export function useWindowSettingsSync(): void {
  useEffect(() => {
    const syncSettings = (event: StorageEvent) => {
      if (event.key === SETTINGS_STORAGE_KEY) void useSettingsStore.persist?.rehydrate();
    };
    window.addEventListener("storage", syncSettings);
    return () => window.removeEventListener("storage", syncSettings);
  }, []);
}

/**
 * Sends the CURRENT backend-affecting preferences (tray visibility and
 * close-to-tray) to the backend. Fire-and-forget: failures
 * are logged, never toasted — the app is fully usable without them. Used by
 * the launch sync below and after a settings import replaces the store.
 */
export function pushBackendSettings(): void {
  const { trayVisible, closeToTray } = useSettingsStore.getState();
  const warn = (cmd: string) => (e: unknown) =>
    console.warn(`[settings] backend sync: ${cmd} failed:`, e);

  referenceInvoke<void>("tray_set_visible", { visible: trayVisible }).catch(
    warn("tray_set_visible"),
  );
  referenceInvoke<void>("app_set_close_to_tray", { enabled: closeToTray }).catch(
    warn("app_set_close_to_tray"),
  );
}

/**
 * Re-sends the persisted preferences the BACKEND also needs on every launch.
 * The backend resets to its own defaults at startup (tray visible, close-to-tray
 * off), so the frontend re-applies the persisted values
 * once on mount.
 */
export function useSyncBackendSettings(enabled = true): void {
  const fired = useRef(false);

  useEffect(() => {
    if (!enabled || fired.current) return; // StrictMode double-mount guard
    fired.current = true;

    pushBackendSettings();
  }, [enabled]);

  // Auto update checks. A long-running app (especially with close-to-tray)
  // would otherwise only ever check once at launch, so while the preference is
  // on we ALSO re-check periodically and on window focus (throttled). The
  // updater module serializes checks and keeps their results in the Updates page.
  const { data: isDevelopment } = useIsDevelopment();
  const autoCheckUpdates = useSettingsStore((s) => s.autoCheckUpdates);
  useEffect(() => {
    if (!enabled || !autoCheckUpdates || isDevelopment !== false) return;

    const RECHECK_MS = 4 * 3_600_000; // every 4 hours while running
    const FOCUS_THROTTLE_MS = 3_600_000; // at most one focus-triggered check per hour
    let lastCheck = 0;

    const checkNow = () => {
      lastCheck = Date.now();
      void checkForUpdates({ silent: true });
    };

    // Initial check waits a few seconds so launch stays snappy.
    const initial = window.setTimeout(checkNow, 5_000);
    const interval = window.setInterval(checkNow, RECHECK_MS);
    const onFocus = () => {
      if (Date.now() - lastCheck >= FOCUS_THROTTLE_MS) checkNow();
    };
    window.addEventListener("focus", onFocus);

    return () => {
      window.clearTimeout(initial);
      window.clearInterval(interval);
      window.removeEventListener("focus", onFocus);
    };
  }, [enabled, autoCheckUpdates, isDevelopment]);
}
