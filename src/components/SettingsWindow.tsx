import { useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { toast } from "sonner";
import { SettingsPage } from "@/components/SettingsPage";
import { Toaster } from "@/components/ui/sonner";
import { useWindowSettingsSync } from "@/lib/backend-settings";
import { useReadUpdaterState } from "@/lib/desktop-updater";
import { showConnections, useDesktopActions } from "@/lib/desktop-windows";
import { useRecordsStatus } from "@/lib/records";
import { useApplyTheme } from "@/lib/theme";
import { errorMessage } from "@/lib/utils";
import { useUiStore } from "@/stores/ui";

function closeSettingsWindow() {
  void getCurrentWindow().close().catch((error: unknown) => {
    toast.error("Could not close Settings", { description: errorMessage(error) });
  });
}

export function SettingsWindow() {
  useApplyTheme();
  useWindowSettingsSync();
  useReadUpdaterState();
  const status = useRecordsStatus();
  const [navigation, setNavigation] = useState(0);
  useDesktopActions(true, (action) => {
    if (action.kind !== "settings") return;
    const ui = useUiStore.getState();
    if (action.category === "ai" && action.database_id) ui.openDatabaseAiSettings(action.database_id);
    else ui.setSettingsCategory(action.category);
    setNavigation((value) => value + 1);
  });
  return <>
    <SettingsPage key={navigation} recordOverview={status.data?.overview ?? undefined} onCloseWindow={closeSettingsWindow}
      onOpenDataTools={() => showConnections({ kind: "page", page: "transfer" })}
      onOpenImport={() => showConnections({ kind: "page", page: "import" })}
      onOpenSync={() => showConnections({ kind: "page", page: "account" })}
      onOpenActivity={() => showConnections({ kind: "page", page: "activity" })} />
    <Toaster />
  </>;
}
