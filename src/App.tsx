import { useEffect, useState } from "react";

import { CredentialsPendingNotice } from "@/components/IdentityMigration";
import { InstallationRenameNotice } from "@/components/InstallationRename";
import { McpApprovalDialog } from "@/components/McpApprovalDialog";
import { LegacyMigrationLanding } from "@/components/records/LegacyMigrationLanding";
import { RecordsMigrationPanel } from "@/components/records/MigrationPanel";
import { RecordsWorkspace } from "@/components/records/RecordsWorkspace";
import { WorkspaceWindow } from "@/components/records/WorkspaceWindow";
import { WorkspaceGate } from "@/components/records/WorkspaceGate";
import { Toaster } from "@/components/ui/sonner";
import { useSyncBackendSettings } from "@/lib/backend-settings";
import { useRecordsStatus } from "@/lib/records";
import { useApplyTheme } from "@/lib/theme";
import { SETTINGS_STORAGE_KEY, useSettingsStore } from "@/stores/settings";

export type AppSurface = "workspace" | "connections" | "preview";

/**
 * App shell: the Records workspace behind the workspace gate. A saved OpenSSH workspace from
 * the retired Legacy mode gets the import landing instead, and the migration review copies
 * its hosts and keys into the library.
 */
function App({ surface = "preview" }: { surface?: AppSurface }) {
  useApplyTheme();
  useEffect(() => {
    const syncSettings = (event: StorageEvent) => {
      if (event.key === SETTINGS_STORAGE_KEY) void useSettingsStore.persist?.rehydrate();
    };
    window.addEventListener("storage", syncSettings);
    return () => window.removeEventListener("storage", syncSettings);
  }, []);
  // Keep preferences and update checks alive even when the workspace cannot open.
  useSyncBackendSettings(surface !== "connections");
  const status = useRecordsStatus();
  const [migrationOpen, setMigrationOpen] = useState(false);
  return (
    <>
      <WorkspaceGate
        status={status.data}
        error={status.isError && !(surface === "workspace" && status.data?.overview)}
        showUpdates={surface !== "connections"}
        retry={() => void status.refetch()}
        legacyImport={() => (
          <LegacyMigrationLanding retry={() => void status.refetch()} previewMigration={() => setMigrationOpen(true)} />
        )}
        records={() => (
          <>
            {surface === "workspace"
              ? <WorkspaceWindow overview={status.data!.overview!} />
              : <RecordsWorkspace overview={status.data!.overview!} reload={() => void status.refetch()} connectionsWindow={surface === "connections"} />}
            {surface !== "connections" && <McpApprovalDialog />}
          </>
        )}
      />
      {migrationOpen && (
        <div className="app-shell fixed inset-0 z-50 overflow-y-auto pt-11">
          <RecordsMigrationPanel onClose={() => setMigrationOpen(false)} />
        </div>
      )}
      <Toaster />
      {surface !== "connections" && <>
        <InstallationRenameNotice />
        <CredentialsPendingNotice />
      </>}
    </>
  );
}

export default App;
