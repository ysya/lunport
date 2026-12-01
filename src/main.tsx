import React from "react";
import ReactDOM from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import App from "./App";
import AuthenticationWindow from "./components/AuthenticationWindow";
import HostKeyWindow from "./components/HostKeyWindow";
import { IdentityMigrationGate } from "./components/IdentityMigration";
import { SettingsWindow } from "./components/SettingsWindow";
import { desktopWindowLabel } from "./lib/desktop-windows";
import "./index.css";
import { applyInitialAppearance } from "./lib/theme";

applyInitialAppearance();

const queryClient = new QueryClient();

const rootEl = document.getElementById("root");
if (!rootEl) throw new Error("Root element #root not found in index.html");

// The authentication window and the host key window are windows of their own that load the same page.
// Outside Tauri (a plain-browser `vite dev`) there is no window to ask, so the page is the app.
const windowLabel = desktopWindowLabel();

function Root() {
  if (windowLabel === "authentication") return <AuthenticationWindow />;
  if (windowLabel === "hostkey") return <HostKeyWindow />;
  return (
    <IdentityMigrationGate>
      {windowLabel === "settings" ? <SettingsWindow />
        : <App surface={windowLabel === "connections" ? "connections" : windowLabel === "main" ? "workspace" : "preview"} />}
    </IdentityMigrationGate>
  );
}

ReactDOM.createRoot(rootEl).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <Root />
    </QueryClientProvider>
  </React.StrictMode>,
);
