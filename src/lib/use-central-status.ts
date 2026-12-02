import { useEffect, useState } from "react";
import { queryOptions, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { listen } from "@tauri-apps/api/event";
import { newerCentralStatus } from "./central-status";
import { centralStatus, centralStatusKey, type CentralStatus } from "./central-sync";

export type CentralStatusQuery = Pick<UseQueryResult<CentralStatus>, "data" | "dataUpdatedAt" | "isError" | "refetch">;

export const centralStatusQuery = (eventsAvailable: boolean) => queryOptions({
  queryKey: centralStatusKey,
  queryFn: centralStatus,
  // Order every cache write, including native events, command replies and completed reads.
  structuralSharing: (previous, incoming) => newerCentralStatus(previous as CentralStatus | undefined, incoming as CentralStatus),
  retry: false,
  networkMode: "always",
  refetchOnWindowFocus: true,
  refetchInterval: ({ state: { data } }) => {
    if (data?.available === false) return false;
    const changing = data?.login_pending || data?.connecting || data?.syncing || data?.automatic_phase === "syncing";
    if (eventsAvailable && data && !data.configured && !changing) return false;
    const fallback = changing ? 5_000 : 60_000;
    const remaining = data?.cooldown_until_ms === undefined
      ? (data?.cooldown_seconds ?? 0) * 1000
      : data.cooldown_until_ms - Date.now();
    return remaining > 0 ? Math.min(fallback, remaining) : fallback;
  },
});

/** One observer per Records window feeds the status bar, Keys and Sync. */
export function useCentralStatus() {
  const client = useQueryClient();
  const [subscription, setSubscription] = useState<"pending" | "active" | "failed">("pending");
  const query = useQuery({ ...centralStatusQuery(subscription === "active"), enabled: subscription !== "pending" });
  const { refetch } = query;
  useEffect(() => {
    let disposed = false;
    const onFocus = () => { void refetch({ cancelRefetch: false }); };
    const pending = listen<CentralStatus>("central://status", ({ payload }) => {
      if (!disposed) client.setQueryData(centralStatusKey, payload);
    }).catch(() => undefined).then(stop => {
      if (!disposed) {
        // Read after registration so a mutation cannot fall between the initial read and subscription.
        // If registration failed, focus and the fallback timer still reconcile the window.
        setSubscription(stop ? "active" : "failed");
        window.addEventListener("focus", onFocus);
      }
      return stop;
    });
    return () => {
      disposed = true;
      window.removeEventListener("focus", onFocus);
      void pending.then(stop => stop?.()).catch(() => {});
    };
  }, [client, refetch]);
  return query;
}
