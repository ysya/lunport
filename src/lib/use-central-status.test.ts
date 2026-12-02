import { environmentManager, focusManager, QueryClient, QueryObserver } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import { centralStatusKey, type CentralStatus } from "./central-sync";
import { renderHook, stubBackend } from "./test-ipc";
import { centralStatusQuery, useCentralStatus } from "./use-central-status";

const ready = {
  observation: "10", configured: true, available: true, phase: "active", automatic_phase: "ready",
} as CentralStatus;

afterEach(() => vi.unstubAllGlobals());

it("keeps the newest status when a query and a command finish after a native event", async () => {
  const client = new QueryClient();
  let finish!: (value: CentralStatus) => void;
  stubBackend(() => new Promise<CentralStatus>(resolve => { finish = resolve; }));
  const query = renderHook(client, useCentralStatus);
  const request = query.refetch();
  const revoked = { ...ready, phase: "revoked", automatic_phase: "needs_attention", observation: "12" };
  client.setQueryData(centralStatusKey, revoked);
  finish(ready);
  await request;
  client.setQueryData(centralStatusKey, { ...ready, observation: "11" });
  expect(client.getQueryData(centralStatusKey)).toEqual(revoked);
  client.clear();
});

it("reconciles missed events slowly at rest and at the end of a server cooldown", async () => {
  vi.useFakeTimers();
  environmentManager.setIsServer(() => false);
  const client = new QueryClient();
  let current = ready;
  const calls = stubBackend(async () => current);
  const observer = new QueryObserver(client, centralStatusQuery(true));
  const stop = observer.subscribe(() => {});
  try {
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(49_000);
    current = { ...ready, observation: "11", cooldown_seconds: 3, cooldown_until_ms: Date.now() + 4_000 };
    await vi.advanceTimersByTimeAsync(1_000);
    expect(observer.getCurrentResult().data).toEqual(current);
    await vi.advanceTimersByTimeAsync(2_000);
    client.setQueryData(centralStatusKey, ready); // A late command must not postpone the deadline.
    current = { ...ready, observation: "12", cooldown_seconds: 0 };
    await vi.advanceTimersByTimeAsync(1_000);
    expect(observer.getCurrentResult().data).toEqual(current);
  } finally {
    stop();
    client.clear();
    environmentManager.setIsServer(() => true);
    vi.useRealTimers();
  }
});

it("reconciles an observed window immediately when it returns from the background", async () => {
  const client = new QueryClient();
  let current = ready;
  const calls = stubBackend(async () => current);
  focusManager.setFocused(false);
  client.mount();
  const observer = new QueryObserver(client, centralStatusQuery(true));
  const stop = observer.subscribe(() => {});
  try {
    await vi.waitFor(() => expect(observer.getCurrentResult().data).toEqual(ready));
    current = { ...ready, observation: "11", has_session: false, automatic_phase: "sign_in_required" };
    focusManager.setFocused(true);
    await vi.waitFor(() => expect(observer.getCurrentResult().data).toEqual(current));
    expect(calls.map(([command]) => command)).toEqual(["central_status", "central_status"]);
  } finally {
    stop();
    client.unmount();
    client.clear();
    focusManager.setFocused(undefined);
  }
});

it("leaves a local library idle after subscribing to native changes", async () => {
  vi.useFakeTimers();
  environmentManager.setIsServer(() => false);
  const client = new QueryClient();
  const calls = stubBackend(async () => ({ ...ready, configured: false }));
  const observer = new QueryObserver(client, centralStatusQuery(true));
  const stop = observer.subscribe(() => {});
  try {
    await vi.advanceTimersByTimeAsync(120_000);
    expect(calls.map(([command]) => command)).toEqual(["central_status"]);
  } finally {
    stop();
    client.clear();
    environmentManager.setIsServer(() => true);
    vi.useRealTimers();
  }
});

it("continues checking a local library when the native listener is unavailable", async () => {
  vi.useFakeTimers();
  environmentManager.setIsServer(() => false);
  const client = new QueryClient();
  let current = { ...ready, configured: false };
  stubBackend(async () => current);
  const observer = new QueryObserver(client, centralStatusQuery(false));
  const stop = observer.subscribe(() => {});
  try {
    await vi.advanceTimersByTimeAsync(0);
    expect(observer.getCurrentResult().data?.configured).toBe(false);
    current = { ...ready, observation: "11" };
    await vi.advanceTimersByTimeAsync(60_000);
    expect(observer.getCurrentResult().data?.configured).toBe(true);
  } finally {
    stop();
    client.clear();
    environmentManager.setIsServer(() => true);
    vi.useRealTimers();
  }
});
