import type { DownloadEvent } from "./download-progress";

export type UnlistenFn = () => void;
type ReferenceEvent<T> = { event: string; payload: T };

// This adapter is installed by the development preview or by tests.
interface ReferenceFixture {
  invoke(command: string, args?: Record<string, unknown>): Promise<unknown>;
  listen?<T>(event: string, handler: (event: ReferenceEvent<T>) => void): Promise<UnlistenFn>;
  windowLabel?: string;
}

declare global {
  interface Window {
    lunportReference?: ReferenceFixture;
  }
}

function fixture(): ReferenceFixture | undefined {
  return typeof window === "undefined" ? undefined : window.lunportReference;
}

export async function referenceInvoke<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
  const reference = fixture();
  if (!reference) throw new Error("No React reference fixture is installed.");
  return await reference.invoke(command, args) as T;
}

export class Channel<T> {
  onmessage: (payload: T) => void = () => {};
}

export async function listen<T>(event: string, handler: (event: ReferenceEvent<T>) => void): Promise<UnlistenFn> {
  const reference = fixture();
  if (!reference?.listen) throw new Error("No React reference event source is installed.");
  return reference.listen(event, handler);
}

export function desktopWindowLabel(): string | null {
  return fixture()?.windowLabel ?? null;
}

export function closeReferenceWindow(): Promise<void> {
  return referenceInvoke("plugin:window|close", { label: desktopWindowLabel() });
}

type DragDropEvent =
  | { type: "enter" | "over" | "leave" }
  | { type: "drop"; paths: string[] };

export function onDragDrop(handler: (event: ReferenceEvent<DragDropEvent>) => void): Promise<UnlistenFn> {
  return listen("reference:drag-drop", handler);
}

// Keep the recorded command names and argument shapes for the reference fixtures.
export const getName = () => referenceInvoke<string>("plugin:app|name");
export const getVersion = () => referenceInvoke<string>("plugin:app|version");
export const openUrl = (url: string) => referenceInvoke<void>("plugin:opener|open_url", { url, with: undefined });
export const writeText = (text: string) => referenceInvoke<void>("plugin:clipboard-manager|write_text", { label: undefined, text });
export const autostartDisable = () => referenceInvoke<void>("plugin:autostart|disable");
export const autostartEnable = () => referenceInvoke<void>("plugin:autostart|enable");
export const autostartIsEnabled = () => referenceInvoke<boolean>("plugin:autostart|is_enabled");
export const relaunch = () => referenceInvoke<void>("plugin:process|restart");

interface FileDialogOptions {
  title?: string;
  defaultPath?: string;
  filters?: { name: string; extensions: string[] }[];
}

export function openFile(options: FileDialogOptions & { multiple: false; directory?: boolean }): Promise<string | null> {
  return referenceInvoke("plugin:dialog|open", { options });
}

export function saveFile(options: FileDialogOptions): Promise<string | null> {
  return referenceInvoke("plugin:dialog|save", { options });
}

export async function confirm(message: string, options: { title: string; kind: "warning" }): Promise<boolean> {
  return await referenceInvoke<string>("plugin:dialog|message", { message, ...options, buttons: "OkCancel" }) === "Ok";
}

export async function checkStableFixture() {
  const update = await referenceInvoke<{ rid: number; version: string; body?: string } | null>("plugin:updater|check", {});
  if (!update) return null;
  return {
    ...update,
    downloadAndInstall(onEvent: (event: DownloadEvent) => void) {
      const channel = new Channel<DownloadEvent>();
      channel.onmessage = onEvent;
      return referenceInvoke<void>("plugin:updater|download_and_install", { onEvent: channel, rid: update.rid });
    },
    close: () => referenceInvoke<void>("plugin:resources|close", { rid: update.rid }),
  };
}
