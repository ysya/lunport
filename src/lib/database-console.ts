import { type Channel, referenceInvoke } from "@/lib/ipc";
import type { ConsoleEvent } from "@/bindings/ConsoleEvent";
import type { ConsoleOpen } from "@/bindings/ConsoleOpen";
import type { ConsoleRun } from "@/bindings/ConsoleRun";
import type { ExportFormat } from "@/bindings/ExportFormat";
import type { ReadOnlyMode } from "@/bindings/ReadOnlyMode";
import type { SchemaTree } from "@/bindings/SchemaTree";

/** Rows the backend answers per page. */
export const PAGE_ROWS = 200;
/** Most statements one Run all may start. */
export const MAX_RUN_ALL = 50;

export function openConsole(id: string, databaseId: string, readOnly: ReadOnlyMode, events: Channel<ConsoleEvent>): Promise<ConsoleOpen> {
  return referenceInvoke<ConsoleOpen>("database_console_open", { id, databaseId, readOnly, events });
}

export function closeConsole(id: string): Promise<void> {
  return referenceInvoke<void>("database_console_close", { id });
}

export function runStatement(id: string, sql: string, fresh: boolean, document?: string): Promise<ConsoleRun> {
  return referenceInvoke<ConsoleRun>("database_console_run", { id, sql, fresh, ...(document === undefined ? {} : { document }) });
}

/** Releases the results the backend keeps for `document`. */
export function discardConsoleDocument(id: string, document: string): Promise<void> {
  return referenceInvoke<void>("database_console_discard_document", { id, document });
}

export function resultPage(id: string, resultId: number, offset: number): Promise<(string | null)[][]> {
  return referenceInvoke<(string | null)[][]>("database_console_page", { id, resultId, offset });
}

export function cancelStatement(id: string): Promise<void> {
  return referenceInvoke<void>("database_console_cancel", { id });
}

export function readSchema(id: string): Promise<SchemaTree> {
  return referenceInvoke<SchemaTree>("database_console_schema", { id });
}

export function exportResult(id: string, resultId: number, format: ExportFormat, path: string): Promise<void> {
  return referenceInvoke<void>("database_console_export", { id, resultId, format, path });
}
