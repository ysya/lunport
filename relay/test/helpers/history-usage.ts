import { runInDurableObject } from "cloudflare:test";
import { expect } from "vitest";
import type { VaultStore } from "../../src/v2/store";

/** Collect cursor costs after consumption, including writes performed by triggers. */
export async function measureVaultSql(
  vault: DurableObjectStub<VaultStore>,
  action: (instance: VaultStore) => Response | Promise<Response>,
) {
  return runInDurableObject(vault, async (instance, ctx) => {
    const sql = ctx.storage.sql;
    const original = sql.exec;
    const exec = original.bind(sql);
    const cursors: SqlStorageCursor<Record<string, SqlStorageValue>>[] = [];
    sql.exec = <T extends Record<string, SqlStorageValue>>(
      query: string,
      ...args: SqlStorageValue[]
    ) => {
      const cursor = exec<T>(query, ...args);
      cursors.push(cursor);
      return cursor;
    };
    try {
      const response = await action(instance);
      const body = await response.json();
      return {
        status: response.status,
        body,
        reads: cursors.reduce((n, c) => n + c.rowsRead, 0),
        writes: cursors.reduce((n, c) => n + c.rowsWritten, 0),
      };
    } finally {
      sql.exec = original;
    }
  });
}

export async function expectHistoryUsage(vault: DurableObjectStub<VaultStore>) {
  const { cached, actual } = await runInDurableObject(vault, (_instance, ctx) => {
    const sql = ctx.storage.sql;
    return {
      cached: sql.exec("SELECT count,bytes FROM history_usage").one(),
      actual: sql.exec(
        "SELECT COUNT(*) AS count,COALESCE(SUM(LENGTH(envelope)),0) AS bytes FROM versions",
      ).one(),
    };
  });
  expect(cached).toEqual(actual);
}
