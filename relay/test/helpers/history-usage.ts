import { runInDurableObject } from "cloudflare:test";
import { expect } from "vitest";
import type { VaultStore } from "../../src/v2/store";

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
