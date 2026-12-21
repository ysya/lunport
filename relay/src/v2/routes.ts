import {
  deviceProof,
  parseSession,
  sessionProof,
  validIdentityConfig,
  verifyIdentity,
  type IdentityConfig,
} from "./auth";
import { exactObject, hex, safeNumber } from "./protocol";
import type { Result } from "./store";
import { configuration as passkeyConfiguration } from "./passkeys/protocol";
import {
  PREFIX as PASSKEY_PREFIX,
  route as passkeyRoute,
} from "./passkeys/routes";
import { validOrigin } from "./protocol";
import { limiterName } from "../ip-key";

export type CentralRouteEnv = Pick<Env,
  | "ACCOUNT"
  | "VAULT"
  | "PASSKEY"
  | "IP_LIMIT"
  | "CENTRAL_ORIGIN"
  | "CENTRAL_ENABLED"
  | "PASSKEY_ENABLED"
  | "OIDC_ISSUER"
  | "OIDC_JWKS_URL"
  | "OIDC_API_AUDIENCE"
  | "OIDC_NATIVE_CLIENT_ID"
  | "OIDC_SYNC_SCOPE"
>;

function configured(env: CentralRouteEnv, checkedIngress: boolean) {
  const origin = env.CENTRAL_ORIGIN ?? "";
  if (env.CENTRAL_ENABLED !== "1" || !validOrigin(origin)) return null;
  const identity = {
    origin,
    issuer: env.OIDC_ISSUER ?? "",
    jwks: env.OIDC_JWKS_URL ?? "",
    audience: env.OIDC_API_AUDIENCE ?? "",
    clientId: env.OIDC_NATIVE_CLIENT_ID ?? "",
    scope: env.OIDC_SYNC_SCOPE ?? "lunport:sync",
  };
  const oidc = validIdentityConfig(identity) ? identity : null;
  const passkey =
    checkedIngress &&
    env.PASSKEY_ENABLED !== "0"
      ? passkeyConfiguration(origin)
      : null;
  return oidc || passkey ? { origin, oidc, passkey } : null;
}
function response(result: Result | Response): Response {
  if (result instanceof Response) return result;
  const headers = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...(result.status === 429 || result.status === 202 || result.status === 503
      ? { "retry-after": "5" }
      : {}),
  };
  return result.body === undefined
    ? new Response(null, { status: result.status, headers })
    : Response.json(result.body, { status: result.status, headers });
}
async function body(request: Request): Promise<Record<string, any> | Response> {
  if (
    !request.headers
      .get("content-type")
      ?.toLowerCase()
      .startsWith("application/json")
  )
    return response({ status: 415 });
  if (Number(request.headers.get("content-length") ?? 0) > 4 * 1024 * 1024)
    return response({ status: 413 });
  const reader = request.body?.getReader();
  if (!reader) return response({ status: 400 });
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 4 * 1024 * 1024) {
        await reader.cancel();
        return response({ status: 413 });
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    const value: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes),
    );
    return value !== null && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, any>)
      : response({ status: 400 });
  } catch {
    return response({ status: 400 });
  }
}
const paths = new Set([
  "/v1/info",
  "/v1/changes",
  "/v1/register",
  "/v1/session",
  "/v1/account",
  "/v1/bootstrap",
  "/v1/enrollment",
  "/v1/unlock/join",
  "/v1/unlock",
  "/v1/membership",
  "/v1/vaults",
  "/v1/barrier/resume",
  "/v1/device-access/revoke",
  "/v1/logout",
  "/v1/pull",
  "/v1/recovery/wraps",
  "/v1/recovery/history",
  "/v1/recovery/source",
  "/v1/recovery/commit",
  "/v1/device-access",
]);
/** Account authentication errors never retry a legacy bearer path. */
export function centralFetch(request: Request, env: CentralRouteEnv): Promise<Response> {
  return route(request, env, false);
}
/** Called only by the security gateway after its origin, floor and rate checks. */
export function centralPrivateFetch(
  request: Request,
  env: CentralRouteEnv,
): Promise<Response> {
  return route(request, env, true);
}
async function route(
  request: Request,
  env: CentralRouteEnv,
  checkedIngress: boolean,
): Promise<Response> {
  const url = new URL(request.url),
    match =
      /^\/v1\/vaults\/([0-9a-f]{64})\/(records|wrap|metadata|rekey|rekey\/begin|rekey\/stage|rekey\/commit|rekey\/abort|rekey\/reconcile|rekey\/source|rekey\/wraps|receipt|migration|migration\/freeze|migration\/begin|migration\/stage|migration\/commit|migration\/retire)$/.exec(
        url.pathname,
      );
  if (
    !paths.has(url.pathname) &&
    !match &&
    !url.pathname.startsWith(PASSKEY_PREFIX)
  )
    return response({ status: 404 });
  const migration = !!match && match[2].startsWith("migration");
  if ((migration || url.pathname === "/v1/changes") && !checkedIngress)
    return response({ status: 404 });

  const limiter = env.IP_LIMIT.getByName(
    limiterName(request.headers.get("cf-connecting-ip")),
  );
  if (!checkedIngress && !(await limiter.allow("request")))
    return response({ status: 429 });
  const config = configured(env, checkedIngress);
  if (!config) return response({ status: 503 });
  if (url.origin !== config.origin) return response({ status: 421 });
  if (url.pathname.startsWith(PASSKEY_PREFIX))
    return config.passkey
      ? passkeyRoute(request, env, config.origin)
      : response({ status: 404 });

  if (url.pathname === "/v1/info")
    return request.method === "GET"
      ? response({
          status: 200,
          body: {
            protocol: 2,
            features: [
              "central-accounts",
              ...(checkedIngress ? ["change-notifications-v1"] : []),
              "account-unlock-v1",
              "ssh-password-sync-v1",
              "anchored-membership",
              "exact-revision",
              "operation-receipts",
              "paged-history",
              "signed-rekey",
              "paired-checkpoints",
              "recovery-history",
              "recovery-source-proofs",
            ],
            default_auth: config.passkey ? "passkey" : "oidc",
            passkey: config.passkey
              ? { origin: config.origin, rp_id: config.passkey.rpId }
              : null,
            oidc: config.oidc
              ? {
                  issuer: config.oidc.issuer,
                  client_id: config.oidc.clientId,
                  audience: config.oidc.audience,
                  scopes: ["openid", config.oidc.scope, "offline_access"],
                }
              : null,
          },
        })
      : response({ status: 405 });
  const raw = request.headers.get("authorization"),
    token = raw?.startsWith("Bearer ") ? raw.slice(7) : null;
  if (!token || token.length > 16384) return response({ status: 401 });
  if (
    [
      "/v1/register",
      "/v1/session",
      "/v1/device-access/revoke",
      "/v1/device-access",
    ].includes(url.pathname)
  ) {
    if (
      request.method !== (url.pathname === "/v1/device-access" ? "GET" : "POST")
    )
      return response({ status: 405 });
    const identity = token.startsWith("lpka1.")
      ? config.passkey
        ? await env.PASSKEY.getByName("passkeys").identity(config.origin, token)
        : null
      : config.oidc
        ? await verifyIdentity(token, config.oidc)
        : null;
    if (!identity) return response({ status: 401 });
    const account = env.ACCOUNT.getByName(identity.locator);
    if (url.pathname === "/v1/device-access")
      return account.deviceAccess(identity);
    const parsed = await body(request);
    if (parsed instanceof Response) return parsed;
    if (url.pathname === "/v1/device-access/revoke") {
      return exactObject(parsed, ["device"]) && hex(parsed.device, 32)
        ? response(await account.revokeAccess(identity, parsed.device))
        : response({ status: 400 });
    }
    if (
      !exactObject(parsed, [
        "device",
        "name",
        "credential",
        "session_id",
        "session_secret",
      ])
    )
      return response({ status: 400 });
    const proof = await deviceProof(
      (parsed.device as any)?.id,
      parsed.credential,
      parsed.session_id,
      parsed.session_secret,
    );
    if (!proof) return response({ status: 400 });
    const registered = await account.register(
      identity,
      config.origin,
      proof,
      parsed.device as any,
      parsed.name as string,
    );
    if (!checkedIngress || !registered.ok) return registered;
    // Advertise on session establishment so a returning device needs no discovery poll.
    const result = new Response(registered.body, registered);
    result.headers.set("x-lunport-notifications", "1");
    return result;
  }
  const parsedSession = parseSession(token);
  if (!parsedSession) return response({ status: 401 });
  const account = env.ACCOUNT.getByName(parsedSession.locator);
  if (url.pathname === "/v1/changes") return account.fetch(request);
  const proof = await sessionProof(parsedSession.id, parsedSession.secret);
  if (!proof) return response({ status: 401 });
  const data = !!match || url.pathname === "/v1/pull";
  const actor = await account.authorize(proof, data);
  if (!actor) return response({ status: 403 });
  if (url.pathname === "/v1/account" && request.method === "GET")
    return response(await account.overview(actor));
  if (match) {
    const vault = env.VAULT.getByName(actor.account + ":" + match[1]);
    if (migration) {
      if (request.method === "GET") {
        if (match[2] === "migration") return vault.migrationStatus(actor);
        if (match[2] === "migration/freeze") return vault.freezeStatus(actor);
        return response({ status: 405 });
      }
      if (request.method !== "POST" || match[2] === "migration")
        return response({ status: 405 });
      const parsed = await body(request);
      if (parsed instanceof Response) return parsed;
      switch (match[2]) {
        case "migration/freeze":
          return exactObject(parsed, ["intent", "credentials"])
            ? response(
                await vault.freezeSources(
                  actor,
                  parsed.intent as any,
                  parsed.credentials as any,
                ),
              )
            : response({ status: 400 });
        case "migration/begin":
          return exactObject(parsed, ["manifest", "wraps"])
            ? response(
                await vault.beginMigration(
                  actor,
                  parsed.manifest as any,
                  parsed.wraps as any,
                  true,
                ),
              )
            : response({ status: 400 });
        case "migration/stage":
          return exactObject(parsed, ["migration", "after", "rows"]) &&
            hex(parsed.migration, 32)
            ? response(
                await vault.stageMigration(
                  actor,
                  parsed.migration as string,
                  parsed.after as string,
                  parsed.rows as any,
                ),
              )
            : response({ status: 400 });
        case "migration/commit":
        case "migration/retire":
          if (!exactObject(parsed, ["migration"]) || !hex(parsed.migration, 32))
            return response({ status: 400 });
          return match[2] === "migration/commit"
            ? vault.commitMigration(actor, parsed.migration)
            : vault.retireMigration(actor, parsed.migration);
        default:
          return response({ status: 405 });
      }
    }
    if (request.method === "GET") {
      if (match[2] === "rekey") return vault.rekeyStatus(actor);
      if (match[2] === "receipt")
        return vault.operationReceipt(
          actor,
          url.searchParams.get("operation") ?? "",
        );
      if (match[2] === "rekey/wraps") {
        try {
          return vault.committedWraps(
            actor,
            safeNumber(url.searchParams.get("epoch") ?? "", false),
          );
        } catch {
          return response({ status: 400 });
        }
      }
      if (match[2] === "rekey/source") {
        try {
          return vault.sourceProof(
            actor,
            safeNumber(url.searchParams.get("epoch") ?? "", false),
            safeNumber(url.searchParams.get("after") ?? "0", true),
          );
        } catch {
          return response({ status: 400 });
        }
      }
      if (
        match[2] !== "metadata" &&
        match[2] !== "wrap" &&
        match[2] !== "records"
      )
        return response({ status: 405 });
      if (match[2] === "metadata") return response(await vault.metadata(actor));
      if (match[2] === "wrap") return response(await vault.wrap(actor));
      let since: number;
      try {
        since = safeNumber(url.searchParams.get("since") ?? "0", true);
      } catch {
        return response({ status: 400 });
      }
      return response(await vault.pull(actor, since));
    }
    if (request.method === "POST" && match[2].startsWith("rekey/")) {
      const parsed = await body(request);
      if (parsed instanceof Response) return parsed;
      switch (match[2]) {
        case "rekey/begin":
          return exactObject(parsed, ["manifest", "wraps"])
            ? response(
                await vault.beginRekey(
                  actor,
                  parsed.manifest as any,
                  parsed.wraps as any,
                ),
              )
            : response({ status: 400 });
        case "rekey/stage":
          return exactObject(parsed, ["rotation", "after", "rows"]) &&
            hex(parsed.rotation, 32)
            ? response(
                await vault.stageRekey(
                  actor,
                  parsed.rotation as string,
                  parsed.after as string,
                  parsed.rows as any,
                ),
              )
            : response({ status: 400 });
        case "rekey/commit":
          return exactObject(parsed, ["rotation"]) && hex(parsed.rotation, 32)
            ? response(
                await account.finishRekey(actor, match[1], parsed.rotation),
              )
            : response({ status: 400 });
        case "rekey/abort":
          return exactObject(parsed, ["rotation"]) && hex(parsed.rotation, 32)
            ? response(await vault.abortRekey(actor, parsed.rotation))
            : response({ status: 400 });
        case "rekey/reconcile":
          return exactObject(parsed, [])
            ? response(await account.reconcileVault(actor, match[1]))
            : response({ status: 400 });
        default:
          return response({ status: 405 });
      }
    }
    if (request.method === "POST" && match[2] === "records") {
      const parsed = await body(request);
      return parsed instanceof Response
        ? parsed
        : exactObject(parsed, ["records"])
          ? response(await vault.push(actor, parsed.records as any))
          : response({ status: 400 });
    }
    return response({ status: 405 });
  }
  if (url.pathname === "/v1/unlock" && request.method === "GET") return account.unlockRegistry(actor);
  if (request.method !== "POST") return response({ status: 405 });
  const parsed = await body(request);
  if (parsed instanceof Response) return parsed;
  switch (url.pathname) {
    case "/v1/unlock":
      return exactObject(parsed, ["registry"])
        ? response(await account.updateUnlock(actor, parsed.registry as any))
        : response({ status: 400 });
    case "/v1/unlock/join":
      return exactObject(parsed, ["node", "wraps", "confirmation", "read_proof"])
        ? response(await account.unlockJoin(actor, parsed.node as any, parsed.wraps as any, parsed.confirmation as any, parsed.read_proof as any))
        : response({ status: 400 });
    case "/v1/recovery/wraps":
      return exactObject(parsed, ["proof"])
        ? response(await account.recoveryWraps(actor, parsed.proof as any))
        : response({ status: 400 });
    case "/v1/recovery/history": {
      if (
        !exactObject(parsed, ["proof", "vault", "since"]) ||
        !hex(parsed.vault, 64)
      )
        return response({ status: 400 });
      let since: number;
      try {
        since = safeNumber(parsed.since, true);
      } catch {
        return response({ status: 400 });
      }
      return response(
        await account.recoveryHistory(
          actor,
          parsed.proof as any,
          parsed.vault,
          since,
        ),
      );
    }
    case "/v1/recovery/source": {
      if (
        !exactObject(parsed, ["proof", "vault", "epoch", "after"]) ||
        !hex(parsed.vault, 64)
      )
        return response({ status: 400 });
      let epoch: number, after: number;
      try {
        epoch = safeNumber(parsed.epoch, false);
        after = safeNumber(parsed.after, true);
      } catch {
        return response({ status: 400 });
      }
      return response(
        await account.recoverySource(
          actor,
          parsed.proof as any,
          parsed.vault,
          epoch,
          after,
        ),
      );
    }
    case "/v1/recovery/commit":
      return exactObject(parsed, ["node", "wraps"])
        ? response(
            await account.recover(
              actor,
              parsed.node as any,
              parsed.wraps as any,
            ),
          )
        : response({ status: 400 });
    case "/v1/bootstrap":
      return exactObject(parsed, ["genesis", "vault", "wraps"])
        ? response(
            await account.bootstrap(
              actor,
              parsed.genesis as any,
              parsed.vault as string,
              parsed.wraps as any,
            ),
          )
        : response({ status: 400 });
    case "/v1/enrollment":
      return exactObject(parsed, ["request"])
        ? response(await account.enrollment(actor, parsed.request as any))
        : response({ status: 400 });
    case "/v1/membership":
      return exactObject(parsed, ["node", "wraps", "confirmation"])
        ? response(
            await account.control(
              actor,
              parsed.node as any,
              parsed.wraps as any,
              parsed.confirmation as any,
            ),
          )
        : response({ status: 400 });
    case "/v1/vaults":
      return exactObject(parsed, ["vault", "wraps"])
        ? response(
            await account.createVault(
              actor,
              parsed.vault as string,
              parsed.wraps as any,
            ),
          )
        : response({ status: 400 });
    case "/v1/barrier/resume":
      return exactObject(parsed, [])
        ? response(await account.resume(actor))
        : response({ status: 400 });
    case "/v1/logout":
      return exactObject(parsed, [])
        ? response(await account.logout(actor))
        : response({ status: 400 });
    case "/v1/pull": {
      if (
        !exactObject(parsed, ["items"]) ||
        !Array.isArray(parsed.items) ||
        parsed.items.length < 1 ||
        parsed.items.length > 64 ||
        parsed.items.some(
          (i) => !exactObject(i, ["vault", "since"]) || !hex(i.vault, 64),
        ) ||
        new Set(parsed.items.map((i) => i.vault)).size !== parsed.items.length
      )
        return response({ status: 400 });
      if (!(await limiter.allowMany([["pull", parsed.items.length]])))
        return response({ status: 429 });
      const results: unknown[] = [];
      let bytes = 0;
      for (const item of parsed.items) {
        let since: number;
        try {
          since = safeNumber(item.since, true);
        } catch {
          return response({ status: 400 });
        }
        if (bytes >= 2 * 1024 * 1024) {
          results.push({ vault: item.vault, status: 202, deferred: true });
          continue;
        }
        const result = await env.VAULT.getByName(
          actor.account + ":" + item.vault,
        ).pull(actor, since);
        const entry = {
          vault: item.vault,
          status: result.status,
          body: result.body ? await result.json() : undefined,
        };
        bytes += JSON.stringify(entry).length;
        results.push(entry);
      }
      return response({ status: 200, body: { results } });
    }
    default:
      return response({ status: 404 });
  }
}
