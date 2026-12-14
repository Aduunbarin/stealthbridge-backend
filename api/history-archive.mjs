// /v1/history/archive: one bounded archive run (Vercel Cron daily, GitHub
// Actions hourly). Requires `Authorization: Bearer $CRON_SECRET`.
import { timingSafeEqual } from "node:crypto";
import { LAKE_URL, RPC_URLS, TESTNET } from "./_history/config.mjs";
import { json } from "./_history/protocol.mjs";
import { createNeonStore } from "./_history/store-neon.mjs";
import { createLakeSource, createRpcSource, runArchive } from "./_history/archiver.mjs";

export function authorized(header, secret) {
  if (!secret || secret.length < 32 || typeof header !== "string") return false;
  const a = Buffer.from(header);
  const b = Buffer.from(`Bearer ${secret}`);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function handle(request) {
  if (!authorized(request.headers.get("authorization"), process.env.CRON_SECRET)) {
    return json(401, { code: "UNAUTHORIZED" });
  }
  let store;
  try { store = createNeonStore({ databaseUrl: process.env.DATABASE_URL, key: TESTNET.key }); }
  catch { return json(503, { code: "DATABASE_NOT_CONFIGURED" }); }
  try {
    const result = await runArchive({
      store,
      lake: createLakeSource({ baseUrl: LAKE_URL, contractIds: TESTNET.contractIds }),
      rpc: createRpcSource({ urls: RPC_URLS }),
      contractIds: TESTNET.contractIds,
      startLedger: TESTNET.startLedger,
    });
    return json(result.stopped === "error" || result.stopped === "gap" ? 500 : 200, result);
  } catch (e) {
    // Schema not applied yet, or the database is unreachable.
    return json(503, { code: "ARCHIVE_UNAVAILABLE", error: String(e?.message ?? e).slice(0, 200) });
  }
}
export const GET = handle;
export const POST = handle;
