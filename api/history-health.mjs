// /v1/history/health: archive progress for monitoring. No addresses.
import { RPC_URLS, TESTNET } from "./_history/config.mjs";
import { CORS, json, servable } from "./_history/protocol.mjs";
import { createNeonStore } from "./_history/store-neon.mjs";
import { createRpcSource } from "./_history/archiver.mjs";

export async function healthOf({ store, rpc, now = Date.now }) {
  let state = null;
  try { state = await store.state(); } catch { state = null; }
  let rpcOldest = state?.rpcOldest ?? null;
  let rpcLatest = state?.rpcLatest ?? null;
  try {
    const h = await rpc.health();
    if (Number.isSafeInteger(h.oldestLedger) && h.oldestLedger > 0 &&
        Number.isSafeInteger(h.latestLedger) && h.latestLedger >= h.oldestLedger) {
      rpcOldest = h.oldestLedger;
      rpcLatest = h.latestLedger;
    }
  } catch { /* keep the archiver's last observation */ }
  const archivedTip = state ? state.archivedThrough : null;
  // A lagging provider cannot tell us how far the archive is behind.
  const comparable = archivedTip != null && rpcLatest != null && rpcLatest >= archivedTip;
  return {
    ready: servable(state, now(), rpcOldest),
    archivedTip,
    rpcOldest,
    lagLedgers: comparable ? rpcLatest - archivedTip : null,
  };
}

export async function GET() {
  let store;
  try { store = createNeonStore({ databaseUrl: process.env.DATABASE_URL, key: TESTNET.key }); }
  catch { store = { state: async () => null }; }
  return json(200, await healthOf({ store, rpc: createRpcSource({ urls: RPC_URLS }) }));
}
export const OPTIONS = () => new Response(null, { status: 204, headers: { ...CORS, "cache-control": "no-store" } });
