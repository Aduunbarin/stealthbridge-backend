// /v1/history: the SPP bootnode JSON-RPC (getEvents, getLatestLedger) over the
// history archive, for NEXT_PUBLIC_STEALTHBRIDGE_BOOTNODE_URL. Read-only,
// public chain data, no logging of requests or client addresses.
import { RPC_URLS, TESTNET } from "./_history/config.mjs";
import { createHistoryRpc, serveHttp } from "./_history/protocol.mjs";
import { createNeonStore } from "./_history/store-neon.mjs";
import { createRpcSource } from "./_history/archiver.mjs";

let rpc = null;
function app() {
  if (rpc) return rpc;
  const upstream = createRpcSource({ urls: RPC_URLS });
  let store;
  try { store = createNeonStore({ databaseUrl: process.env.DATABASE_URL, key: TESTNET.key }); }
  catch { store = { state: async () => null }; } // not configured: always "not ready"
  rpc = createHistoryRpc({
    store, contractIds: TESTNET.contractIds, startLedger: TESTNET.startLedger,
    // Upstream proxies the RPC's getLatestLedger and returns these three fields.
    latestLedger: async () => {
      const r = await upstream.latestLedger();
      return { id: r.id, protocolVersion: r.protocolVersion, sequence: r.sequence };
    },
  });
  return rpc;
}

const handle = (request) => serveHttp(request, app());
export const GET = handle;
export const POST = handle;
export const OPTIONS = handle;
