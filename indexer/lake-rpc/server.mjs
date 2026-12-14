#!/usr/bin/env node
// lake-rpc: a read-only Stellar RPC subset (getEvents, getLatestLedger,
// getNetwork, getHealth) whose getEvents reaches back past the public RPC's
// ~7-day retention window by reading the public ledger data lake.
//
// It exists to feed the upstream SPP bootnode (`--upstream-rpc-url`), which
// archives pool, ASP and registry events from their deployment ledger. Ranges
// the public RPC still holds are passed through unchanged; older ranges are
// decoded from the lake into identical events. Public chain data only: no
// keys, no user data, no writes.
//
// Env: LAKE_URL, RPC_URL (one URL or a comma-separated list; failover in order), LAKE_FLOOR (oldest ledger served), PORT (8000),
// RPC_MARGIN (ledgers kept away from the RPC's moving oldest edge, 720 ≈ 1 h).
import { createServer } from "node:http";
import { Lake, createRpcPool, eventId, parseEventId, parseRpcUrls } from "./lake.mjs";

const MAX_LIMIT = 10000;
const DEFAULT_LIMIT = 100;
const MAX_SCAN = 2000; // ledgers read from the lake per request
const FETCH_PARALLEL = 64;
const SCAN_BUDGET_MS = 15_000; // stay well inside the bootnode's 30 s request timeout
const PROXIED = new Set(["getLatestLedger", "getNetwork", "getHealth", "getVersionInfo"]);

export function createLakeRpc({ lake, rpcUrl, rpcUrls, floor, margin = 720, fetchImpl = fetch, now = Date.now, budgetMs = SCAN_BUDGET_MS, tries }) {
  let window = null; // { oldest, latest, latestCloseTime, at }
  let floorCloseTime = null; // close time of the floor ledger, read once from the lake
  const pool = createRpcPool({ urls: rpcUrls ?? [rpcUrl], fetchImpl, timeoutMs: 0, tries });
  const rpc = async (method, params) => {
    const r = await pool.post(JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params ? { params } : {}) }));
    if (!r.ok) throw Object.assign(new Error(`upstream RPC HTTP ${r.status}`), { rpcCode: -32603 });
    return r.json();
  };
  const rpcWindow = async () => {
    if (window && now() - window.at < 10_000) return window;
    const [h, l] = await Promise.all([rpc("getHealth"), rpc("getLatestLedger")]);
    if (h.error || l.error) throw Object.assign(new Error((h.error ?? l.error).message), { rpcCode: -32603 });
    floorCloseTime ??= (await lake.closeTime?.(floor)) ?? "";
    window = { oldest: h.result.oldestLedger, latest: Math.max(h.result.latestLedger, l.result.sequence ?? 0), latestCloseTime: String(l.result.closeTime ?? ""), at: now() };
    return window;
  };

  async function getEvents(params) {
    const filters = params?.filters ?? [];
    if (!Array.isArray(filters) || filters.length === 0) throw invalid("filters are required");
    const contractIds = [];
    for (const f of filters) {
      if (f.type && f.type !== "contract") throw invalid("only contract events are served");
      // Only the match-everything topic filter ([["**"]], what the bootnode sends).
      const anyTopic = !f.topics?.length || (f.topics.length === 1 && f.topics[0].length === 1 && f.topics[0][0] === "**");
      if (!anyTopic) throw invalid("topic filters are not supported");
      if (!Array.isArray(f.contractIds) || !f.contractIds.length) throw invalid("contractIds are required");
      contractIds.push(...f.contractIds);
    }
    const limit = Math.min(Number(params?.pagination?.limit ?? DEFAULT_LIMIT), MAX_LIMIT);
    if (!Number.isInteger(limit) || limit < 1) throw invalid("invalid pagination.limit");
    const cursor = params?.pagination?.cursor ?? null;
    const after = cursor ? parseEventId(cursor) : null;
    if (cursor && !after) throw invalid("invalid cursor");
    if (!cursor && !Number.isInteger(params?.startLedger)) throw invalid("startLedger or cursor is required");
    const from = after ? after.ledger : params.startLedger;
    const w = await rpcWindow();
    if (from < floor || from > w.latest) throw Object.assign(new Error(`startLedger must be within the ledger range: ${floor} - ${w.latest}`), { rpcCode: -32600 });

    const safe = w.oldest + margin;
    if (from >= safe) {
      // The public RPC holds this range: pass it through, but report our floor.
      const res = await rpc("getEvents", params);
      if (res.result) Object.assign(res.result, { oldestLedger: floor, oldestLedgerCloseTime: floorCloseTime });
      return res;
    }
    const end = Math.min(safe, params?.endLedger ?? Infinity, from + MAX_SCAN); // exclusive
    const events = [];
    let scanned = from;
    const started = now();
    outer: for (let seq = from; seq < end; seq += FETCH_PARALLEL) {
      if (seq > from && now() - started > budgetMs) break; // partial page: the cursor says where to resume
      const batch = [];
      for (let s = seq; s < Math.min(seq + FETCH_PARALLEL, end); s++) batch.push(lake.events(s, contractIds));
      const results = await Promise.all(batch);
      for (let k = 0; k < results.length; k++) {
        if (results[k] === null) throw Object.assign(new Error(`ledger ${seq + k} is not in the data lake`), { rpcCode: -32603 });
        for (const e of results[k]) {
          if (cursor && e.id <= cursor) continue;
          events.push(e);
          if (events.length === limit) break outer;
        }
        scanned = seq + k + 1;
      }
    }
    const next = events.length === limit ? events[events.length - 1].id : eventId(scanned, 0, 0, 0);
    return { jsonrpc: "2.0", id: 1, result: { events, cursor: next, latestLedger: w.latest, latestLedgerCloseTime: w.latestCloseTime, oldestLedger: floor, oldestLedgerCloseTime: floorCloseTime } };
  }

  async function handle(body) {
    const { id = null, method, params } = body ?? {};
    try {
      if (method === "getEvents") { const r = await getEvents(params); return { ...r, id }; }
      if (PROXIED.has(method)) { const r = await rpc(method, params); return { ...r, id }; }
      return { jsonrpc: "2.0", id, error: { code: -32601, message: "method not found" } };
    } catch (e) {
      return { jsonrpc: "2.0", id, error: { code: e.rpcCode ?? -32603, message: e.message } };
    }
  }
  return { handle, getEvents };
}

const invalid = (message) => Object.assign(new Error(message), { rpcCode: -32602 });

if (import.meta.url === `file://${process.argv[1]}`) {
  const lake = new Lake({ baseUrl: process.env.LAKE_URL ?? "https://aws-public-blockchain.s3.us-east-2.amazonaws.com/v1.1/stellar/ledgers/testnet/2025-12-18" });
  await lake.init();
  // RPC_URL: one URL or a comma-separated list in order of preference.
  const rpcUrls = parseRpcUrls(process.env.RPC_URL, "https://soroban-testnet.stellar.org");
  const floor = Number(process.env.LAKE_FLOOR ?? 6000000);
  // PID 1 in a container gets no default SIGTERM handling: exit promptly on stop.
  for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => process.exit(0));
  const app = createLakeRpc({ lake, rpcUrls, floor, margin: Number(process.env.RPC_MARGIN ?? 720) });
  createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") { res.writeHead(200, { "content-type": "text/plain" }).end("ok\n"); return; }
    if (req.method !== "POST") { res.writeHead(405).end(); return; }
    let raw = "";
    for await (const chunk of req) { raw += chunk; if (raw.length > 65536) { res.writeHead(413).end(); return; } }
    let body; try { body = JSON.parse(raw); } catch { res.writeHead(400, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } })); return; }
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(await app.handle(body)));
  }).listen(Number(process.env.PORT ?? 8000), () => console.log(`lake-rpc on :${process.env.PORT ?? 8000} (floor ${floor}, ${rpcUrls.length} rpc endpoint(s))`));
}
