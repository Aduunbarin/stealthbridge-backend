// The SPP bootnode JSON-RPC (`getEvents`, `getLatestLedger`) as upstream
// serves it at 95f1e45 (tools/bootnode/src/{rpc.rs,messages.rs,
// storage/pagination.rs}), read from the Postgres archive the history
// archiver fills. Public chain data only; read-only; no client IPs kept.

export const NOT_READY = -32004; // retry later
export const HANDOFF = -32002; // continue on the wallet's RPC from data.fromLedger
export const INVALID_PARAMS = -32602;
export const CUTOFF_LEDGERS = 86_400; // upstream default: 5 days of 5 s ledgers
export const DEFAULT_LIMIT = 1_000;
export const MAX_LIMIT = 10_000;
export const GENESIS_PREFIX = "bootnode:genesis:";
export const LEDGER_MS = 5_000;
// The RPC's oldest ledger moves ~720 ledgers an hour; keep this much slack
// between a handoff ledger and our estimate of it.
export const HANDOFF_MARGIN = 720;
const U32_MAX = 0xffff_ffff;

export class RpcFailure extends Error {
  constructor(code, message, data) { super(message); this.code = code; this.data = data; }
}
const invalid = (m) => new RpcFailure(INVALID_PARAMS, m);
const notReady = (m) => new RpcFailure(NOT_READY, m);
export const handoff = (fromLedger) =>
  new RpcFailure(HANDOFF, "Continue syncing on your RPC endpoint", { reason: "retention_threshold", fromLedger });

export const pageLimit = (n) => Math.min(Math.max(n ?? DEFAULT_LIMIT, 1), MAX_LIMIT);
export const parseGenesisCursor = (c) => {
  if (!c.startsWith(GENESIS_PREFIX)) return null;
  const v = c.slice(GENESIS_PREFIX.length);
  return /^\d+$/.test(v) && Number(v) <= U32_MAX ? Number(v) : null;
};

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isU32 = (v) => Number.isInteger(v) && v >= 0 && v <= U32_MAX;
const only = (obj, keys, what) => {
  for (const k of Object.keys(obj)) if (!keys.includes(k)) throw invalid(`unknown field \`${k}\` in ${what}`);
};

/** Deserializes getEvents params the way upstream's serde types do (deny_unknown_fields on filters and pagination). */
export function parseParams(params) {
  if (!isObject(params)) throw invalid("getEvents params must be an object");
  const { filters, pagination, startLedger, endLedger, xdrFormat } = params;
  if (!Array.isArray(filters)) throw invalid("missing or invalid `filters`");
  for (const f of filters) {
    if (!isObject(f)) throw invalid("invalid filter");
    only(f, ["type", "topics", "contractIds"], "filter");
    if (typeof f.type !== "string") throw invalid("filter `type` must be a string");
    if (!Array.isArray(f.topics) || !f.topics.every((t) => Array.isArray(t) && t.every((s) => typeof s === "string"))) throw invalid("filter `topics` must be a list of lists of strings");
    if (!Array.isArray(f.contractIds) || !f.contractIds.every((s) => typeof s === "string")) throw invalid("filter `contractIds` must be a list of strings");
  }
  if (!isObject(pagination)) throw invalid("missing or invalid `pagination`");
  only(pagination, ["limit", "cursor"], "pagination");
  const limit = pagination.limit ?? null;
  const cursor = pagination.cursor ?? null;
  if (limit !== null && !isU32(limit)) throw invalid("`pagination.limit` must be a u32");
  if (cursor !== null && typeof cursor !== "string") throw invalid("`pagination.cursor` must be a string");
  for (const [name, v] of [["startLedger", startLedger], ["endLedger", endLedger]]) {
    if (v != null && !isU32(v)) throw invalid(`\`${name}\` must be a u32`);
  }
  if (xdrFormat != null && typeof xdrFormat !== "string") throw invalid("`xdrFormat` must be a string");
  if (endLedger != null) throw invalid("endLedger is not supported by bootnode");
  if (xdrFormat != null) throw invalid("xdrFormat is not supported by bootnode");
  const start = startLedger ?? null;
  if (start !== null && cursor !== null) throw invalid("getEvents params must include either startLedger or pagination.cursor, not both");
  if (start === null && cursor === null) throw invalid("getEvents params must include either startLedger or pagination.cursor");
  return { filters, startLedger: start, cursor, limit };
}

const isContractFilter = (filters) =>
  filters.length > 0 && filters.every((f) => f.type === "contract" && f.topics.length === 1 && f.topics[0].length === 1 && f.topics[0][0] === "**" && f.contractIds.length > 0);

/**
 * Whether the archive can serve: marked ready by the archiver, and fresh
 * enough that its handoff ledger (tip − 5 days) is still inside the public
 * RPC's window, estimated from the RPC's oldest ledger at the last archive
 * run plus the ledgers closed since.
 */
export function servable(state, now) {
  if (!state || !state.ready || !state.archivedThrough) return false;
  const elapsed = Math.max(0, now - state.updatedAt);
  const rpcOldestNow = (state.rpcOldest ?? 0) + Math.ceil(elapsed / LEDGER_MS);
  return state.archivedThrough - CUTOFF_LEDGERS >= rpcOldestNow + HANDOFF_MARGIN;
}

/**
 * @param {object} o
 * @param {object} o.store `state()`, `pageFromLedger(ids, start, cutoff, limit)`, `pageAfterCursor(ids, cursor, cutoff, limit)`
 * @param {string[]} o.contractIds the archived contracts
 * @param {number} o.startLedger the archive's first ledger (upstream's min deployment ledger)
 * @param {() => Promise<object>} o.latestLedger proxied RPC getLatestLedger
 */
export function createHistoryRpc({ store, contractIds, startLedger, latestLedger, now = Date.now }) {
  const allowed = new Set(contractIds);

  async function getEvents(params) {
    const p = parseParams(params);
    const requested = p.filters.flatMap((f) => f.contractIds);
    if (!isContractFilter(p.filters) || !requested.every((id) => allowed.has(id))) {
      const unknown = requested.find((id) => !allowed.has(id));
      if (unknown && isContractFilter(p.filters) && requested.some((id) => allowed.has(id))) {
        throw notReady(`the bootnode does not follow contract ${unknown}; retry later`);
      }
      throw invalid("unsupported filters");
    }
    let state;
    try { state = await store.state(); } catch { throw notReady("bootnode warming up; retry later"); }
    if (!servable(state, now())) throw notReady("bootnode warming up; retry later");

    const tip = state.archivedThrough;
    const cutoff = Math.max(0, tip - CUTOFF_LEDGERS);
    const limit = pageLimit(p.limit);
    const ids = [...new Set(requested)];
    if (p.startLedger !== null && p.startLedger >= cutoff) throw handoff(cutoff);

    const response = (events, start) => ({
      events,
      latestLedger: tip,
      latestLedgerCloseTime: "",
      oldestLedger: startLedger,
      oldestLedgerCloseTime: "",
      cursor: events.length ? events[events.length - 1].id : start != null ? `${GENESIS_PREFIX}${start}` : p.cursor ?? "",
    });

    const genesis = p.cursor !== null ? parseGenesisCursor(p.cursor) : null;
    if (p.cursor !== null && genesis === null) {
      const { cursorLedger, events } = await store.pageAfterCursor(ids, p.cursor, cutoff, limit);
      if (cursorLedger == null) throw invalid("invalid cursor");
      if (cursorLedger >= cutoff || events.length === 0) throw handoff(cutoff);
      return response(events, null);
    }
    const from = genesis ?? p.startLedger ?? startLedger;
    const events = await store.pageFromLedger(ids, from, cutoff, limit);
    if (events.length === 0) {
      if (genesis !== null) throw handoff(cutoff);
      return response(events, p.startLedger);
    }
    return response(events, null);
  }

  /** One JSON-RPC request object → response object. */
  async function handle(body) {
    if (!isObject(body) || typeof body.method !== "string") {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } };
    }
    const id = body.id ?? null;
    try {
      if (body.method === "getEvents") return { jsonrpc: "2.0", id, result: await getEvents(body.params) };
      if (body.method === "getLatestLedger") return { jsonrpc: "2.0", id, result: await latestLedger() };
      return { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } };
    } catch (e) {
      if (e instanceof RpcFailure) {
        return { jsonrpc: "2.0", id, error: { code: e.code, message: e.message, ...(e.data ? { data: e.data } : {}) } };
      }
      return { jsonrpc: "2.0", id, error: { code: -32603, message: "internal error" } };
    }
  }
  return { handle, getEvents };
}

export const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, GET, OPTIONS",
  "access-control-allow-headers": "content-type",
  "access-control-max-age": "86400",
  "cross-origin-resource-policy": "cross-origin",
};
const BASE = { ...CORS, "cache-control": "no-store", "x-content-type-options": "nosniff" };
const MAX_BODY = 65_536;

// Bound the request in bytes before decoding, including chunked requests.
async function readBody(request) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const bytes = new Uint8Array(MAX_BODY);
  let used = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return new TextDecoder().decode(bytes.subarray(0, used));
      if (value.byteLength > MAX_BODY - used) {
        void reader.cancel().catch(() => {});
        return null;
      }
      bytes.set(value, used);
      used += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}

export const json = (status, body, extra = {}) =>
  new Response(JSON.stringify(body), { status, headers: { ...BASE, "content-type": "application/json", ...extra } });

/** HTTP wrapper: CORS preflight, POST JSON-RPC, everything else 405. */
export async function serveHttp(request, rpc) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: BASE });
  if (request.method !== "POST") return json(405, { code: "METHOD_NOT_ALLOWED" }, { allow: "POST, OPTIONS" });
  let raw;
  try {
    raw = await readBody(request);
  } catch {
    return json(400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Incomplete request" } });
  }
  if (raw === null) return json(413, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "request too large" } });
  let body;
  try { body = JSON.parse(raw); } catch { return json(200, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }); }
  return json(200, await rpc.handle(body));
}
