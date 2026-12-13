// Fills the history archive: every event of the followed contracts, from the
// earliest deployment ledger to the RPC tip, without gaps. Ledgers the
// public RPC no longer holds (minus a margin) come from the public ledger
// data lake; the rest from RPC getEvents. Resumable from the checkpoint
// (`archived_through`: every event of every ledger up to it is stored),
// idempotent (inserts ignore known event ids), and bounded by a time budget.
import { zstdDecompressSync } from "node:zlib";
import { StrKey } from "@stellar/stellar-sdk";
import { decodeLedgerEvents, fetchRetry, ledgerKey } from "../../indexer/lake-rpc/lake.mjs";

export const RPC_MARGIN = 720; // stay ~1 h clear of the RPC's moving oldest edge
export const RPC_PAGE = 10_000;
const FULL_LEDGER = "4294967295";

/** Ledger an RPC getEvents cursor covers in full (RPC's `<end ledger TOID>-4294967295`), else the ledger before it. */
export function cursorCoveredLedger(cursor) {
  const m = /^(\d{19})-(\d{10})$/.exec(cursor ?? "");
  if (!m) return null;
  const ledger = Number(BigInt(m[1]) >> 32n);
  return m[2] === FULL_LEDGER && (BigInt(m[1]) & 0xffffffffn) === 0xffffffffn ? ledger : ledger - 1;
}

/** Lake reader that decodes only ledgers whose bytes mention a followed contract. */
export function createLakeSource({ baseUrl, contractIds, fetchImpl = fetch }) {
  const hashes = contractIds.map((id) => Buffer.from(StrKey.decodeContract(id)));
  let cfg = null;
  return {
    async ledger(seq) {
      cfg ??= await (await fetchRetry(fetchImpl, `${baseUrl}/.config.json`)).json();
      const r = await fetchRetry(fetchImpl, `${baseUrl}/${ledgerKey(seq, cfg.batchesPerPartition)}`);
      if (r.status === 404) return null;
      if (!r.ok) throw new Error(`lake ledger ${seq}: HTTP ${r.status}`);
      const compressed = Buffer.from(await r.arrayBuffer());
      const raw = zstdDecompressSync(compressed);
      // An event of contract C carries C's 32-byte id in the XDR, so a ledger
      // without those bytes has no event of C.
      if (!hashes.some((h) => raw.indexOf(h) !== -1)) return [];
      return decodeLedgerEvents(seq, compressed, contractIds);
    },
  };
}

/** Stellar RPC client (getHealth, getEvents) with retries. */
export function createRpcSource({ url, fetchImpl = fetch }) {
  const call = async (method, params) => {
    const r = await fetchRetry(fetchImpl, url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params ? { params } : {}) }), signal: AbortSignal.timeout(30_000) });
    if (!r.ok) throw new Error(`RPC ${method}: HTTP ${r.status}`);
    const body = await r.json();
    if (body.error) throw new Error(`RPC ${method}: ${body.error.code} ${body.error.message}`);
    return body.result;
  };
  return { health: () => call("getHealth"), getEvents: (p) => call("getEvents", p), latestLedger: () => call("getLatestLedger") };
}

const filtersFor = (ids) => {
  const out = [];
  for (let i = 0; i < ids.length; i += 5) out.push({ type: "contract", topics: [["**"]], contractIds: ids.slice(i, i + 5) });
  return out;
};

/**
 * One archive run. Returns progress JSON.
 * @param {object} o
 * @param {object} o.store `init(start)`, `insertEvents(events)`, `advance({...})`
 * @param {object} o.lake `ledger(seq)` → events | null (not in the lake)
 * @param {object} o.rpc `health()`, `getEvents(params)`
 */
export async function runArchive({ store, lake, rpc, contractIds, startLedger, budgetMs = 230_000, parallel = 64, now = Date.now, checkpointEveryMs = 10_000 }) {
  const t0 = now();
  const left = () => budgetMs - (now() - t0);
  const state = await store.init(startLedger);
  const from = state.archivedThrough;
  let through = from;
  let inserted = 0;
  let lakeLedgers = 0;
  let stopped = "budget";
  let error = null;
  let health = await rpc.health();
  let saved = now();
  const save = async (force) => {
    if (!force && now() - saved < checkpointEveryMs) return;
    await store.advance({ archivedThrough: through, rpcOldest: health.oldestLedger, rpcLatest: health.latestLedger, ready: through >= health.oldestLedger });
    saved = now();
  };

  try {
    while (left() > 0) {
      const next = through + 1;
      if (next > health.latestLedger) { stopped = "caught_up"; break; }
      const lakeEnd = health.oldestLedger + RPC_MARGIN - 1; // last ledger read from the lake
      if (next <= lakeEnd) {
        const end = Math.min(lakeEnd, next + parallel - 1);
        const seqs = Array.from({ length: end - next + 1 }, (_, i) => next + i);
        const pages = await Promise.all(seqs.map((s) => lake.ledger(s)));
        const missing = pages.findIndex((p) => p === null);
        const good = missing === -1 ? pages : pages.slice(0, missing);
        const events = good.flat();
        if (events.length) inserted += await store.insertEvents(events);
        through += good.length;
        lakeLedgers += good.length;
        if (missing !== -1) { stopped = "gap"; error = `ledger ${next + missing} is not in the data lake`; break; }
      } else {
        let cursor = null;
        while (left() > 0) {
          const res = await rpc.getEvents({ filters: filtersFor(contractIds), pagination: cursor ? { limit: RPC_PAGE, cursor } : { limit: RPC_PAGE }, ...(cursor ? {} : { startLedger: next }) });
          if (res.events.length) inserted += await store.insertEvents(res.events);
          if (res.events.length >= RPC_PAGE) {
            through = Math.max(through, res.events[res.events.length - 1].ledger - 1);
          } else {
            const covered = cursorCoveredLedger(res.cursor);
            if (covered == null) throw new Error(`unexpected RPC cursor ${res.cursor}`);
            through = Math.max(through, Math.min(covered, res.latestLedger));
          }
          health = { ...health, latestLedger: Math.max(health.latestLedger, res.latestLedger), oldestLedger: res.oldestLedger ?? health.oldestLedger };
          cursor = res.cursor;
          await save(false);
          if (res.events.length < RPC_PAGE && through >= res.latestLedger) break;
        }
        if (through >= health.latestLedger) { stopped = "caught_up"; break; }
      }
      await save(false);
    }
  } catch (e) {
    stopped = "error";
    error = String(e?.message ?? e).slice(0, 300);
  }
  await save(true);
  const ready = through >= health.oldestLedger;
  const seconds = (now() - t0) / 1000;
  return {
    stopped, error, from, archivedThrough: through, advanced: through - from, lakeLedgers,
    lakeLedgersPerSecond: seconds > 0 ? Math.round(lakeLedgers / seconds) : null,
    inserted, rpcOldest: health.oldestLedger, rpcLatest: health.latestLedger,
    lagLedgers: health.latestLedger - through, ready, seconds,
  };
}
