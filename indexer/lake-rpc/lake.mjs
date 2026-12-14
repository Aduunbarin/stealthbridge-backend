// Contract events from the public Stellar ledger data lake (Galexie format,
// AWS Open Data `aws-public-blockchain/v1.1/stellar/ledgers/<network>`), in
// exactly the shape Stellar RPC's getEvents returns. Public chain data only.
import { zstdDecompressSync } from "node:zlib";
import { StrKey, xdr } from "@stellar/stellar-sdk";

/** Galexie object key for one ledger (ledgersPerBatch 1, batchesPerPartition from the lake's .config.json). */
export function ledgerKey(seq, batchesPerPartition = 64000) {
  const hex = (n) => (0xffffffff - n).toString(16).toUpperCase().padStart(8, "0");
  const start = Math.floor(seq / batchesPerPartition) * batchesPerPartition;
  const end = start + batchesPerPartition - 1;
  return `${hex(start)}--${start}-${end}/${hex(seq)}--${seq}.xdr.zst`;
}

/** Stellar RPC event id: 19-digit TOID (ledger<<32 | tx<<12 | op), dash, 10-digit event index. */
export function eventId(ledger, tx, op, event) {
  const toid = (BigInt(ledger) << 32n) | (BigInt(tx) << 12n) | BigInt(op);
  return `${toid.toString().padStart(19, "0")}-${String(event).padStart(10, "0")}`;
}

/** Parses an RPC event id back into its parts (for cursors). */
export function parseEventId(id) {
  const m = /^(\d{19})-(\d{10})$/.exec(id ?? "");
  if (!m) return null;
  const toid = BigInt(m[1]);
  return { ledger: Number(toid >> 32n), tx: Number((toid >> 12n) & 0xfffffn), op: Number(toid & 0xfffn), event: Number(m[2]) };
}

/**
 * Operation-level contract events of one ledger, in apply order, as RPC would
 * index them (transaction index is 1-based apply order; fee and other
 * transaction-level events are not contract events of the requested contracts).
 */
/** Ledger close time (unix seconds, as a string like RPC's *CloseTime fields). */
export function ledgerCloseTime(compressed) {
  const batch = xdr.LedgerCloseMetaBatch.fromXDR(zstdDecompressSync(compressed));
  const lcm = batch.ledgerCloseMetas[0];
  const ct = (lcm.v2 ?? lcm.v1).ledgerHeader.header.scpValue.closeTime;
  return String(BigInt(String(ct?.value ?? ct)));
}

export function decodeLedgerEvents(seq, compressed, contractIds) {
  const batch = xdr.LedgerCloseMetaBatch.fromXDR(zstdDecompressSync(compressed));
  const wanted = contractIds ? new Set(contractIds) : null;
  const out = [];
  for (const lcm of batch.ledgerCloseMetas) {
    const v = lcm.v2 ?? lcm.v1;
    if (!v) throw new Error(`ledger ${seq}: unsupported LedgerCloseMeta ${lcm.type}`);
    const ct = v.ledgerHeader.header.scpValue.closeTime;
    const ledgerClosedAt = new Date(Number(BigInt(String(ct?.value ?? ct))) * 1000).toISOString().replace(".000Z", "Z");
    v.txProcessing.forEach((tp, i) => {
      const meta = tp.txApplyProcessing.v4;
      if (!meta) return; // events before protocol 23 live elsewhere; this network era is all v4
      const txHash = tp.result.transactionHash.toXDR("hex");
      meta.operations.forEach((op, opIndex) => {
        op.events.forEach((ev, evIndex) => {
          if (ev.type.name !== "contract" || !ev.contractId) return;
          const contractId = StrKey.encodeContract(Buffer.from(ev.contractId.toXDR("hex"), "hex"));
          if (wanted && !wanted.has(contractId)) return;
          const body = ev.body.v0;
          out.push({
            type: "contract", ledger: seq, ledgerClosedAt, contractId,
            id: eventId(seq, i + 1, opIndex, evIndex), operationIndex: opIndex, transactionIndex: i + 1,
            txHash, topic: body.topics.map((t) => t.toXDR("base64")), value: body.data.toXDR("base64"),
          });
        });
      });
    });
  }
  return out;
}

/** fetch with retries for network errors and 5xx/429 (1 s, 2 s, 4 s). */
export async function fetchRetry(fetchImpl, url, init, tries = 4) {
  for (let i = 0; ; i++) {
    try {
      const r = await fetchImpl(url, init);
      if ((r.status >= 500 || r.status === 429) && i < tries - 1) throw new Error(`HTTP ${r.status}`);
      return r;
    } catch (e) {
      if (i >= tries - 1) throw e;
      await new Promise((ok) => setTimeout(ok, 1000 * 2 ** i));
    }
  }
}

export const TESTNET_PASSPHRASE = "Test SDF Network ; September 2015";
const MAX_RPC_ENDPOINTS = 5;

/** An RPC URL setting: one URL or a comma-separated list in order of preference (https, or http on loopback). */
export function parseRpcUrls(value, fallback) {
  const urls = String(value ?? "").split(",").map((u) => u.trim()).filter(Boolean);
  if (!urls.length) return [fallback];
  if (urls.length > MAX_RPC_ENDPOINTS) throw new Error(`at most ${MAX_RPC_ENDPOINTS} RPC URLs`);
  for (const u of urls) {
    const url = new URL(u);
    const loopback = url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname);
    if ((url.protocol !== "https:" && !loopback) || url.username || url.password) throw new Error("RPC URLs must be https with no credentials");
  }
  return [...new Set(urls)];
}

/**
 * Stellar RPC over one or more endpoints. A call goes to the endpoint that last
 * answered, then the others in order, on a network error, 5xx or 429; any
 * other answer (including a JSON-RPC error) is final. With several endpoints
 * each is asked for its network passphrase before first use, and one on
 * another network is never used. Returns the fetch Response.
 */
export function createRpcPool({ urls, expectedPassphrase = TESTNET_PASSPHRASE, fetchImpl = fetch, timeoutMs = 30_000, tries } = {}) {
  const retries = tries ?? (urls.length > 1 ? 2 : 4);
  const state = urls.map(() => "unchecked"); // unchecked | ok | wrong-network
  let active = 0;
  const init = (body) => ({ method: "POST", headers: { "content-type": "application/json" }, body, ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}) });
  const transient = (r) => r.status >= 500 || r.status === 429;
  async function post(body) {
    let last = null;
    for (let off = 0; off < urls.length; off++) {
      const i = (active + off) % urls.length;
      if (urls.length > 1) {
        if (state[i] === "wrong-network") continue;
        if (state[i] === "unchecked") {
          try {
            const r = await fetchRetry(fetchImpl, urls[i], init(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getNetwork" })), retries);
            if (transient(r)) continue;
            const passphrase = (await r.json())?.result?.passphrase;
            state[i] = passphrase === expectedPassphrase ? "ok" : "wrong-network";
            if (state[i] === "wrong-network") continue;
          } catch { continue; }
        }
      }
      try {
        const r = await fetchRetry(fetchImpl, urls[i], init(body), retries);
        if (transient(r)) { last = r; continue; }
        active = i;
        return r;
      } catch { /* try the next endpoint */ }
    }
    if (last) return last;
    throw new Error("no Stellar RPC endpoint answered");
  }
  return { post, active: () => urls[active] };
}

/** Reads ledgers from a data lake over HTTPS, with a small in-memory cache. */
export class Lake {
  constructor({ baseUrl, fetchImpl = fetch, cacheSize = 4096 }) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.fetch = fetchImpl;
    this.cache = new Map();
    this.cacheSize = cacheSize;
    this.config = null;
  }
  async init() {
    const r = await fetchRetry(this.fetch, `${this.baseUrl}/.config.json`);
    if (!r.ok) throw new Error(`lake config: HTTP ${r.status}`);
    this.config = await r.json();
    if (this.config.compression !== "zstd" || this.config.ledgersPerBatch !== 1) throw new Error("lake: only zstd, one ledger per file");
    return this.config;
  }
  /** Close time of one ledger (unix seconds string), or null if the lake does not have it. */
  async closeTime(seq) {
    const r = await fetchRetry(this.fetch, `${this.baseUrl}/${ledgerKey(seq, this.config.batchesPerPartition)}`);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`lake ledger ${seq}: HTTP ${r.status}`);
    return ledgerCloseTime(Buffer.from(await r.arrayBuffer()));
  }
  async events(seq, contractIds) {
    let all = this.cache.get(seq);
    if (!all) {
      const r = await fetchRetry(this.fetch, `${this.baseUrl}/${ledgerKey(seq, this.config.batchesPerPartition)}`);
      if (r.status === 404) return null; // not in the lake (yet)
      if (!r.ok) throw new Error(`lake ledger ${seq}: HTTP ${r.status}`);
      all = decodeLedgerEvents(seq, Buffer.from(await r.arrayBuffer()));
      this.cache.set(seq, all);
      if (this.cache.size > this.cacheSize) this.cache.delete(this.cache.keys().next().value);
    }
    return contractIds ? all.filter((e) => contractIds.includes(e.contractId)) : all;
  }
}
