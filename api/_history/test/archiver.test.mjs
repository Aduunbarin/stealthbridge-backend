import { CUTOFF_LEDGERS, HANDOFF_MARGIN } from "../protocol.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { eventId } from "../../../indexer/lake-rpc/lake.mjs";
import { RPC_MARGIN, createLakeSource, createRpcSource, cursorCoveredLedger, runArchive } from "../archiver.mjs";
import { authorized } from "../../history-archive.mjs";
import { healthOf } from "../../history-health.mjs";
import { contractsOf, deploymentKey } from "../config.mjs";
import { memoryStore } from "./memory-store.mjs";

const A = "CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI";
const USDC_POOL = "CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC";
const START = 1_000;
const ev = (contractId, ledger, i = 0) => ({ type: "contract", ledger, contractId, id: eventId(ledger, 1, 0, i), topic: [], value: "" });

/** A chain with events at some ledgers; the lake has every ledger up to `lakeTop` except `holes`. */
function chain({ events, oldest, latest, lakeTop = latest, holes = [] }) {
  const at = (l) => events.filter((e) => e.ledger === l);
  const lakeCalls = [];
  const rpcCalls = [];
  // Like createLakeSource: only the followed contracts' events.
  const lake = { async ledger(seq) { lakeCalls.push(seq); return seq > lakeTop || holes.includes(seq) ? null : at(seq).filter((e) => [A, USDC_POOL].includes(e.contractId)); } };
  const rpc = {
    async health() { return { oldestLedger: oldest, latestLedger: latest }; },
    // Stellar RPC: scans at most 10,000 ledgers, a short page's cursor is the end of the scanned range.
    async getEvents(p) {
      rpcCalls.push(p);
      const ids = p.filters.flatMap((f) => f.contractIds);
      const after = p.pagination.cursor ?? null;
      const from = after ? Number(BigInt(after.split("-")[0]) >> 32n) : p.startLedger;
      if (from < oldest) throw new Error(`startLedger must be within the ledger range: ${oldest} - ${latest}`);
      const end = Math.min(from + 9_999, latest);
      const page = events.filter((e) => ids.includes(e.contractId) && e.ledger >= from && e.ledger <= end && (!after || e.id > after)).sort((a, b) => (a.id < b.id ? -1 : 1));
      const limit = p.pagination.limit;
      if (page.length >= limit) return { events: page.slice(0, limit), cursor: page[limit - 1].id, latestLedger: latest, oldestLedger: oldest };
      const cursor = `${((BigInt(end) << 32n) | 0xffffffffn).toString().padStart(19, "0")}-4294967295`;
      return { events: page, cursor, latestLedger: latest, oldestLedger: oldest };
    },
  };
  return { lake, rpc, lakeCalls, rpcCalls };
}

const run = (c, store, extra = {}) => runArchive({ store, lake: c.lake, rpc: c.rpc, contractIds: [A, USDC_POOL], startLedger: START, parallel: 50, ...extra });

test("lake below the RPC window (plus margin), RPC above it, no gap, then ready", async () => {
  const oldest = 3_000;
  const latest = 25_000;
  const events = [ev(A, 1_000), ev(A, 1_500), ev(USDC_POOL, 3_000 + RPC_MARGIN - 1), ev(A, 3_000 + RPC_MARGIN), ev(A, 20_000), ev(USDC_POOL, 24_999), ev("COTHER", 2_000)];
  const c = chain({ events, oldest, latest });
  const store = memoryStore();
  const r = await run(c, store);
  assert.equal(r.stopped, "caught_up");
  assert.equal(r.archivedThrough, latest);
  assert.equal(r.ready, true);
  assert.equal(store.current.ready, true);
  assert.deepEqual([...store.byId.keys()].sort(), events.filter((e) => e.contractId !== "COTHER").map((e) => e.id).sort());
  // The lake read exactly START .. oldest + margin - 1, the RPC the rest.
  assert.equal(Math.min(...c.lakeCalls), START);
  assert.equal(Math.max(...c.lakeCalls), oldest + RPC_MARGIN - 1);
  assert.equal(c.rpcCalls[0].startLedger, oldest + RPC_MARGIN);
  assert.ok(c.rpcCalls[0].filters.every((f) => f.contractIds.length <= 5 && f.type === "contract" && f.topics[0][0] === "**"));
});

test("resumes from the checkpoint and is idempotent", async () => {
  const events = [ev(A, 1_010), ev(A, 1_900), ev(A, 4_000)];
  const c = chain({ events, oldest: 2_000, latest: 5_000 });
  const store = memoryStore();
  let t = 0;
  // A budget that stops after two lake batches.
  const first = await run(c, store, { budgetMs: 2, now: () => t++ });
  assert.equal(first.stopped, "budget");
  assert.ok(first.archivedThrough < 2_000 && first.archivedThrough >= START - 1);
  assert.equal(store.current.archivedThrough, first.archivedThrough);
  const before = c.lakeCalls.length;
  const second = await run(c, store);
  assert.equal(second.from, first.archivedThrough);
  assert.equal(Math.min(...c.lakeCalls.slice(before)), first.archivedThrough + 1);
  assert.equal(second.archivedThrough, 5_000);
  // Running again inserts nothing new.
  const third = await run(c, store);
  assert.equal(third.inserted, 0);
  assert.equal(store.byId.size, 3);
});

test("a ledger missing from the lake stops the run before it: no gap, not ready", async () => {
  const c = chain({ events: [ev(A, 1_200)], oldest: 3_000, latest: 5_000, holes: [1_234] });
  const store = memoryStore();
  const r = await run(c, store);
  assert.equal(r.stopped, "gap");
  assert.match(r.error, /1234/);
  assert.equal(r.archivedThrough, 1_233);
  assert.equal(store.current.archivedThrough, 1_233);
  assert.equal(store.current.ready, false);
});

test("an error mid-run keeps the last good checkpoint", async () => {
  const c = chain({ events: [], oldest: 3_000, latest: 5_000 });
  const lake = { async ledger(seq) { if (seq >= 1_100) throw new Error("lake ledger 1100: HTTP 403"); return []; } };
  const store = memoryStore();
  const r = await runArchive({ store, lake, rpc: c.rpc, contractIds: [A], startLedger: START, parallel: 50 });
  assert.equal(r.stopped, "error");
  assert.equal(store.current.archivedThrough, 1_099);
});

test("full RPC pages continue by cursor and only checkpoint behind the last event's ledger", async () => {
  const events = Array.from({ length: 10_050 }, (_, i) => ev(A, 4_000 + Math.floor(i / 100), i % 100));
  const c = chain({ events, oldest: 1_000 - RPC_MARGIN, latest: 4_500 });
  const store = memoryStore();
  const r = await run(c, store);
  assert.equal(r.archivedThrough, 4_500);
  assert.equal(store.byId.size, 10_050);
  assert.ok(c.rpcCalls.some((p) => p.pagination.cursor && p.pagination.cursor.endsWith("-0000000099")));
});

test("RPC end-of-range cursors cover their ledger; event cursors only the one before", () => {
  assert.equal(cursorCoveredLedger("0026290353812275199-4294967295"), 6_121_199);
  assert.equal(cursorCoveredLedger(eventId(6_092_073, 3, 0, 1)), 6_092_072);
  assert.equal(cursorCoveredLedger("nope"), null);
});

test("lake source decodes the followed contracts' events and skips ledgers that never mention them", async () => {
  const ledger = readFileSync(new URL("../../../indexer/lake-rpc/test/fixtures/6092073.xdr.zst", import.meta.url));
  const expected = JSON.parse(readFileSync(new URL("../../../indexer/lake-rpc/test/fixtures/6092073.rpc-events.json", import.meta.url), "utf8"));
  const fetchImpl = async (url) => (url.endsWith(".config.json") ? Response.json({ batchesPerPartition: 64000 }) : new Response(ledger));
  const pool = createLakeSource({ baseUrl: "https://lake", contractIds: [USDC_POOL], fetchImpl });
  assert.deepEqual(await pool.ledger(6_092_073), expected.filter((e) => e.contractId === USDC_POOL));
  const other = createLakeSource({ baseUrl: "https://lake", contractIds: [A], fetchImpl });
  assert.deepEqual(await other.ledger(6_092_073), []);
  const missing = createLakeSource({ baseUrl: "https://lake", contractIds: [A], fetchImpl: async (url) => (url.endsWith(".config.json") ? Response.json({ batchesPerPartition: 64000 }) : new Response("", { status: 404 })) });
  assert.equal(await missing.ledger(1), null);
});

test("archive endpoint auth: bearer secret only, constant length compare", () => {
  const secret = "a".repeat(64);
  assert.equal(authorized(`Bearer ${secret}`, secret), true);
  assert.equal(authorized(`Bearer ${secret}x`, secret), false);
  assert.equal(authorized(null, secret), false);
  assert.equal(authorized("Bearer ", ""), false);
  assert.equal(authorized("Bearer short", "short"), false);
});

test("health reports readiness, tip, RPC oldest and lag", async () => {
  const now = 1_800_000_000_000;
  const store = memoryStore({ state: { startLedger: 1, archivedThrough: 6_231_000, ready: true, rpcOldest: 6_110_000, rpcLatest: 6_231_000, updatedAt: now } });
  const h = await healthOf({ store, rpc: { health: async () => ({ oldestLedger: 6_110_040, latestLedger: 6_231_200 }) }, now: () => now });
  assert.deepEqual(h, { ready: true, archivedTip: 6_231_000, rpcOldest: 6_110_040, lagLedgers: 200 });
  const empty = await healthOf({ store: { state: async () => { throw new Error("no table"); } }, rpc: { health: async () => { throw new Error("down"); } } });
  assert.deepEqual(empty, { ready: false, archivedTip: null, rpcOldest: null, lagLedgers: null });
});

test("manifest: pools, ASP membership and registry; start at the earliest enabled pool (upstream min_deployment_ledger)", () => {
  const m = { network: "testnet", asp_membership: "M", public_key_registry: "R", added_asp_memberships: [], pools: [
    { poolContractId: "P2", deploymentLedger: 20, enabled: true }, { poolContractId: "P1", deploymentLedger: 10, enabled: true }, { poolContractId: "OFF", deploymentLedger: 1, enabled: false }] };
  const c = contractsOf(m);
  assert.deepEqual(c, { contractIds: ["P2", "P1", "M", "R"], startLedger: 10 });
  assert.notEqual(deploymentKey("testnet", c), deploymentKey("testnet", { ...c, contractIds: [...c.contractIds, "X"] }));
});

test("the archiver's RPC source fails over, sticks, and never uses another network", async () => {
  const PASS = "Test SDF Network ; September 2015";
  const served = [];
  const fetchImpl = async (url, init) => {
    const { method } = JSON.parse(init.body);
    if (url === "https://down") throw new TypeError("fetch failed");
    if (method === "getNetwork") return Response.json({ jsonrpc: "2.0", id: 1, result: { passphrase: url === "https://other" ? "Public Global Stellar Network ; September 2015" : PASS } });
    served.push(url);
    if (url === "https://busy") return new Response("busy", { status: 503 });
    return Response.json({ jsonrpc: "2.0", id: 1, result: { oldestLedger: 10, latestLedger: 20 } });
  };
  const rpc = createRpcSource({ urls: ["https://down", "https://other", "https://busy", "https://good"], fetchImpl, tries: 1 });
  assert.deepEqual(await rpc.health(), { oldestLedger: 10, latestLedger: 20 });
  await rpc.health();
  assert.deepEqual(served, ["https://busy", "https://good", "https://good"]);
  // A JSON-RPC error is an answer, not a reason to fail over.
  const erroring = createRpcSource({ urls: ["https://a", "https://b"], tries: 1, fetchImpl: async (url, init) => JSON.parse(init.body).method === "getNetwork" ? Response.json({ result: { passphrase: PASS } }) : Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32602, message: "bad" } }) });
  await assert.rejects(erroring.health(), /-32602/);
});

test("health checks actual RPC retention without weakening the age margin", async () => {
  const now = 1_800_000_000_000;
  const tip = 6_231_000;
  const state = { archivedThrough: tip, ready: true, rpcOldest: tip - 120_000, rpcLatest: tip, updatedAt: now };
  const store = memoryStore({ state });
  const read = (oldestLedger, latestLedger = tip, elapsed = 0) => healthOf({
    store, rpc: { health: async () => ({ oldestLedger, latestLedger }) }, now: () => now + elapsed,
  });
  const boundary = tip - CUTOFF_LEDGERS - HANDOFF_MARGIN;
  assert.equal((await read(boundary)).ready, true);
  assert.equal((await read(boundary + 1)).ready, false);
  assert.equal((await read(state.rpcOldest, tip, 48 * 3_600_000)).ready, false);
  assert.equal((await read(state.rpcOldest, tip - 1)).lagLedgers, null);
  assert.deepEqual(await read(tip + 1), { ready: true, archivedTip: tip, rpcOldest: state.rpcOldest, lagLedgers: 0 });
  assert.equal((await read("bad")).rpcOldest, state.rpcOldest);
});
