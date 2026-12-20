import assert from "node:assert/strict";
import test from "node:test";
import { eventId } from "../../../indexer/lake-rpc/lake.mjs";
import { CUTOFF_LEDGERS, createHistoryRpc, serveHttp, servable } from "../protocol.mjs";
import { memoryStore } from "./memory-store.mjs";

const A = "CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI";
const B = "CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC";
const UNKNOWN = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const START = 6_008_353;
const TIP = 6_232_000;
const CUTOFF = TIP - CUTOFF_LEDGERS;
const NOW = 1_800_000_000_000;

const ev = (contractId, ledger, tx = 1, i = 0) => ({
  type: "contract", ledger, ledgerClosedAt: "2026-12-01T00:00:00Z", contractId,
  id: eventId(ledger, tx, 0, i), operationIndex: 0, transactionIndex: tx, txHash: "ab".repeat(32), topic: ["AAAADwAAAAR0ZXN0"], value: "AAAAAQ==",
});
const EVENTS = [ev(A, START + 10), ev(B, START + 10, 2), ev(A, START + 500, 1, 0), ev(A, START + 500, 1, 1), ev(B, CUTOFF - 1), ev(A, CUTOFF + 5)];
const READY = { startLedger: START, archivedThrough: TIP, ready: true, rpcOldest: TIP - 120_960, rpcLatest: TIP, updatedAt: NOW };

function setup({ state = READY, events = EVENTS } = {}) {
  const store = memoryStore({ events, state });
  return createHistoryRpc({ store, contractIds: [A, B, "CC26UWXBC4R4BY6ZYVR4AEMO7B3GFFNACTP4INEFBYY6VBLHC6C5Z2IB"], startLedger: START, now: () => NOW,
    latestLedger: async () => ({ id: "x", protocolVersion: 25, sequence: TIP + 3 }) });
}
const filters = (ids = [A, B]) => [{ type: "contract", topics: [["**"]], contractIds: ids }];
const call = (rpc, params, method = "getEvents") => rpc.handle({ jsonrpc: "2.0", id: 9, method, params });

test("startLedger page: events before the cutoff in chain order, cursor = last id", async () => {
  const r = await call(setup(), { filters: filters(), pagination: { limit: 3 }, startLedger: START });
  assert.equal(r.id, 9);
  assert.deepEqual(r.result.events.map((e) => e.id), EVENTS.slice(0, 3).map((e) => e.id));
  assert.equal(r.result.cursor, EVENTS[2].id);
  assert.equal(r.result.latestLedger, TIP);
  assert.equal(r.result.oldestLedger, START);
  assert.equal(r.result.latestLedgerCloseTime, "");
});

test("cursor pagination walks to the cutoff, then hands off with fromLedger", async () => {
  const rpc = setup();
  let r = await call(rpc, { filters: filters(), pagination: { limit: 2 }, startLedger: START });
  const seen = [...r.result.events];
  for (;;) {
    r = await call(rpc, { filters: filters(), pagination: { limit: 2, cursor: r.result.cursor } });
    if (r.error) break;
    seen.push(...r.result.events);
  }
  assert.deepEqual(seen.map((e) => e.id), EVENTS.slice(0, 5).map((e) => e.id)); // never the event past the cutoff
  assert.deepEqual(r.error, { code: -32002, message: "Continue syncing on your RPC endpoint", data: { reason: "retention_threshold", fromLedger: CUTOFF } });
});

test("startLedger at or past the cutoff hands off at once", async () => {
  const r = await call(setup(), { filters: filters(), pagination: {}, startLedger: CUTOFF });
  assert.equal(r.error.code, -32002);
  assert.equal(r.error.data.fromLedger, CUTOFF);
});

test("a cursor whose ledger is at the cutoff hands off", async () => {
  const r = await call(setup(), { filters: filters(), pagination: { cursor: EVENTS[5].id } });
  assert.equal(r.error.code, -32002);
});

test("empty startLedger page returns the genesis cursor; the genesis cursor then hands off", async () => {
  const rpc = setup();
  const r = await call(rpc, { filters: filters([A]), pagination: {}, startLedger: START + 501 });
  assert.deepEqual(r.result.events, []);
  assert.equal(r.result.cursor, `bootnode:genesis:${START + 501}`);
  const next = await call(rpc, { filters: filters([A]), pagination: { cursor: r.result.cursor } });
  assert.equal(next.error.code, -32002);
  // A genesis cursor with events serves them from that ledger.
  const g = await call(rpc, { filters: filters([A]), pagination: { cursor: `bootnode:genesis:${START}` } });
  assert.deepEqual(g.result.events.map((e) => e.id), [EVENTS[0].id, EVENTS[2].id, EVENTS[3].id]);
});

test("a filter subset returns only the requested contracts", async () => {
  const r = await call(setup(), { filters: filters([B]), pagination: {}, startLedger: START });
  assert.deepEqual(r.result.events.map((e) => e.contractId), [B, B]);
});

test("page limit defaults to 1000 and is clamped to 1..10000", async () => {
  const many = Array.from({ length: 1_200 }, (_, i) => ev(A, START + 1 + i));
  const rpc = setup({ events: many });
  assert.equal((await call(rpc, { filters: filters([A]), pagination: {}, startLedger: START })).result.events.length, 1_000);
  assert.equal((await call(rpc, { filters: filters([A]), pagination: { limit: 0 }, startLedger: START })).result.events.length, 1);
  assert.equal((await call(rpc, { filters: filters([A]), pagination: { limit: 99_999 }, startLedger: START })).result.events.length, 1_200);
});

test("an unknown cursor is invalid params", async () => {
  const r = await call(setup(), { filters: filters(), pagination: { cursor: eventId(START + 7, 1, 0, 0) } });
  assert.deepEqual(r.error, { code: -32602, message: "invalid cursor" });
});

test("not ready: -32004 until the archive is marked ready, and when it goes stale", async () => {
  for (const state of [null, { ...READY, ready: false }, { ...READY, updatedAt: NOW - 2 * 86_400_000 }]) {
    const r = await call(setup({ state }), { filters: filters(), pagination: {}, startLedger: START });
    assert.equal(r.error.code, -32004, JSON.stringify(state));
  }
  // A store that fails (e.g. schema not applied) is also "not ready", never a 500.
  const broken = createHistoryRpc({ store: { state: async () => { throw new Error("relation does not exist"); } }, contractIds: [A], startLedger: START, latestLedger: async () => ({}) });
  assert.equal((await call(broken, { filters: filters([A]), pagination: {}, startLedger: START })).error.code, -32004);
});

test("servable: the handoff ledger must stay inside the RPC window", () => {
  assert.equal(servable(READY, NOW), true);
  assert.equal(servable(READY, NOW + 36 * 3_600_000), true);
  assert.equal(servable(READY, NOW + 47.5 * 3_600_000), false);
  assert.equal(servable({ ...READY, archivedThrough: READY.rpcOldest + 1000 }, NOW), false);
});

test("unknown contract next to known ones is -32004; only unknown ones is -32602", async () => {
  const rpc = setup();
  const mixed = await call(rpc, { filters: filters([A, UNKNOWN]), pagination: {}, startLedger: START });
  assert.equal(mixed.error.code, -32004);
  assert.match(mixed.error.message, new RegExp(UNKNOWN));
  assert.equal((await call(rpc, { filters: filters([UNKNOWN]), pagination: {}, startLedger: START })).error.code, -32602);
});

test("params validation mirrors upstream", async () => {
  const rpc = setup();
  const bad = [
    { filters: filters(), pagination: { cursor: EVENTS[0].id }, startLedger: START }, // both
    { filters: filters(), pagination: {} }, // neither
    { filters: filters(), pagination: {}, startLedger: START, endLedger: START + 10 },
    { filters: filters(), pagination: {}, startLedger: START, xdrFormat: "json" },
    { filters: [], pagination: {}, startLedger: START },
    { filters: [{ type: "contract", topics: [["transfer"]], contractIds: [A] }], pagination: {}, startLedger: START },
    { filters: [{ type: "system", topics: [["**"]], contractIds: [A] }], pagination: {}, startLedger: START },
    { filters: [{ type: "contract", topics: [["**"]], contractIds: [] }], pagination: {}, startLedger: START },
    { filters: [{ type: "contract", topics: [["**"]], contractIds: [A], extra: 1 }], pagination: {}, startLedger: START },
    { filters: [{ topics: [["**"]], contractIds: [A] }], pagination: {}, startLedger: START },
    { filters: filters(), pagination: { limit: -1 }, startLedger: START },
    { filters: filters(), pagination: { size: 3 }, startLedger: START },
    { filters: filters(), startLedger: START }, // pagination is required
    { filters: filters(), pagination: {}, startLedger: "6008353" },
    [1, 2],
  ];
  for (const params of bad) assert.equal((await call(rpc, params)).error.code, -32602, JSON.stringify(params));
});

test("other methods are not found; getLatestLedger is proxied", async () => {
  const rpc = setup();
  assert.equal((await call(rpc, {}, "sendTransaction")).error.code, -32601);
  assert.deepEqual((await call(rpc, {}, "getLatestLedger")).result, { id: "x", protocolVersion: 25, sequence: TIP + 3 });
  assert.equal((await rpc.handle("nope")).error.code, -32600);
});

test("HTTP: CORS preflight, POST JSON-RPC with no-store, parse errors, 405, 413", async () => {
  const rpc = setup();
  const pre = await serveHttp(new Request("https://h/v1/history", { method: "OPTIONS", headers: { origin: "https://stealthbridge.vercel.app", "access-control-request-method": "POST", "access-control-request-headers": "content-type" } }), rpc);
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get("access-control-allow-origin"), "*");
  assert.match(pre.headers.get("access-control-allow-headers"), /content-type/);
  assert.match(pre.headers.get("access-control-allow-methods"), /POST/);

  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getEvents", params: { filters: filters(), pagination: { limit: 1 }, startLedger: START } });
  const ok = await serveHttp(new Request("https://h/v1/history", { method: "POST", headers: { "content-type": "application/json" }, body }), rpc);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("cache-control"), "no-store");
  assert.equal(ok.headers.get("access-control-allow-origin"), "*");
  assert.equal((await ok.json()).result.events.length, 1);

  const parse = await serveHttp(new Request("https://h/v1/history", { method: "POST", body: "{" }), rpc);
  assert.equal((await parse.json()).error.code, -32700);
  assert.equal((await serveHttp(new Request("https://h/v1/history"), rpc)).status, 405);
  assert.equal((await serveHttp(new Request("https://h/v1/history", { method: "POST", body: "x".repeat(70_000) }), rpc)).status, 413);
});

test("HTTP limits bytes, including a split UTF-8 character at the exact limit", async () => {
  const rpc = { handle: async (input) => ({ length: input.length }) };
  const post = (body) => serveHttp(new Request("https://h/v1/history", { method: "POST", body, duplex: "half" }), rpc);
  const bytes = new TextEncoder().encode(JSON.stringify("é".repeat(32_767)));
  assert.equal(bytes.length, 65_536);
  const exact = await post(new ReadableStream({ start(c) {
    c.enqueue(bytes.subarray(0, 2));
    c.enqueue(bytes.subarray(2));
    c.close();
  } }));
  assert.deepEqual(await exact.json(), { length: 32_767 });
  const large = await post(JSON.stringify("é".repeat(32_768)));
  assert.equal(large.status, 413);
  assert.equal((await large.json()).error.code, -32600);
});

test("HTTP cancels excess chunks and handles an interrupted upload without dispatch", async () => {
  let cancelled = false;
  const rpc = { handle: () => assert.fail("unexpected dispatch") };
  const post = (source) => serveHttp(new Request("https://h/v1/history", {
    method: "POST", body: new ReadableStream(source), duplex: "half",
  }), rpc);
  const large = await post({
    start(c) { c.enqueue(new Uint8Array(65_536)); c.enqueue(Uint8Array.of(1)); },
    cancel() { cancelled = true; },
  });
  assert.equal(large.status, 413);
  assert.equal(cancelled, true);
  const broken = await post({ start(c) { c.error(new Error("connection lost")); } });
  assert.equal(broken.status, 400);
  assert.equal(broken.headers.get("cache-control"), "no-store");
  assert.deepEqual((await broken.json()).error, { code: -32600, message: "Incomplete request" });
});
