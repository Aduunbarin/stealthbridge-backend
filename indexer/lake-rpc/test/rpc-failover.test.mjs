import assert from "node:assert/strict";
import test from "node:test";
import { TESTNET_PASSPHRASE, createRpcPool, parseRpcUrls } from "../lake.mjs";
import { createLakeRpc } from "../server.mjs";

const MAINNET = "Public Global Stellar Network ; September 2015";

/** Fake endpoints by URL: `behaviour` is a status, "down" (network error) or a function. */
function network(endpoints) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, method: body.method });
    const e = endpoints[url];
    if (e.down) throw new TypeError("fetch failed");
    if (body.method === "getNetwork") return Response.json({ jsonrpc: "2.0", id: 1, result: { passphrase: e.passphrase ?? TESTNET_PASSPHRASE } });
    if (e.status && e.status !== 200) return new Response("nope", { status: e.status });
    return Response.json({ jsonrpc: "2.0", id: 1, result: { from: url } });
  };
  const served = (url) => calls.filter((c) => c.url === url && c.method !== "getNetwork").length;
  return { fetchImpl, calls, served };
}
const ask = async (pool) => (await (await pool.post(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getLatestLedger" }))).json()).result.from;

test("a 5xx, a 429 or a network error moves to the next endpoint, which then stays active", async () => {
  for (const broken of [{ status: 503 }, { status: 429 }, { status: 500 }, { down: true }]) {
    const n = network({ "https://a": broken, "https://b": {} });
    const pool = createRpcPool({ urls: ["https://a", "https://b"], fetchImpl: n.fetchImpl, tries: 1 });
    assert.equal(await ask(pool), "https://b", JSON.stringify(broken));
    const aBefore = n.served("https://a");
    assert.equal(await ask(pool), "https://b");
    assert.equal(await ask(pool), "https://b");
    assert.equal(n.served("https://a"), aBefore, "the broken primary was asked again");
    assert.equal(pool.active(), "https://b");
  }
});

test("a definite answer (4xx) is returned, not retried elsewhere", async () => {
  const n = network({ "https://a": { status: 400 }, "https://b": {} });
  const pool = createRpcPool({ urls: ["https://a", "https://b"], fetchImpl: n.fetchImpl, tries: 1 });
  const r = await pool.post("{}");
  assert.equal(r.status, 400);
  assert.equal(n.served("https://b"), 0);
});

test("an endpoint on another network is never used", async () => {
  const n = network({ "https://a": { passphrase: MAINNET }, "https://b": {} });
  const pool = createRpcPool({ urls: ["https://a", "https://b"], fetchImpl: n.fetchImpl, tries: 1 });
  for (let i = 0; i < 3; i++) assert.equal(await ask(pool), "https://b");
  assert.equal(n.served("https://a"), 0);
  // Every endpoint on another network: nothing is used.
  const m = network({ "https://a": { passphrase: MAINNET }, "https://b": { passphrase: "Another" } });
  await assert.rejects(createRpcPool({ urls: ["https://a", "https://b"], fetchImpl: m.fetchImpl, tries: 1 }).post("{}"));
  assert.equal(m.calls.filter((c) => c.method !== "getNetwork").length, 0);
});

test("a single URL is called directly, without the network check", async () => {
  const n = network({ "https://a": { passphrase: MAINNET } });
  const pool = createRpcPool({ urls: ["https://a"], fetchImpl: n.fetchImpl, tries: 1 });
  assert.equal(await ask(pool), "https://a");
  assert.deepEqual(n.calls.map((c) => c.method), ["getLatestLedger"]);
});

test("when every endpoint is down the call fails; a final 5xx is returned as the answer", async () => {
  const down = network({ "https://a": { down: true }, "https://b": { down: true } });
  await assert.rejects(createRpcPool({ urls: ["https://a", "https://b"], fetchImpl: down.fetchImpl, tries: 1 }).post("{}"));
  const busy = network({ "https://a": { status: 503 }, "https://b": { status: 429 } });
  assert.equal((await createRpcPool({ urls: ["https://a", "https://b"], fetchImpl: busy.fetchImpl, tries: 1 }).post("{}")).status, 429);
});

test("RPC URL lists parse in order and refuse unsafe URLs", () => {
  assert.deepEqual(parseRpcUrls(" https://a.example/rpc , https://b.example/v1/KEY,https://a.example/rpc ", "x"), ["https://a.example/rpc", "https://b.example/v1/KEY"]);
  assert.deepEqual(parseRpcUrls(undefined, "https://fallback"), ["https://fallback"]);
  assert.deepEqual(parseRpcUrls("http://127.0.0.1:8000/rpc", "x"), ["http://127.0.0.1:8000/rpc"]);
  for (const bad of ["http://a.example", "https://u:p@a.example", "not a url", "https://1,https://2,https://3,https://4,https://5,https://6"]) {
    assert.throws(() => parseRpcUrls(bad, "x"), undefined, bad);
  }
});

test("lake-rpc fails over between its upstream RPCs and never uses another network", async () => {
  const n = network({ "https://a": { passphrase: MAINNET }, "https://b": { status: 503 }, "https://c": {} });
  const lake = { closeTime: async () => "1" };
  const app = createLakeRpc({ lake, rpcUrls: ["https://a", "https://b", "https://c"], floor: 6000000, fetchImpl: n.fetchImpl, tries: 1 });
  const r = await app.handle({ jsonrpc: "2.0", id: 7, method: "getLatestLedger" });
  assert.deepEqual(r.result, { from: "https://c" });
  assert.equal(n.served("https://a"), 0);
});
