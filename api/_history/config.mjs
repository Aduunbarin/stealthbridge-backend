// What the history service archives: the pools, ASP membership and key
// registry of the app's deployment manifest (upstream's Testnet manifest plus
// the StealthBridge USDC pool), the same set the self-hosted bootnode follows.
import { createHash } from "node:crypto";
import manifest from "../../indexer/bootnode/deployments.testnet.json" with { type: "json" };

/** Upstream `ContractConfig::indexed_contracts` at 95f1e45: enabled pools, ASP membership (plus added ones), key registry. */
export function contractsOf(m) {
  const pools = m.pools.filter((p) => p.enabled);
  if (!pools.length) throw new Error("at least one pool should be enabled");
  const added = m.added_asp_memberships ?? [];
  const ids = [...pools.map((p) => p.poolContractId), m.asp_membership, ...added.map((t) => t.contract_id), m.public_key_registry];
  // Upstream `min_deployment_ledger`: the earliest deployment ledger among the
  // enabled pools and added allowlists; ASP membership and the registry
  // have none and are archived from it.
  const startLedger = Math.min(...pools.map((p) => p.deploymentLedger), ...added.map((t) => t.deployment_ledger));
  return { contractIds: [...new Set(ids)], startLedger };
}

/** Archive namespace: a changed contract set starts a fresh, complete archive. */
export function deploymentKey(network, { contractIds, startLedger }) {
  const hash = createHash("sha256").update([...contractIds].sort().join(",")).digest("hex").slice(0, 16);
  return `${network}:${startLedger}:${hash}`;
}

export const TESTNET = (() => {
  const c = contractsOf(manifest);
  return { ...c, key: deploymentKey(manifest.network, c), network: manifest.network };
})();

import { parseRpcUrls } from "../../indexer/lake-rpc/lake.mjs";

/** `STELLAR_RPC_URL` (shared with the Rust API): one URL or a comma-separated list, in order of preference. */
export const RPC_URLS = parseRpcUrls(process.env.STELLAR_RPC_URL, "https://soroban-testnet.stellar.org");
export const LAKE_URL = "https://aws-public-blockchain.s3.us-east-2.amazonaws.com/v1.1/stellar/ledgers/testnet/2025-12-18";
