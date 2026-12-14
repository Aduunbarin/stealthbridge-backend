# History service (Testnet): deploy guide

The private payment client rebuilds pool history on each device from Stellar RPC `getEvents`. Public RPC keeps about 7 days of events. Upstream's Testnet pools, association sets and key registry were deployed at ledger 6008353 and left the public RPC window on 2026-12-07, so a new device cannot catch up from RPC alone. The app then shows "the history service isn't available" (`HISTORY_UNAVAILABLE`) and sends nothing.

## Production: Vercel + Neon (owner decision D2)

The production history service runs inside this repo's Vercel project and its Neon database. No separate server.

| Route | Function | What it does |
| --- | --- | --- |
| `POST /v1/history` | `api/history.mjs` | The SPP bootnode JSON-RPC (`getEvents`, `getLatestLedger`) exactly as upstream's bootnode at `95f1e45` serves it: pages archived events up to 5 days before the archive tip, then answers `-32002` so the client continues on its RPC from `fromLedger`; `-32004` while not ready. Reads Neon only, no request logging, `Cache-Control: no-store`, CORS for the app. This is `NEXT_PUBLIC_STEALTHBRIDGE_BOOTNODE_URL=https://stealthbridge-backend.vercel.app/v1/history`. |
| `GET /v1/history/health` | `api/history-health.mjs` | `{ready, archivedTip, rpcOldest, lagLedgers}`. No addresses. |
| `GET/POST /v1/history/archive` | `api/history-archive.mjs` | One archive pass (`Authorization: Bearer $CRON_SECRET`, up to ~230 s): from the checkpoint, ledgers older than the RPC window (plus 1 h) from the public ledger data lake (`lake-rpc/lake.mjs`), newer ones from RPC `getEvents`. Idempotent and resumable; never advances past a ledger it has not fully stored. |

- **Schedule:** Vercel Cron calls the archive daily (Hobby allows no more); the `History archive` GitHub workflow calls it hourly and can be dispatched with `runs: N` to finish a backfill.
- **Contracts:** the enabled pools, ASP membership and key registry of `bootnode/deployments.testnet.json`, from the earliest pool's deployment ledger (upstream's `min_deployment_ledger`). A changed set gets a new archive namespace and refills from that ledger.
- **Tables:** `history_archive_events`, `history_archive_state` (migration `202612130001`). Everything in them is public chain data and reproducible from the chain.
- **Staleness guard:** if the archive falls more than ~47 h behind, `getEvents` answers `-32004` instead of handing off at a ledger the RPC may already have dropped.
- **Privacy:** the functions keep no logs of requests or client addresses. Vercel's platform sees client IPs, as any host would.
- **New pools:** update `bootnode/deployments.testnet.json` (and the app's manifest) and deploy; the next passes fill the new set.
- **Tests:** `npm ci && npm run test:history` (repo root).

### Verified (2026-12-13, Testnet)

- First backfill on Vercel (iad1): pass 1 read 81,984 lake ledgers in 230 s (356 ledgers/s); pass 2 read the remaining 21,869 lake ledgers and the RPC window in 62 s and reported `{"ready":true,"archivedTip":6232457,"rpcOldest":6111498,"lagLedgers":0}`. 126 events from ledger 6008353 (ASP membership: none, as expected). An hourly pass afterwards is a few RPC calls.
- A fresh browser profile on a local production build, with the bootnode URL on a local server running the same protocol code over a copy of the live archive's rows: synced 118 events, was handed off at `fromLedger` 6146057, passed the client's on-chain history check and shielded 1 USDC (`6a7701517050c66994f4e50b7a272842e84b32ca7f49a64f69eebb90c3183da2`); a second fresh profile (the recipient) listed its 6 received private payments. This machine cannot reach `*.vercel.app` directly, so the browser could not call the live route itself; its responses and CORS headers were checked through the Vercel fetch tool and from GitHub Actions.

## Adding a managed RPC provider

The public Testnet RPC is the only endpoint configured today. A managed provider adds a second one without code changes:

1. Create an account with the provider yourself and copy its Stellar Testnet RPC URL. Several providers serve Soroban RPC and Horizon on one endpoint; only the RPC path is used here. The URL often carries the API key in its path, which is allowed (no query string, no `user:pass@`, HTTPS only). Treat it as a secret.
2. In the backend's Vercel project set `STELLAR_RPC_URL` to a comma-separated list in order of preference, for example `https://soroban-testnet.stellar.org,<provider URL>`. At most 5 URLs. The Rust API and the history functions (`api/history*.mjs`) both read this variable. The Docker `lake-rpc` reads `RPC_URL` with the same list syntax.
3. Redeploy. Behaviour: each call goes to the endpoint that last answered, then the others in order, on a network error, 5xx or 429 only (a 4xx or a JSON-RPC error is an answer and is not retried elsewhere). It stays on the endpoint that answered. With more than one URL every endpoint is asked `getNetwork` before its first use, and one that is not on Testnet is never used, so a failover cannot cross networks. With one URL nothing changes.
4. Check `/ready`, `/v1/diagnostics/features` and `/v1/history/health` afterwards.

Preference order matters for cost: put the free endpoint first and the paid one second, or the other way round if the provider's reliability is the point.

## Self-hosting (fintechs, or another network)

The Docker setup below runs upstream's own bootnode instead. It stays the option for anyone who wants to run the history service themselves.

| Part | What it is | State |
| --- | --- | --- |
| `bootnode/` | Upstream's SPP bootnode, built from the pinned commit `95f1e45` (cli-v0.5.0; upstream publishes no image). It archives the contracts' events in Postgres and serves `getEvents` until the RPC window, then hands the client back to the RPC (`-32002`). Manifest `deployments.testnet.json` = upstream's Testnet manifest plus the StealthBridge USDC pool; the app's pools are a subset. | verified locally (binary from the pinned commit; image not yet built) |
| `lake-rpc/` | Read-only `getEvents` / `getLatestLedger` / `getNetwork` / `getHealth`. Ranges the public RPC still holds pass through; older ranges are decoded from the public Stellar ledger data lake (AWS Open Data, Galexie format) into identical events. It is the bootnode's upstream, so the archive can start at the deployment ledger even though the public RPC has dropped it. | tested; verified locally; image builds and serves |
| `docker-compose.yml` | Postgres (volume), lake-rpc, bootnode with its own HTTPS (ACME) on :443. `docker-compose.local.yml` runs it on `http://127.0.0.1:8080` for local tests. | not run (no Compose on the test machine; services were run one by one) |

Everything here is public chain data. No keys, notes or user data. The bootnode sees client IPs and request timing (upstream's trust notes: `docs/src/bootnode.md` at the pinned commit).

### Verified (2026-12-08, local, Testnet)

The bootnode built from `95f1e45`, with lake-rpc as its upstream and a throwaway Postgres, archived from ledger 6008353 to the tip and reported `/healthz` ok. The app built with `NEXT_PUBLIC_STEALTHBRIDGE_BOOTNODE_URL` pointing at it, in fresh browser profiles (real xBull and Varial extensions):

- xBull: private send `db1ad08d24270755eae31b631ef52b5f15a38c10785a6ff36be27c1b929b8e76`, withdraw `2a5023b206e67e648200cd29f62319757b50b75035066fcf2c5666888bf49feb` (both SUCCESS). The same steps failed the day before without a bootnode ("indexer: RPC request timed out").
- Varial: found the received payment.

The upstream ASP membership contract has no events after its deployment ledger (its instance storage last changed at 6008347), so an archive without ASP events is correct for this deployment.

### Go live (self-hosted)

1. Create the host (recommendation below) and point a DNS name at it, e.g. `history.stealthbridge.…`.
2. On the host, from this directory:

   ```bash
   export BOOTNODE_DOMAIN=history.example.org BOOTNODE_ACME_EMAIL=ops@example.org
   export POSTGRES_PASSWORD=$(openssl rand -hex 24)   # keep it in the host's secret store
   docker compose up -d --build
   ```

3. Wait for the archive. The first fill reads the lake from ledger 6008353 up to the RPC window (measured about 27 ledgers/s, so roughly 1 h per week of backlog), then follows the RPC. Check:

   ```bash
   curl https://history.example.org/healthz
   curl -s https://history.example.org -H 'content-type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"getLatestLedger"}'
   ```

   Until the archive is ready, `getEvents` answers `-32004` (not ready) and clients retry.
4. Set `NEXT_PUBLIC_STEALTHBRIDGE_BOOTNODE_URL=https://history.example.org` on the frontend's Vercel project (all environments) and redeploy. The RPC stays primary; the client reads the bootnode only for ledgers the RPC no longer holds.

### Operations

- **Health:** `GET /healthz` on the bootnode; lake-rpc has `GET /healthz` and a container `HEALTHCHECK`.
- **Persistence:** Postgres on a named volume. Losing it costs a re-fill from the lake, not data: everything is reproducible from the chain.
- **New pools or allowlists:** regenerate `bootnode/deployments.testnet.json` from the app's manifest (`withStealthBridgePools` over upstream's manifest) and restart; the bootnode fetches the new contracts from their deployment ledger through lake-rpc.
- **Upstream upgrade:** change `SPP_COMMIT` in `bootnode/Dockerfile` together with the privacy lock in `stealthbridge-contracts`.
- **Testnet reset:** the lake path names the network era (`testnet/2025-12-18`). After a reset, update `LAKE_URL`, `LAKE_FLOOR` and the manifest.

### Host comparison (prices checked 2026-12-07)

The bootnode needs a few hundred MB of RAM, a small Postgres (well under 5 GB for Testnet), and ideally inbound :443 to itself, because upstream's production mode does its own TLS (ACME) and its rate limiter keys on the client IP. Plain HTTP is allowed only in upstream's dev mode.

| | Small VPS (e.g. Hetzner CPX22, Scaleway, DigitalOcean) | Fly.io | Railway |
| --- | --- | --- | --- |
| Monthly cost | about €5–7 for 2 vCPU / 4 GB with disk included | about $8–12: machine for bootnode + lake-rpc ($2.19 per 256 MB shared CPU, extra RAM $6/GB), Postgres machine with a 10 GB volume ($0.15/GB), dedicated IPv4 $2 | $5 Hobby minimum plus usage, likely $5–10 |
| Fits upstream's TLS model | yes: compose as written, ACME on :443 | yes: a raw TCP service on 443 passes TLS through to the bootnode | no: public :443 goes through Railway's HTTP edge (TLS terminated there); the TCP proxy uses a Railway-assigned port. The bootnode would have to run in dev mode, and every client would share the edge's IP in the rate limiter |
| Persistence | local disk; add the provider's backups (~20% extra) | volumes are per-machine and not replicated; snapshots $0.08/GB | managed volume / Postgres plugin |
| Ops effort | most: OS updates, Docker, firewall, restarts by compose | medium: `fly.toml`s, two or three machines, volume snapshots | least, but fights the TLS model above |
| Caveat | Hetzner restricts new cloud servers for some new accounts (status notice since 2026-06-26); another provider works the same | pricing changed 2026-10-01 | Hobby plan: 2 custom domains per service |

**Recommendation for self-hosting: a small VPS running this compose file.** It matches how upstream ships the bootnode (Docker or systemd with its own ACME), costs the least, and its state is disposable (rebuildable from the lake), which takes the sting out of self-managed storage. Fly.io is the alternative if the owner prefers not to manage a server. Railway is not recommended for this service.

Sources: [Fly.io pricing](https://fly.io/docs/about/pricing/), [Fly.io 2026 pricing update](https://fly.io/pricing-update/), [Railway TCP proxy](https://docs.railway.com/networking/tcp-proxy), [Railway domains](https://docs.railway.com/networking/domains/working-with-domains), [Railway pricing](https://railway.com/pricing), [Hetzner 2026 price changes (Northflank)](https://northflank.com/blog/hetzner-cloud-server-price-increases).
