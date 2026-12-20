//! Fee-sponsored relay for OpenZeppelin smart accounts on Stellar.
//!
//! Wallets are instances of the canonical OpenZeppelin `stellar-accounts`
//! v0.8.0 account build (`c514d35e…`, uploaded on Testnet by the Stellar
//! smart-account-kit maintainers; hash verified on-chain 2026-11-26). Passkeys
//! are `External` signers checked by the shared WebAuthn verifier contract.
//!
//! The endpoint is wire-compatible with `stellar/smart-account-kit`'s
//! relayer-proxy `{func, auth}` mode, so the official kit can use StealthBridge
//! as its `relayerUrl` (through the session-authenticated BFF). It mirrors that
//! proxy's fail-closed checks and is stricter in two places: the WebAuthn
//! verifier must be the allowlisted one, and CAP-84 muxed contract addresses are
//! refused wherever a plain contract is required.
//!
//! Trust model: the relayer is only the transaction source and fee payer. It
//! adds no authorization; every auth entry is verified on-chain by the wallet's
//! own `__check_auth` (or, for deployment, by the deployer's signature). The
//! checks here bound what StealthBridge pays for: they are not ownership proofs.

use crate::{
    account_auth::authorize_account_request,
    relayer::{self, RelayError},
    server::AppState,
};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use stellar_xdr::{
    ContractDataDurability, ContractExecutable, ContractId, ContractIdPreimage, Hash, HostFunction,
    InvokeContractArgs, InvokeHostFunctionOp, LedgerEntryData, LedgerKey, LedgerKeyContractData,
    Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions, ReadXdr, ScAddress, ScVal,
    SequenceNumber, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
};

const DOMAIN: &str = "stealthbridge-oz-relay-v1";
pub const PATH: &str = "/v1/account/smart-accounts/oz/relay";
pub const MAX_AUTH_ENTRIES: usize = 8;
const MAX_FIELD_BYTES: usize = 48 * 1024;
/// Most the relay pays in resource fees for one sponsored call, in stroops
/// (1 XLM = 10,000,000). Regression: this was 1,000,000 (0.1 XLM, though meant
/// as 1 XLM), which refused every real passkey-account deployment (measured
/// 0.40 XLM, tx 8434c6a2…) and most passkey deposits (0.06–2.15 XLM,
/// txs 5827f358…, 72bc2dc8…, 8bb9db97…). The per-day budget still caps spend.
pub const MAX_RESOURCE_FEE: u64 = 10_000_000;
/// Pool `transact` calls (shielded deposits): first deposits create ledger
/// entries and have cost up to 2.15 XLM on Testnet.
pub const MAX_POOL_RESOURCE_FEE: u64 = 30_000_000;

/// The resource-fee ceiling for a planned call.
pub fn max_resource_fee(kind: &str) -> u64 {
    if kind == "pool" {
        MAX_POOL_RESOURCE_FEE
    } else {
        MAX_RESOURCE_FEE
    }
}

/// OpenZeppelin stellar-accounts v0.8.0 `multisig-account-example`, 48,273 bytes.
pub const ACCOUNT_WASM_V080: &str =
    "c514d35ea67eaea9bfc1fb3327854c0c06111bc1ddebd4fe217c504c1004b9e1";
/// The WebAuthn verifier every smart-account-kit passkey signer uses on Testnet.
pub const TESTNET_WEBAUTHN_VERIFIER: &str =
    "CC7EKIHQP3TN4CARQDND6CEOY2UXLWWC2X5GHTD5NLAT7BG5GPZIOM3F";
/// Shielded pools the relay may sponsor (canonical lock: stealthbridge-contracts
/// integrations/privacy-dependency-lock.v2.json; NethermindEth/stellar-private-payments
/// @25f64658, a Testnet research integration that is NO_GO for value). Each entry is
/// (pool, its token's Stellar Asset Contract, the pool WASM reproduced from source).
pub const TESTNET_POOLS: [(&str, &str, &str); 4] = [
    (
        "CCW3LL6DAYESXPLCI5XVHYAM2I6XOW7PUAZLXDH4UAVETQN332B5XIHL",
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        "830977a55b6e28ba8388fde5e4ffaa67dba6bbaca5e9d4cd94c2f644bb4c41fb",
    ),
    (
        "CAJAMQMMM5CMRY6OOHFAZSDN2UXX5ACXGF2VANERZLXWTUMCDICYW6TO",
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        "0b03494796e66c2df3e731a0bfa34c62194d91ef95e409f6d7ba694abe081165",
    ),
    (
        "CAP74XRK6XWUYL2BTVWHUBUPOB5UHXFDRNK6LAFP42RRC7EWYORFSFZH",
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        "0b03494796e66c2df3e731a0bfa34c62194d91ef95e409f6d7ba694abe081165",
    ),
    (
        "CBQNV6RSE42CUKGWYCPPWKALTKCQJFDJKGAFYCICZJ7DO6JMCUCZRYWX",
        "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ",
        "830977a55b6e28ba8388fde5e4ffaa67dba6bbaca5e9d4cd94c2f644bb4c41fb",
    ),
];

/// StealthBridge's personal passkey account profile (`personal-passkey-v1`,
/// stealthbridge-contracts deployments/testnet/personal-passkey-account.v1.json,
/// contracts 7cba6a8): OpenZeppelin stellar-accounts v0.8.0 with every rule
/// bound in the constructor. Account WASM (rebuilt from source in CI).
pub const PASSKEY_ACCOUNT_WASM: &str =
    "a1ee8e73f66539f0f4925f779d302872f4421e95f2836895b1373a97084aa40c";
/// The profile's WebAuthn verifier instance and its WASM.
pub const PASSKEY_VERIFIER: &str = "CCNIIIKIXH7N535W2NHCVGOY34LBROUTAW2H3CPSRRSJ7JDN6JSEM7Y6";
pub const PASSKEY_VERIFIER_WASM: &str =
    "f48793705a22abbf50a43e979b433af806be289ffef0a9e00374662d0809ed94";
/// The profile's spending-limit policy instance and its WASM.
pub const PASSKEY_POLICY: &str = "CBPEVGBQFW2FDHACDFJVIAHEYFVZII67DA6M7UUI2QDGG5A3DDB5MBR4";
pub const PASSKEY_POLICY_WASM: &str =
    "97499cca6c5df0f84210a9c8442e29ff504468fc925c65fa16c8ec5c8d00beaf";
/// Every locked pool runs this pool WASM (privacy lock v2, upstream 2026-12-01 deployment).
pub const PASSKEY_POOL_WASM: &str =
    "12f113fd0c65d9270b2b0d1f140228ceaa2534fa2f8da595336aa4db96848fa1";
/// The locked pools and their tokens, in constructor order (XLM, EURC, USDC).
pub const PASSKEY_POOLS: [(&str, &str); 3] = [
    (
        "CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI",
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
    ),
    (
        "CC3ON5MXB3BC6GIOUG55XKGZWOI6J7D62FROSO7ELUNPP6R2AQMJHLXZ",
        "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ",
    ),
    (
        "CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC",
        "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
    ),
];
/// Daily-limit window (ledgers) and the highest daily limit per token the
/// relay sponsors an account with (100 units at 7 decimals, the Testnet profile).
pub const PASSKEY_PERIOD_LEDGERS: u32 = 17_280;
pub const PASSKEY_MAX_DAILY_LIMIT: i128 = 1_000_000_000;

/// Wallet self-calls the reference proxy sponsors (account management + execute).
pub const WALLET_FUNCTIONS: [&str; 11] = [
    "execute",
    "upgrade",
    "add_policy",
    "remove_policy",
    "add_signer",
    "remove_signer",
    "add_context_rule",
    "remove_context_rule",
    "batch_add_signer",
    "update_context_rule_name",
    "update_context_rule_valid_until",
];

/// The kit's deterministic, publicly derivable deployer: it authorizes only the
/// contract-id preimage of a deployment and is never a fee source.
pub fn shared_deployer() -> [u8; 32] {
    let seed: [u8; 32] = Sha256::digest(b"openzeppelin-smart-account-kit").into();
    ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes()
}

// ----------------------------------------------------------------- policy

#[derive(Clone, Debug)]
pub struct Policy {
    pub account_wasm: Vec<[u8; 32]>,
    pub deploy_wasm: Vec<[u8; 32]>,
    pub deployers: Vec<[u8; 32]>,
    pub verifiers: Vec<[u8; 32]>,
    pub pools: Vec<PoolRule>,
    /// The personal passkey account profile, if sponsored.
    pub passkey: Option<PasskeyProfile>,
}

/// What a `personal-passkey-v1` account must be built with, and may do.
#[derive(Clone, Debug)]
pub struct PasskeyProfile {
    pub account_wasm: [u8; 32],
    pub verifier: [u8; 32],
    pub verifier_wasm: [u8; 32],
    pub policy: [u8; 32],
    pub policy_wasm: [u8; 32],
    /// The locked pools in constructor order; `wasm` is the pool WASM.
    pub pools: Vec<PoolRule>,
    pub period_ledgers: u32,
    pub max_daily_limit: i128,
}

impl PasskeyProfile {
    pub fn testnet() -> Self {
        let pool_wasm = hex32(PASSKEY_POOL_WASM).expect("pinned pool wasm");
        Self {
            account_wasm: hex32(PASSKEY_ACCOUNT_WASM).expect("pinned account wasm"),
            verifier: contract_bytes(PASSKEY_VERIFIER).expect("pinned verifier"),
            verifier_wasm: hex32(PASSKEY_VERIFIER_WASM).expect("pinned verifier wasm"),
            policy: contract_bytes(PASSKEY_POLICY).expect("pinned policy"),
            policy_wasm: hex32(PASSKEY_POLICY_WASM).expect("pinned policy wasm"),
            pools: PASSKEY_POOLS
                .iter()
                .map(|(pool, token)| PoolRule {
                    pool: contract_bytes(pool).expect("pinned pool"),
                    token: contract_bytes(token).expect("pinned token"),
                    wasm: pool_wasm,
                })
                .collect(),
            period_ledgers: PASSKEY_PERIOD_LEDGERS,
            max_daily_limit: PASSKEY_MAX_DAILY_LIMIT,
        }
    }
}

/// A shielded pool the relay may sponsor `transact` on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolRule {
    pub pool: [u8; 32],
    /// The pool's own token (Stellar Asset Contract): the only token a deposit may move.
    pub token: [u8; 32],
    /// The pool code the instance must run (read from the ledger before sponsoring).
    pub wasm: [u8; 32],
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

pub fn contract_bytes(c: &str) -> Option<[u8; 32]> {
    match stellar_strkey::Strkey::from_string(c).ok()? {
        stellar_strkey::Strkey::Contract(stellar_strkey::Contract(b)) => Some(b),
        _ => None,
    }
}

/// The Personal shielded-pool rail runs on Testnet with test assets (privacy
/// lock `release.testnet = enabled-test-assets`). NO_GO governs mainnet only
/// (workspace CLAUDE.md section 3); this relay refuses every network except
/// Testnet and an explicitly allowed local network, so it cannot sponsor a
/// mainnet pool call.
pub const fn personal_rail_enabled_on_testnet() -> bool {
    true
}

/// Whether a fee-sponsoring relayer key is configured and parses. The key is
/// never returned.
pub fn relayer_configured() -> bool {
    std::env::var("STEALTHBRIDGE_RELAYER_SECRET")
        .ok()
        .and_then(|s| relayer::relayer_key(&s))
        .is_some()
}

pub fn pinned_pools() -> Vec<PoolRule> {
    TESTNET_POOLS
        .iter()
        .map(|(pool, token, wasm)| PoolRule {
            pool: contract_bytes(pool).expect("pinned pool"),
            token: contract_bytes(token).expect("pinned pool token"),
            wasm: hex32(wasm).expect("pinned pool wasm"),
        })
        .collect()
}

impl Policy {
    pub fn testnet() -> Self {
        let wasm = vec![hex32(ACCOUNT_WASM_V080).expect("pinned hash")];
        Self {
            account_wasm: wasm.clone(),
            deploy_wasm: wasm,
            deployers: vec![shared_deployer()],
            verifiers: vec![contract_bytes(TESTNET_WEBAUTHN_VERIFIER).expect("pinned verifier")],
            // Testnet policy: only the locked pools, each with its pinned
            // token and code (privacy lock v2). The sender rule
            // (POOL_SENDER_LINKABLE, ADR-0008) still applies.
            pools: if personal_rail_enabled_on_testnet() {
                pinned_pools()
            } else {
                vec![]
            },
            passkey: personal_rail_enabled_on_testnet().then(PasskeyProfile::testnet),
        }
    }

    /// The policy for the network the RPC reports: Testnet (or an explicitly
    /// allowed local network) only. Mainnet gets nothing.
    pub fn for_network(passphrase: &str) -> Option<Self> {
        relayer::allowed_network(passphrase).then(Self::testnet)
    }
}

// ------------------------------------------------------------- validation

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// Malformed request (HTTP 400).
    Invalid(&'static str),
    /// Well-formed but not sponsorable (HTTP 403).
    Forbidden(&'static str),
}

/// What must still be confirmed on-chain before sponsoring.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub kind: &'static str,
    /// Contracts whose instance must run an allowlisted account WASM.
    pub wallets: Vec<[u8; 32]>,
    /// Contracts whose instance must be a Stellar Asset Contract.
    pub tokens: Vec<[u8; 32]>,
    /// Contracts whose instance must run exactly this WASM: (contract, wasm hash).
    pub code: Vec<([u8; 32], [u8; 32])>,
}

/// A plain contract address. CAP-84 muxed contracts and every other arm fail.
fn contract_of(a: &ScAddress) -> Option<[u8; 32]> {
    match a {
        ScAddress::Contract(ContractId(Hash(b))) => Some(*b),
        _ => None,
    }
}

fn account_or_contract(a: &ScAddress) -> Option<[u8; 32]> {
    match a {
        ScAddress::Contract(ContractId(Hash(b))) => Some(*b),
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(b)),
        )) => Some(*b),
        _ => None,
    }
}

/// V1 or V2 address credentials. Source-account and delegate credentials are refused.
fn credential_address(e: &SorobanAuthorizationEntry) -> Option<&ScAddress> {
    match &e.credentials {
        SorobanCredentials::Address(c) | SorobanCredentials::AddressV2(c) => Some(&c.address),
        _ => None,
    }
}

fn xdr_eq<T: WriteXdr>(a: &T, b: &T) -> bool {
    matches!((a.to_xdr(Limits::none()), b.to_xdr(Limits::none())), (Ok(x), Ok(y)) if x == y)
}

fn only_calls(inv: &SorobanAuthorizedInvocation, contract: [u8; 32]) -> bool {
    match &inv.function {
        SorobanAuthorizedFunction::ContractFn(c) => {
            contract_of(&c.contract_address) == Some(contract)
                && inv.sub_invocations.iter().all(|s| only_calls(s, contract))
        }
        _ => false,
    }
}

fn sym(v: &ScVal) -> Option<&str> {
    match v {
        ScVal::Symbol(s) => std::str::from_utf8(s.0.as_slice()).ok(),
        _ => None,
    }
}

/// The kit's one-passkey constructor: `(signers: Vec<Signer>, policies: Map<Address, Val>)`
/// with exactly one `External(verifier, 0x04‖X‖Y‖credential_id)` signer and
/// `salt = sha256(credential_id)`. Spam defense, not an ownership proof.
fn check_constructor(args: &[ScVal], salt: &[u8; 32], p: &Policy) -> Result<(), Reject> {
    let bad = Reject::Forbidden("DEPLOY_CONSTRUCTOR_INVALID");
    let [ScVal::Vec(Some(signers)), ScVal::Map(policies)] = args else {
        return Err(bad);
    };
    let [ScVal::Vec(Some(signer))] = signers.as_slice() else {
        return Err(Reject::Forbidden("DEPLOY_SIGNER_COUNT"));
    };
    let [tag, ScVal::Address(verifier), ScVal::Bytes(key)] = signer.as_slice() else {
        return Err(Reject::Forbidden("DEPLOY_SIGNER_NOT_EXTERNAL"));
    };
    if sym(tag) != Some("External") {
        return Err(Reject::Forbidden("DEPLOY_SIGNER_NOT_EXTERNAL"));
    }
    let verifier = contract_of(verifier).ok_or(Reject::Forbidden("DEPLOY_VERIFIER_INVALID"))?;
    if !p.verifiers.contains(&verifier) {
        return Err(Reject::Forbidden("DEPLOY_VERIFIER_NOT_ALLOWED"));
    }
    let key = key.0.as_slice();
    if key.len() <= 65 || key[0] != 0x04 {
        return Err(Reject::Forbidden("DEPLOY_KEY_INVALID"));
    }
    let derived: [u8; 32] = Sha256::digest(&key[65..]).into();
    if &derived != salt {
        return Err(Reject::Forbidden("DEPLOY_SALT_MISMATCH"));
    }
    for entry in policies.as_ref().map(|m| m.0.as_slice()).unwrap_or(&[]) {
        match &entry.key {
            ScVal::Address(a) if contract_of(a).is_some() => {}
            _ => return Err(Reject::Forbidden("DEPLOY_POLICY_INVALID")),
        }
    }
    Ok(())
}

/// Pure, network-free validation of a `{func, auth}` submission.
pub fn classify(
    func: &HostFunction,
    auth: &[SorobanAuthorizationEntry],
    p: &Policy,
) -> Result<Plan, Reject> {
    if auth.is_empty() || auth.len() > MAX_AUTH_ENTRIES {
        return Err(Reject::Invalid("AUTH_COUNT"));
    }
    match func {
        HostFunction::CreateContractV2(deploy)
            if p.passkey.as_ref().is_some_and(|pp| {
                matches!(&deploy.executable, ContractExecutable::Wasm(Hash(w)) if *w == pp.account_wasm)
            }) =>
        {
            classify_passkey_deploy(deploy, auth, p.passkey.as_ref().expect("checked"))
        }
        HostFunction::CreateContractV2(deploy) => {
            let [entry] = auth else {
                return Err(Reject::Forbidden("DEPLOY_AUTH_COUNT"));
            };
            let ContractExecutable::Wasm(Hash(wasm)) = &deploy.executable else {
                return Err(Reject::Forbidden("DEPLOY_EXECUTABLE"));
            };
            if !p.deploy_wasm.contains(wasm) {
                return Err(Reject::Forbidden("DEPLOY_WASM_NOT_ALLOWED"));
            }
            let ContractIdPreimage::Address(pre) = &deploy.contract_id_preimage else {
                return Err(Reject::Forbidden("DEPLOY_PREIMAGE"));
            };
            let deployer =
                account_or_contract(&pre.address).ok_or(Reject::Forbidden("DEPLOY_PREIMAGE"))?;
            if !p.deployers.contains(&deployer) {
                return Err(Reject::Forbidden("DEPLOYER_NOT_ALLOWED"));
            }
            check_constructor(deploy.constructor_args.as_slice(), &pre.salt.0, p)?;
            // V1 address credentials from the deployer, authorizing exactly this deployment.
            let SorobanCredentials::Address(c) = &entry.credentials else {
                return Err(Reject::Forbidden("DEPLOY_CREDENTIALS"));
            };
            let root = &entry.root_invocation;
            let same = matches!(&root.function,
                SorobanAuthorizedFunction::CreateContractV2HostFn(a) if xdr_eq(a, deploy));
            if account_or_contract(&c.address) != Some(deployer)
                || !root.sub_invocations.is_empty()
                || !same
            {
                return Err(Reject::Forbidden("DEPLOY_AUTH_MISMATCH"));
            }
            Ok(Plan {
                kind: "deploy",
                wallets: vec![],
                tokens: vec![],
                code: vec![],
            })
        }
        HostFunction::InvokeContract(call) if sym_fn(call) == Some("transact") => {
            match &p.passkey {
                Some(pp)
                    if contract_of(&call.contract_address)
                        .is_some_and(|c| pp.pools.iter().any(|r| r.pool == c)) =>
                {
                    classify_pool_transact(call, auth, &pp.pools, Some(pp.account_wasm))
                }
                _ => classify_pool_transact(call, auth, &p.pools, None),
            }
        }
        HostFunction::InvokeContract(call) if sym_fn(call) == Some("transfer") => {
            let [entry] = auth else {
                return Err(Reject::Forbidden("TRANSFER_AUTH_COUNT"));
            };
            let [ScVal::Address(from), _, _] = call.args.as_slice() else {
                return Err(Reject::Forbidden("TRANSFER_ARGS"));
            };
            let from = contract_of(from).ok_or(Reject::Forbidden("TRANSFER_FROM_NOT_CONTRACT"))?;
            let wallet = credential_address(entry).and_then(contract_of);
            let root = &entry.root_invocation;
            let same = matches!(&root.function,
                SorobanAuthorizedFunction::ContractFn(a) if xdr_eq(a, call));
            if wallet != Some(from) || !root.sub_invocations.is_empty() || !same {
                return Err(Reject::Forbidden("TRANSFER_AUTH_MISMATCH"));
            }
            let token = contract_of(&call.contract_address)
                .ok_or(Reject::Forbidden("TRANSFER_TOKEN_NOT_CONTRACT"))?;
            Ok(Plan {
                kind: "transfer",
                wallets: vec![from],
                tokens: vec![token],
                code: vec![],
            })
        }
        HostFunction::InvokeContract(call) => {
            let wallet = contract_of(&call.contract_address)
                .ok_or(Reject::Forbidden("WALLET_NOT_CONTRACT"))?;
            if !sym_fn(call).is_some_and(|f| WALLET_FUNCTIONS.contains(&f)) {
                return Err(Reject::Forbidden("WALLET_FUNCTION_NOT_ALLOWED"));
            }
            for entry in auth {
                if credential_address(entry).and_then(contract_of) != Some(wallet) {
                    return Err(Reject::Forbidden("WALLET_AUTH_MISMATCH"));
                }
                let root = &entry.root_invocation;
                let same = matches!(&root.function,
                    SorobanAuthorizedFunction::ContractFn(a) if xdr_eq(a, call));
                if !same || !only_calls(root, wallet) {
                    return Err(Reject::Forbidden("WALLET_AUTH_MISMATCH"));
                }
            }
            Ok(Plan {
                kind: "wallet",
                wallets: vec![wallet],
                tokens: vec![],
                code: vec![],
            })
        }
        _ => Err(Reject::Forbidden("HOST_FUNCTION_NOT_ALLOWED")),
    }
}

/// `ext_amount` (I256) from a pool `ExtData` value, if it fits an i128.
pub(crate) fn ext_amount_of(ext_data: &ScVal) -> Option<i128> {
    let ScVal::Map(Some(map)) = ext_data else {
        return None;
    };
    let entry = map.0.iter().find(|e| sym(&e.key) == Some("ext_amount"))?;
    let ScVal::I256(parts) = &entry.val else {
        return None;
    };
    let low = ((u128::from(parts.lo_hi)) << 64) | u128::from(parts.lo_lo);
    match (parts.hi_hi, parts.hi_lo) {
        (0, 0) if low <= i128::MAX as u128 => Some(low as i128),
        (-1, u64::MAX) if low > i128::MAX as u128 => Some(low as i128),
        _ => None,
    }
}

/// Shielded-pool `transact` from an OpenZeppelin wallet: exactly the tree the
/// pool demands (evidence: stealthbridge-contracts integrations/evidence/
/// oz-passkey-pool-authorization.v1.json). A deposit carries one nested
/// `transfer(wallet -> pool, ext_amount)` on the pool's own token; a shielded
/// transfer or withdrawal carries none. Proof validity is left to simulation.
///
/// `wallet_code`: the sender must run exactly this account WASM (the passkey
/// profile, whose pools are its own); otherwise any allowlisted account WASM.
fn classify_pool_transact(
    call: &InvokeContractArgs,
    auth: &[SorobanAuthorizationEntry],
    pools: &[PoolRule],
    wallet_code: Option<[u8; 32]>,
) -> Result<Plan, Reject> {
    if pools.is_empty() {
        return Err(Reject::Forbidden("PRIVACY_RAIL_UNAVAILABLE"));
    }
    let pool = contract_of(&call.contract_address).ok_or(Reject::Forbidden("POOL_NOT_ALLOWED"))?;
    let rule = pools
        .iter()
        .find(|r| r.pool == pool)
        .ok_or(Reject::Forbidden("POOL_NOT_ALLOWED"))?;
    let [_proof, ext_data, ScVal::Address(sender)] = call.args.as_slice() else {
        return Err(Reject::Forbidden("POOL_ARGS"));
    };
    let wallet = contract_of(sender).ok_or(Reject::Forbidden("POOL_SENDER_NOT_WALLET"))?;
    let [entry] = auth else {
        return Err(Reject::Forbidden("POOL_AUTH_COUNT"));
    };
    let root = &entry.root_invocation;
    let same =
        matches!(&root.function, SorobanAuthorizedFunction::ContractFn(a) if xdr_eq(a, call));
    if credential_address(entry).and_then(contract_of) != Some(wallet) || !same {
        return Err(Reject::Forbidden("POOL_AUTH_MISMATCH"));
    }
    let amount = ext_amount_of(ext_data).ok_or(Reject::Forbidden("POOL_EXT_AMOUNT"))?;
    // ADR-0008: `transact` requires `sender.require_auth()` for every call, and
    // the sender is public. A customer's stable wallet may fund a deposit (a
    // public edge anyway) but must never send an in-pool transfer or a
    // withdrawal, or every private operation becomes linkable to it.
    if amount <= 0 {
        return Err(Reject::Forbidden("POOL_SENDER_LINKABLE"));
    }
    if amount > 0 {
        let [sub] = root.sub_invocations.as_slice() else {
            return Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"));
        };
        let ok = match &sub.function {
            SorobanAuthorizedFunction::ContractFn(t) => {
                contract_of(&t.contract_address) == Some(rule.token)
                    && sym_fn(t) == Some("transfer")
                    && sub.sub_invocations.is_empty()
                    && matches!(t.args.as_slice(), [ScVal::Address(from), ScVal::Address(to), ScVal::I128(v)]
                        if contract_of(from) == Some(wallet)
                            && contract_of(to) == Some(pool)
                            && ((i128::from(v.hi) << 64) | i128::from(v.lo)) == amount)
            }
            _ => false,
        };
        if !ok {
            return Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"));
        }
    } else if !root.sub_invocations.is_empty() {
        return Err(Reject::Forbidden("POOL_UNEXPECTED_SUBCALL"));
    }
    Ok(match wallet_code {
        Some(w) => Plan {
            kind: "pool",
            wallets: vec![],
            tokens: vec![rule.token],
            code: vec![(pool, rule.wasm), (wallet, w)],
        },
        None => Plan {
            kind: "pool",
            wallets: vec![wallet],
            tokens: vec![rule.token],
            code: vec![(pool, rule.wasm)],
        },
    })
}

fn bytes_of(v: &ScVal) -> Option<&[u8]> {
    match v {
        ScVal::Bytes(b) => Some(b.0.as_slice()),
        _ => None,
    }
}

fn account_of(a: &ScAddress) -> Option<[u8; 32]> {
    match a {
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(b)),
        )) => Some(*b),
        _ => None,
    }
}

/// A `LockedPool { pool, token }` struct value.
fn locked_pool(v: &ScVal) -> Option<([u8; 32], [u8; 32])> {
    let ScVal::Map(Some(m)) = v else { return None };
    let [p, t] = m.0.as_slice() else { return None };
    if sym(&p.key) != Some("pool") || sym(&t.key) != Some("token") {
        return None;
    }
    match (&p.val, &t.val) {
        (ScVal::Address(pool), ScVal::Address(token)) => {
            Some((contract_of(pool)?, contract_of(token)?))
        }
        _ => None,
    }
}

/// Deployment of a `personal-passkey-v1` account. The constructor must be
/// exactly the profile's: one passkey (P-256 point ‖ credential id, salt =
/// sha256(credential id)), the profile's verifier and policy, the guardian,
/// every locked pool and token in order with the pinned pool code, a daily
/// limit per token within the profile's, and the profile's period. The
/// deployer is the guardian itself, authorising exactly this deployment.
fn classify_passkey_deploy(
    deploy: &stellar_xdr::CreateContractArgsV2,
    auth: &[SorobanAuthorizationEntry],
    pp: &PasskeyProfile,
) -> Result<Plan, Reject> {
    let ContractIdPreimage::Address(pre) = &deploy.contract_id_preimage else {
        return Err(Reject::Forbidden("DEPLOY_PREIMAGE"));
    };
    let deployer = account_of(&pre.address).ok_or(Reject::Forbidden("DEPLOYER_NOT_ALLOWED"))?;
    let [key, ScVal::Address(verifier), ScVal::Address(guardian), ScVal::Vec(Some(pools)), pool_wasm, ScVal::Address(policy), ScVal::Map(Some(limits)), ScVal::U32(period)] =
        deploy.constructor_args.as_slice()
    else {
        return Err(Reject::Forbidden("DEPLOY_CONSTRUCTOR_INVALID"));
    };
    let key = bytes_of(key).ok_or(Reject::Forbidden("DEPLOY_KEY_INVALID"))?;
    if key.len() <= 65 || key.len() > 256 || key[0] != 0x04 {
        return Err(Reject::Forbidden("DEPLOY_KEY_INVALID"));
    }
    let salt: [u8; 32] = Sha256::digest(&key[65..]).into();
    if salt != pre.salt.0 {
        return Err(Reject::Forbidden("DEPLOY_SALT_MISMATCH"));
    }
    if contract_of(verifier) != Some(pp.verifier) {
        return Err(Reject::Forbidden("DEPLOY_VERIFIER_NOT_ALLOWED"));
    }
    if account_of(guardian) != Some(deployer) {
        return Err(Reject::Forbidden("DEPLOYER_NOT_GUARDIAN"));
    }
    let locked: Option<Vec<_>> = pools.0.iter().map(locked_pool).collect();
    let expected: Vec<_> = pp.pools.iter().map(|r| (r.pool, r.token)).collect();
    if locked.as_ref() != Some(&expected) {
        return Err(Reject::Forbidden("DEPLOY_POOLS_NOT_ALLOWED"));
    }
    if bytes_of(pool_wasm) != Some(pp.pools[0].wasm.as_slice()) {
        return Err(Reject::Forbidden("DEPLOY_POOL_CODE"));
    }
    if contract_of(policy) != Some(pp.policy) {
        return Err(Reject::Forbidden("DEPLOY_POLICY_NOT_ALLOWED"));
    }
    let mut tokens: Vec<[u8; 32]> = pp.pools.iter().map(|r| r.token).collect();
    tokens.sort();
    tokens.dedup();
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for e in limits.0.iter() {
        let token = match &e.key {
            ScVal::Address(a) => contract_of(a),
            _ => None,
        };
        let limit = match &e.val {
            ScVal::I128(v) => Some((i128::from(v.hi) << 64) | i128::from(v.lo)),
            _ => None,
        };
        match (token, limit) {
            (Some(t), Some(l))
                if tokens.contains(&t)
                    && !seen.contains(&t)
                    && l > 0
                    && l <= pp.max_daily_limit =>
            {
                seen.push(t)
            }
            _ => return Err(Reject::Forbidden("DEPLOY_LIMITS_INVALID")),
        }
    }
    if seen.len() != tokens.len() || *period != pp.period_ledgers {
        return Err(Reject::Forbidden("DEPLOY_LIMITS_INVALID"));
    }
    let [entry] = auth else {
        return Err(Reject::Forbidden("DEPLOY_AUTH_COUNT"));
    };
    let SorobanCredentials::Address(c) = &entry.credentials else {
        return Err(Reject::Forbidden("DEPLOY_CREDENTIALS"));
    };
    let root = &entry.root_invocation;
    let same = matches!(&root.function,
        SorobanAuthorizedFunction::CreateContractV2HostFn(a) if xdr_eq(a, deploy));
    if account_of(&c.address) != Some(deployer) || !root.sub_invocations.is_empty() || !same {
        return Err(Reject::Forbidden("DEPLOY_AUTH_MISMATCH"));
    }
    let mut code = vec![(pp.verifier, pp.verifier_wasm), (pp.policy, pp.policy_wasm)];
    code.extend(pp.pools.iter().map(|r| (r.pool, r.wasm)));
    Ok(Plan {
        kind: "deploy",
        wallets: vec![],
        tokens: vec![],
        code,
    })
}

fn sym_fn(call: &InvokeContractArgs) -> Option<&str> {
    std::str::from_utf8(call.function_name.0.as_slice()).ok()
}

// ------------------------------------------------------------ on-chain checks

fn instance_key(contract: [u8; 32]) -> Option<String> {
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: ScAddress::Contract(ContractId(Hash(contract))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    Some(relayer::b64(&key.to_xdr(Limits::none()).ok()?))
}

/// The executable of a live contract instance, read from the ledger.
async fn executable(
    state: &AppState,
    contract: [u8; 32],
) -> Result<Option<ContractExecutable>, ()> {
    let key = instance_key(contract).ok_or(())?;
    let r = state
        .rpc_with_params("getLedgerEntries", Some(json!({"keys": [key]})))
        .await?;
    let Some(xdr) = r["entries"][0]["xdr"].as_str() else {
        return Ok(None);
    };
    let bytes = crate::b64::decode_base64_bounded(xdr, 64 * 1024).map_err(|_| ())?;
    match LedgerEntryData::from_xdr(&bytes, Limits::len(bytes.len())).map_err(|_| ())? {
        LedgerEntryData::ContractData(d) => match d.val {
            ScVal::ContractInstance(i) => Ok(Some(i.executable)),
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

async fn confirm_on_chain(
    state: &AppState,
    plan: &Plan,
    p: &Policy,
) -> Result<(), (&'static str, StatusCode)> {
    for w in &plan.wallets {
        match executable(state, *w).await {
            Ok(Some(ContractExecutable::Wasm(Hash(h)))) if p.account_wasm.contains(&h) => {}
            Ok(_) => return Err(("WALLET_NOT_ALLOWED", StatusCode::FORBIDDEN)),
            Err(_) => return Err(("NETWORK_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE)),
        }
    }
    for t in &plan.tokens {
        match executable(state, *t).await {
            Ok(Some(ContractExecutable::StellarAsset)) => {}
            Ok(_) => return Err(("TOKEN_NOT_ALLOWED", StatusCode::FORBIDDEN)),
            Err(_) => return Err(("NETWORK_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE)),
        }
    }
    for (contract, wasm) in &plan.code {
        match executable(state, *contract).await {
            Ok(Some(ContractExecutable::Wasm(Hash(h)))) if &h == wasm => {}
            Ok(_) => {
                let is_pool = p.pools.iter().any(|r| r.pool == *contract)
                    || p.passkey
                        .as_ref()
                        .is_some_and(|pp| pp.pools.iter().any(|r| r.pool == *contract));
                let code = if is_pool {
                    "POOL_CODE_CHANGED"
                } else {
                    "CONTRACT_CODE_NOT_ALLOWED"
                };
                return Err((code, StatusCode::FORBIDDEN));
            }
            Err(_) => return Err(("NETWORK_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE)),
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ service

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn reply(body: Value, status: StatusCode) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(body),
    )
        .into_response()
}

/// The smart-account-kit relayer client reads `success`, `error`, `errorCode`.
fn fail(code: &str, status: StatusCode) -> Response {
    reply(
        json!({"success": false, "error": code, "errorCode": code}),
        status,
    )
}

fn decode<T: ReadXdr>(b64: &str) -> Option<T> {
    let bytes = crate::b64::decode_base64_bounded(b64, MAX_FIELD_BYTES).ok()?;
    T::from_xdr(&bytes, Limits::len(bytes.len())).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    func: String,
    auth: Vec<String>,
}

pub fn host_tx(
    relayer: [u8; 32],
    sequence: i64,
    func: HostFunction,
    auth: Vec<SorobanAuthorizationEntry>,
) -> Option<Transaction> {
    Some(Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(relayer)),
        fee: 100_000,
        seq_num: SequenceNumber(sequence),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: func,
                auth: auth.try_into().ok()?,
            }),
        }]
        .try_into()
        .ok()?,
        ext: TransactionExt::V0,
    })
}

fn envelope_b64(tx: &Transaction) -> Option<String> {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: tx.clone(),
        signatures: vec![].try_into().ok()?,
    });
    Some(relayer::b64(&env.to_xdr(Limits::none()).ok()?))
}

/// Refuse failed, restore-needing or over-ceiling simulations before paying.
pub fn simulation_ok(sim: &Value, ceiling: u64) -> Result<(), &'static str> {
    if sim.get("error").is_some_and(|e| !e.is_null()) {
        return Err("SIMULATION_FAILED");
    }
    if sim.get("restorePreamble").is_some_and(|r| !r.is_null()) {
        return Err("RESTORE_REQUIRED");
    }
    let fee = sim["minResourceFee"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| sim["minResourceFee"].as_u64())
        .ok_or("SIMULATION_FAILED")?;
    if fee > ceiling {
        return Err("RESOURCE_FEE_TOO_HIGH");
    }
    Ok(())
}

/// `POST /v1/account/smart-accounts/oz/relay`, called only by the BFF with a
/// signed-in customer's HMAC. Body: the kit's `{func, auth}` (base64 XDR).
pub async fn relay(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let stamp = now();
    // A relay token, or (until the app uses tokens) a signed-in session.
    let session = match (
        crate::relay_tokens::token_of(&headers),
        authorize_account_request(&headers, &state, "POST", &body, stamp, DOMAIN, PATH),
    ) {
        (Some(_), _) => None,
        (None, Some((account, Some(nonce)))) => Some((account, nonce)),
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let Some(key) = std::env::var("STEALTHBRIDGE_RELAYER_SECRET")
        .ok()
        .and_then(|s| relayer::relayer_key(&s))
    else {
        return fail("RELAYER_NOT_CONFIGURED", StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some(db) = state.db.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(req) = serde_json::from_slice::<Body>(&body) else {
        return fail("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    };
    if req.auth.is_empty() || req.auth.len() > MAX_AUTH_ENTRIES {
        return fail("AUTH_COUNT", StatusCode::BAD_REQUEST);
    }
    let Some(func) = decode::<HostFunction>(&req.func) else {
        return fail("INVALID_XDR", StatusCode::BAD_REQUEST);
    };
    let Some(auth) = req
        .auth
        .iter()
        .map(|a| decode::<SorobanAuthorizationEntry>(a))
        .collect::<Option<Vec<_>>>()
    else {
        return fail("INVALID_XDR", StatusCode::BAD_REQUEST);
    };
    let passphrase = match relayer::network_passphrase(&state).await {
        Ok(p) => p,
        Err(_) => return fail("NETWORK_UNAVAILABLE", StatusCode::BAD_GATEWAY),
    };
    let Some(policy) = Policy::for_network(&passphrase) else {
        return fail("NETWORK_NOT_ALLOWED", StatusCode::FORBIDDEN);
    };
    let plan = match classify(&func, &auth, &policy) {
        Ok(p) => p,
        Err(Reject::Invalid(c)) => return fail(c, StatusCode::BAD_REQUEST),
        Err(Reject::Forbidden(c)) => return fail(c, StatusCode::FORBIDDEN),
    };
    if let Err((code, status)) = confirm_on_chain(&state, &plan, &policy).await {
        return fail(code, status);
    }
    // One token, or one signed BFF request, pays for one submission.
    let (payer, request_key) = match session {
        Some((account, nonce)) => {
            if !matches!(
                crate::private_relay::claim_account_relay_nonce(db, nonce).await,
                Ok(true)
            ) {
                return fail("REPLAYED_REQUEST", StatusCode::CONFLICT);
            }
            (account, nonce.to_string())
        }
        None => {
            let token = crate::relay_tokens::token_of(&headers).unwrap_or_default();
            let Ok(mut conn) = db.acquire().await else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            match crate::relay_tokens::spend(&mut conn, token, stamp).await {
                Ok(hash) => (hash.clone(), hash),
                Err((code, status)) => return fail(code, status),
            }
        }
    };
    let relayer_pub = key.verifying_key().to_bytes();
    let Some(lock) = relayer::lock_relayer(db).await else {
        return fail("RELAYER_BUSY", StatusCode::SERVICE_UNAVAILABLE);
    };
    let max_time = (now() + relayer::TX_VALIDITY_SECS) as u64;
    let built = async {
        let seq = relayer::relayer_sequence(&state, relayer_pub).await?;
        let tx = host_tx(relayer_pub, seq + 1, func, auth).ok_or(RelayError::InvalidInput)?;
        let tx = relayer::with_time_bounds(tx, max_time);
        let b64 = envelope_b64(&tx).ok_or(RelayError::InvalidInput)?;
        let sim = state
            .rpc_with_params("simulateTransaction", Some(json!({"transaction": b64})))
            .await
            .map_err(|_| RelayError::Rpc)?;
        simulation_ok(&sim, max_resource_fee(plan.kind)).map_err(|e| {
            if e == "RESOURCE_FEE_TOO_HIGH" {
                RelayError::FeeTooHigh
            } else {
                RelayError::Simulation
            }
        })?;
        relayer::assemble_signed(tx, &sim)
    }
    .await;
    let ready = match built {
        Ok(t) => t,
        Err(RelayError::Simulation) => {
            lock.release().await;
            return fail("SIMULATION_REJECTED", StatusCode::UNPROCESSABLE_ENTITY);
        }
        Err(RelayError::FeeTooHigh) => {
            lock.release().await;
            return fail("FEE_TOO_HIGH", StatusCode::PAYLOAD_TOO_LARGE);
        }
        Err(_) => {
            lock.release().await;
            return fail("NETWORK_UNAVAILABLE", StatusCode::BAD_GATEWAY);
        }
    };
    let hash = relayer::transaction_hash(&ready, &passphrase);
    // Same hourly limits and daily budget as the hidden-sender relay.
    let anonymous = crate::relay_tokens::token_of(&headers).is_some();
    let client_ip = headers
        .get("x-stealthbridge-client-ip")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !anonymous && !v.is_empty() && v.len() <= 64);
    let secret = state.account_bridge_secret.clone().unwrap_or_default();
    if let Err(code) = crate::private_relay::admit_account_relay(
        db,
        secret.as_ref(),
        &payer,
        client_ip,
        &format!("oz-relay:{request_key}"),
        &hash,
        i64::from(ready.fee),
    )
    .await
    {
        lock.release().await;
        let status = if code == "RELAY_UNAVAILABLE" {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        return fail(code, status);
    }
    let envelope = relayer::sign(ready, &passphrase, &key);
    let outcome = relayer::send_envelope(&state, &envelope).await;
    lock.release().await;
    let outcome_kind = match &outcome {
        relayer::SendOutcome::Accepted => "accepted",
        relayer::SendOutcome::Ambiguous => "ambiguous",
        relayer::SendOutcome::Rejected => "rejected",
    };
    tracing::info!(
        event = "oz_relay.submission",
        kind = plan.kind,
        outcome = outcome_kind,
        "oz relay submission"
    );
    match outcome {
        relayer::SendOutcome::Accepted => reply(
            json!({"success": true, "hash": hash, "status": "submitted", "kind": plan.kind}),
            StatusCode::ACCEPTED,
        ),
        relayer::SendOutcome::Ambiguous => reply(
            json!({"success": true, "hash": hash, "status": "pending", "kind": plan.kind}),
            StatusCode::ACCEPTED,
        ),
        relayer::SendOutcome::Rejected => fail("SUBMISSION_REJECTED", StatusCode::BAD_GATEWAY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        BytesM, ContractIdPreimageFromAddress, CreateContractArgsV2, ScBytes, ScMap, ScSymbol,
        ScVec, SorobanAddressCredentials, StringM, VecM,
    };

    fn c(b: u8) -> ScAddress {
        ScAddress::Contract(ContractId(Hash([b; 32])))
    }
    fn g(b: [u8; 32]) -> ScAddress {
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(b)),
        ))
    }
    fn symv(s: &str) -> ScVal {
        ScVal::Symbol(ScSymbol(StringM::try_from(s).unwrap()))
    }
    fn policy() -> Policy {
        Policy {
            account_wasm: vec![[0xAA; 32]],
            deploy_wasm: vec![[0xAA; 32]],
            deployers: vec![shared_deployer()],
            verifiers: vec![[0x77; 32]],
            pools: vec![],
            passkey: None,
        }
    }
    fn entry(addr: ScAddress, f: SorobanAuthorizedFunction, v2: bool) -> SorobanAuthorizationEntry {
        let cred = SorobanAddressCredentials {
            address: addr,
            nonce: 7,
            signature_expiration_ledger: 100,
            signature: ScVal::Void,
        };
        SorobanAuthorizationEntry {
            credentials: if v2 {
                SorobanCredentials::AddressV2(cred)
            } else {
                SorobanCredentials::Address(cred)
            },
            root_invocation: SorobanAuthorizedInvocation {
                function: f,
                sub_invocations: VecM::default(),
            },
        }
    }
    fn deploy(cred_id: &[u8], verifier: u8, salt_ok: bool) -> CreateContractArgsV2 {
        let mut key = vec![0x04];
        key.extend([1u8; 64]);
        key.extend(cred_id);
        let salt: [u8; 32] = if salt_ok {
            Sha256::digest(cred_id).into()
        } else {
            [9; 32]
        };
        let signer = ScVal::Vec(Some(ScVec(
            vec![
                symv("External"),
                ScVal::Address(c(verifier)),
                ScVal::Bytes(ScBytes(BytesM::try_from(key).unwrap())),
            ]
            .try_into()
            .unwrap(),
        )));
        CreateContractArgsV2 {
            contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                address: g(shared_deployer()),
                salt: Uint256(salt),
            }),
            executable: ContractExecutable::Wasm(Hash([0xAA; 32])),
            constructor_args: vec![
                ScVal::Vec(Some(ScVec(vec![signer].try_into().unwrap()))),
                ScVal::Map(Some(ScMap(VecM::default()))),
            ]
            .try_into()
            .unwrap(),
        }
    }
    fn transfer(token: u8, from: ScAddress) -> InvokeContractArgs {
        InvokeContractArgs {
            contract_address: c(token),
            function_name: ScSymbol(StringM::try_from("transfer").unwrap()),
            args: vec![ScVal::Address(from), ScVal::Address(c(0x22)), ScVal::I32(5)]
                .try_into()
                .unwrap(),
        }
    }

    #[test]
    fn shared_deployer_matches_the_kit() {
        // Keypair.fromRawEd25519Seed(sha256("openzeppelin-smart-account-kit")) in the kit.
        // Cross-checked with @stellar/stellar-sdk, and equal to the deployment
        // source recorded in the kit's stellar-accounts v0.8 deployment manifest.
        let g = stellar_strkey::ed25519::PublicKey(shared_deployer()).to_string();
        assert_eq!(
            g,
            "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N"
        );
    }

    #[test]
    fn deployment_of_one_passkey_wallet_is_sponsorable() {
        let d = deploy(b"credential-1", 0x77, true);
        let a = entry(
            g(shared_deployer()),
            SorobanAuthorizedFunction::CreateContractV2HostFn(d.clone()),
            false,
        );
        let plan = classify(&HostFunction::CreateContractV2(d), &[a], &policy()).unwrap();
        assert_eq!(plan.kind, "deploy");
    }

    #[test]
    fn deployment_rejects_unknown_verifier_salt_wasm_and_v2_credentials() {
        let p = policy();
        for (d, code) in [
            (deploy(b"cred", 0x78, true), "DEPLOY_VERIFIER_NOT_ALLOWED"),
            (deploy(b"cred", 0x77, false), "DEPLOY_SALT_MISMATCH"),
        ] {
            let a = entry(
                g(shared_deployer()),
                SorobanAuthorizedFunction::CreateContractV2HostFn(d.clone()),
                false,
            );
            assert_eq!(
                classify(&HostFunction::CreateContractV2(d), &[a], &p),
                Err(Reject::Forbidden(code))
            );
        }
        let mut d = deploy(b"cred", 0x77, true);
        d.executable = ContractExecutable::Wasm(Hash([0xBB; 32]));
        let a = entry(
            g(shared_deployer()),
            SorobanAuthorizedFunction::CreateContractV2HostFn(d.clone()),
            false,
        );
        assert_eq!(
            classify(&HostFunction::CreateContractV2(d), &[a], &p),
            Err(Reject::Forbidden("DEPLOY_WASM_NOT_ALLOWED"))
        );
        let d = deploy(b"cred", 0x77, true);
        let a = entry(
            g(shared_deployer()),
            SorobanAuthorizedFunction::CreateContractV2HostFn(d.clone()),
            true,
        );
        assert_eq!(
            classify(&HostFunction::CreateContractV2(d), &[a], &p),
            Err(Reject::Forbidden("DEPLOY_CREDENTIALS"))
        );
    }

    #[test]
    fn deployment_auth_must_match_the_function_exactly() {
        let d = deploy(b"cred", 0x77, true);
        let other = deploy(b"other", 0x77, true);
        let a = entry(
            g(shared_deployer()),
            SorobanAuthorizedFunction::CreateContractV2HostFn(other),
            false,
        );
        assert_eq!(
            classify(&HostFunction::CreateContractV2(d), &[a], &policy()),
            Err(Reject::Forbidden("DEPLOY_AUTH_MISMATCH"))
        );
    }

    #[test]
    fn transfer_from_a_wallet_needs_wallet_and_sac_checks() {
        let call = transfer(0x33, c(0x44));
        for v2 in [false, true] {
            let a = entry(
                c(0x44),
                SorobanAuthorizedFunction::ContractFn(call.clone()),
                v2,
            );
            let plan =
                classify(&HostFunction::InvokeContract(call.clone()), &[a], &policy()).unwrap();
            assert_eq!(
                plan,
                Plan {
                    kind: "transfer",
                    wallets: vec![[0x44; 32]],
                    tokens: vec![[0x33; 32]],
                    code: vec![]
                }
            );
        }
    }

    #[test]
    fn transfer_rejects_account_source_other_signer_and_altered_amount() {
        let p = policy();
        let from_g = transfer(0x33, g([5; 32]));
        let a = entry(
            g([5; 32]),
            SorobanAuthorizedFunction::ContractFn(from_g.clone()),
            false,
        );
        assert_eq!(
            classify(&HostFunction::InvokeContract(from_g), &[a], &p),
            Err(Reject::Forbidden("TRANSFER_FROM_NOT_CONTRACT"))
        );
        let call = transfer(0x33, c(0x44));
        let a = entry(
            c(0x45),
            SorobanAuthorizedFunction::ContractFn(call.clone()),
            false,
        );
        assert_eq!(
            classify(&HostFunction::InvokeContract(call.clone()), &[a], &p),
            Err(Reject::Forbidden("TRANSFER_AUTH_MISMATCH"))
        );
        let mut signed = call.clone();
        signed.args = vec![
            ScVal::Address(c(0x44)),
            ScVal::Address(c(0x22)),
            ScVal::I32(1),
        ]
        .try_into()
        .unwrap();
        let a = entry(
            c(0x44),
            SorobanAuthorizedFunction::ContractFn(signed),
            false,
        );
        assert_eq!(
            classify(&HostFunction::InvokeContract(call), &[a], &p),
            Err(Reject::Forbidden("TRANSFER_AUTH_MISMATCH"))
        );
    }

    #[test]
    fn muxed_contract_source_is_refused() {
        let mux = ScAddress::MuxedContract(stellar_xdr::MuxedContract {
            id: 1,
            contract_id: ContractId(Hash([0x44; 32])),
        });
        let call = transfer(0x33, mux.clone());
        let a = entry(
            mux,
            SorobanAuthorizedFunction::ContractFn(call.clone()),
            false,
        );
        assert_eq!(
            classify(&HostFunction::InvokeContract(call), &[a], &policy()),
            Err(Reject::Forbidden("TRANSFER_FROM_NOT_CONTRACT"))
        );
    }

    #[test]
    fn wallet_management_calls_are_limited_to_the_allowlist() {
        let mk = |f: &str| InvokeContractArgs {
            contract_address: c(0x44),
            function_name: ScSymbol(StringM::try_from(f).unwrap()),
            args: VecM::default(),
        };
        let ok = mk("execute");
        let a = entry(
            c(0x44),
            SorobanAuthorizedFunction::ContractFn(ok.clone()),
            false,
        );
        assert_eq!(
            classify(&HostFunction::InvokeContract(ok), &[a], &policy())
                .unwrap()
                .kind,
            "wallet"
        );
        let bad = mk("drain");
        let a = entry(
            c(0x44),
            SorobanAuthorizedFunction::ContractFn(bad.clone()),
            false,
        );
        assert_eq!(
            classify(&HostFunction::InvokeContract(bad), &[a], &policy()),
            Err(Reject::Forbidden("WALLET_FUNCTION_NOT_ALLOWED"))
        );
    }

    #[test]
    fn source_account_credentials_and_empty_auth_are_refused() {
        let call = transfer(0x33, c(0x44));
        let mut a = entry(
            c(0x44),
            SorobanAuthorizedFunction::ContractFn(call.clone()),
            false,
        );
        a.credentials = SorobanCredentials::SourceAccount;
        assert!(classify(&HostFunction::InvokeContract(call.clone()), &[a], &policy()).is_err());
        assert_eq!(
            classify(&HostFunction::InvokeContract(call), &[], &policy()),
            Err(Reject::Invalid("AUTH_COUNT"))
        );
    }

    #[test]
    fn simulation_ceiling_restore_and_errors() {
        let c = MAX_RESOURCE_FEE;
        assert!(simulation_ok(&json!({"minResourceFee":"5000"}), c).is_ok());
        assert_eq!(
            simulation_ok(&json!({"minResourceFee":"10000001"}), c),
            Err("RESOURCE_FEE_TOO_HIGH")
        );
        assert_eq!(
            simulation_ok(&json!({"minResourceFee":"1","restorePreamble":{}}), c),
            Err("RESTORE_REQUIRED")
        );
        assert_eq!(
            simulation_ok(&json!({"error":"HostError"}), c),
            Err("SIMULATION_FAILED")
        );
    }

    #[test]
    fn ceilings_cover_measured_testnet_costs() {
        // Regression: a 0.1 XLM ceiling refused every passkey-account deploy.
        // Measured on Testnet: deploy 8434c6a2… charged 3,985,755 stroops;
        // passkey deposits 619,427 / 9,588,581 / 21,511,735 stroops.
        assert_eq!(MAX_RESOURCE_FEE, 10_000_000, "1 XLM");
        for (kind, cost) in [
            ("deploy", 3_985_755u64),
            ("pool", 619_427),
            ("pool", 9_588_581),
            ("pool", 21_511_735),
        ] {
            let sim = json!({"minResourceFee": cost.to_string()});
            assert!(
                simulation_ok(&sim, max_resource_fee(kind)).is_ok(),
                "{kind} {cost}"
            );
        }
        // Still bounded.
        assert_eq!(
            simulation_ok(
                &json!({"minResourceFee":"30000001"}),
                max_resource_fee("pool")
            ),
            Err("RESOURCE_FEE_TOO_HIGH")
        );
        assert_eq!(
            simulation_ok(
                &json!({"minResourceFee":"10000001"}),
                max_resource_fee("deploy")
            ),
            Err("RESOURCE_FEE_TOO_HIGH")
        );
    }

    /// A real kit-shaped deployment built with @stellar/stellar-sdk 16.4.1 against
    /// Testnet (the deployer auth is signed by the public deterministic deployer),
    /// which Stellar RPC simulated successfully on 2026-11-26 with the
    /// StealthBridge relayer as source. Nothing was broadcast.
    #[test]
    fn real_kit_deployment_payload_is_accepted() {
        let raw = include_str!("../tests/fixtures/oz-kit-deploy.testnet.json");
        let v: Value = serde_json::from_str(raw).unwrap();
        let func = decode::<HostFunction>(v["func"].as_str().unwrap()).unwrap();
        let auth: Vec<SorobanAuthorizationEntry> = v["auth"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| decode(a.as_str().unwrap()).unwrap())
            .collect();
        let plan = classify(&func, &auth, &Policy::testnet()).unwrap();
        assert_eq!(plan.kind, "deploy");
        // Tampering with the signed deployment is refused before any RPC call.
        let HostFunction::CreateContractV2(mut d) = func else {
            panic!()
        };
        d.constructor_args = vec![ScVal::Void, ScVal::Void].try_into().unwrap();
        assert!(classify(
            &HostFunction::CreateContractV2(d),
            &auth,
            &Policy::testnet()
        )
        .is_err());
    }

    #[test]
    fn pinned_testnet_policy_decodes() {
        let p = Policy::testnet();
        assert_eq!(hex::encode(p.account_wasm[0]), ACCOUNT_WASM_V080);
        assert_eq!(p.verifiers.len(), 1);
    }

    fn pool_policy() -> Policy {
        let mut p = policy();
        p.pools = vec![PoolRule {
            pool: [0x50; 32],
            token: [0x33; 32],
            wasm: [0x99; 32],
        }];
        p
    }
    fn ext_data(amount: i128) -> ScVal {
        let v = amount as u128;
        let neg = amount < 0;
        let parts = stellar_xdr::Int256Parts {
            hi_hi: if neg { -1 } else { 0 },
            hi_lo: if neg { u64::MAX } else { 0 },
            lo_hi: (v >> 64) as u64,
            lo_lo: v as u64,
        };
        let entries = vec![
            stellar_xdr::ScMapEntry {
                key: symv("encrypted_output0"),
                val: ScVal::Bytes(ScBytes(BytesM::default())),
            },
            stellar_xdr::ScMapEntry {
                key: symv("ext_amount"),
                val: ScVal::I256(parts),
            },
            stellar_xdr::ScMapEntry {
                key: symv("recipient"),
                val: ScVal::Address(c(0x77)),
            },
        ];
        ScVal::Map(Some(ScMap(entries.try_into().unwrap())))
    }
    fn transact_call(pool: u8, sender: ScAddress, amount: i128) -> InvokeContractArgs {
        InvokeContractArgs {
            contract_address: c(pool),
            function_name: ScSymbol(StringM::try_from("transact").unwrap()),
            args: vec![ScVal::Void, ext_data(amount), ScVal::Address(sender)]
                .try_into()
                .unwrap(),
        }
    }
    fn sac_transfer(
        token: u8,
        from: ScAddress,
        to: u8,
        amount: i128,
    ) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: c(token),
                function_name: ScSymbol(StringM::try_from("transfer").unwrap()),
                args: vec![
                    ScVal::Address(from),
                    ScVal::Address(c(to)),
                    ScVal::I128(stellar_xdr::Int128Parts {
                        hi: (amount >> 64) as i64,
                        lo: amount as u64,
                    }),
                ]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: VecM::default(),
        }
    }
    fn pool_entry(
        call: &InvokeContractArgs,
        signer: ScAddress,
        subs: std::vec::Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizationEntry {
        let mut e = entry(
            signer,
            SorobanAuthorizedFunction::ContractFn(call.clone()),
            false,
        );
        e.root_invocation.sub_invocations = subs.try_into().unwrap();
        e
    }

    #[test]
    fn pool_deposit_with_the_exact_tree_is_sponsorable() {
        let call = transact_call(0x50, c(0x44), 13);
        let e = pool_entry(&call, c(0x44), vec![sac_transfer(0x33, c(0x44), 0x50, 13)]);
        let plan = classify(&HostFunction::InvokeContract(call), &[e], &pool_policy()).unwrap();
        assert_eq!(
            plan,
            Plan {
                kind: "pool",
                wallets: vec![[0x44; 32]],
                tokens: vec![[0x33; 32]],
                code: vec![([0x50; 32], [0x99; 32])]
            }
        );
    }

    #[test]
    fn pool_transfer_or_withdrawal_from_a_customer_wallet_is_refused() {
        // A stable wallet as sender would link every private operation (ADR-0008).
        for amount in [0i128, -13] {
            let call = transact_call(0x50, c(0x44), amount);
            let e = pool_entry(&call, c(0x44), vec![]);
            assert_eq!(
                classify(&HostFunction::InvokeContract(call), &[e], &pool_policy()),
                Err(Reject::Forbidden("POOL_SENDER_LINKABLE"))
            );
        }
    }

    #[test]
    fn testnet_policy_allows_exactly_the_locked_pools() {
        // Regression (CLAUDE.md section 3): the Testnet policy used to sponsor
        // no pool call at all because NO_GO was applied to Testnet.
        const { assert!(personal_rail_enabled_on_testnet()) };
        let p = Policy::testnet();
        assert_eq!(p.pools.len(), 4);
        assert_eq!(p.pools, pinned_pools());
        // A pool outside the lock is still refused.
        let call = transact_call(0x50, c(0x44), 13);
        let e = pool_entry(&call, c(0x44), vec![sac_transfer(0x33, c(0x44), 0x50, 13)]);
        assert_eq!(
            classify(&HostFunction::InvokeContract(call), &[e], &p),
            Err(Reject::Forbidden("POOL_NOT_ALLOWED"))
        );
    }

    #[test]
    fn the_relay_refuses_mainnet() {
        assert!(!relayer::allowed_network(
            "Public Global Stellar Network ; September 2015"
        ));
    }

    #[test]
    fn pool_refusals() {
        let p = pool_policy();
        let check = |call: InvokeContractArgs, e: SorobanAuthorizationEntry| {
            classify(&HostFunction::InvokeContract(call), &[e], &p)
        };
        // Unknown pool.
        let call = transact_call(0x51, c(0x44), 13);
        assert_eq!(
            check(
                call.clone(),
                pool_entry(&call, c(0x44), vec![sac_transfer(0x33, c(0x44), 0x51, 13)])
            ),
            Err(Reject::Forbidden("POOL_NOT_ALLOWED"))
        );
        let call = transact_call(0x50, c(0x44), 13);
        // Another wallet signs.
        assert_eq!(
            check(
                call.clone(),
                pool_entry(&call, c(0x45), vec![sac_transfer(0x33, c(0x44), 0x50, 13)])
            ),
            Err(Reject::Forbidden("POOL_AUTH_MISMATCH"))
        );
        // Another token, another amount, another destination, or no transfer at all.
        for sub in [
            vec![sac_transfer(0x34, c(0x44), 0x50, 13)],
            vec![sac_transfer(0x33, c(0x44), 0x50, 14)],
            vec![sac_transfer(0x33, c(0x44), 0x60, 13)],
            vec![],
        ] {
            assert_eq!(
                check(call.clone(), pool_entry(&call, c(0x44), sub)),
                Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
            );
        }
        // A G account sender is not a sponsored wallet.
        let call = transact_call(0x50, g([5; 32]), 13);
        assert_eq!(
            check(call.clone(), pool_entry(&call, g([5; 32]), vec![])),
            Err(Reject::Forbidden("POOL_SENDER_NOT_WALLET"))
        );
        // ext_data without a parsable ext_amount.
        let mut call = transact_call(0x50, c(0x44), 13);
        call.args = vec![ScVal::Void, ScVal::Void, ScVal::Address(c(0x44))]
            .try_into()
            .unwrap();
        assert_eq!(
            check(call.clone(), pool_entry(&call, c(0x44), vec![])),
            Err(Reject::Forbidden("POOL_EXT_AMOUNT"))
        );
    }

    #[test]
    fn pinned_pools_match_the_canonical_lock() {
        let pools = pinned_pools();
        assert_eq!(pools.len(), 4);
        assert_eq!(
            hex::encode(pools[0].wasm),
            "830977a55b6e28ba8388fde5e4ffaa67dba6bbaca5e9d4cd94c2f644bb4c41fb"
        );
    }

    // ---------------------------------------------- personal passkey profile

    fn fixture(name: &str) -> Value {
        let raw = match name {
            "deploy" => include_str!("../tests/fixtures/passkey-deploy.testnet.json"),
            _ => include_str!("../tests/fixtures/passkey-shield.testnet.json"),
        };
        serde_json::from_str(raw).unwrap()
    }

    /// The guardian-authorised deployment that Stellar Testnet accepted (tx 8434c6a2…).
    fn real_passkey_deploy() -> (stellar_xdr::CreateContractArgsV2, SorobanAuthorizationEntry) {
        let v = fixture("deploy");
        let HostFunction::CreateContractV2(d) =
            decode::<HostFunction>(v["func"].as_str().unwrap()).unwrap()
        else {
            panic!("not a deployment")
        };
        (d, decode(v["auth"][0].as_str().unwrap()).unwrap())
    }

    /// The passkey-signed shield that Stellar Testnet accepted (tx 72bc2dc8…).
    fn real_passkey_shield() -> (InvokeContractArgs, SorobanAuthorizationEntry) {
        let v = fixture("shield");
        let TransactionEnvelope::Tx(env) =
            decode::<TransactionEnvelope>(v["envelopeXdr"].as_str().unwrap()).unwrap()
        else {
            panic!()
        };
        let OperationBody::InvokeHostFunction(op) = &env.tx.operations[0].body else {
            panic!()
        };
        let HostFunction::InvokeContract(call) = &op.host_function else {
            panic!()
        };
        (call.clone(), op.auth[0].clone())
    }

    fn deploy_with(
        d: &stellar_xdr::CreateContractArgsV2,
        a: &SorobanAuthorizationEntry,
    ) -> Result<Plan, Reject> {
        let mut a = a.clone();
        a.root_invocation.function = SorobanAuthorizedFunction::CreateContractV2HostFn(d.clone());
        classify(
            &HostFunction::CreateContractV2(d.clone()),
            &[a],
            &Policy::testnet(),
        )
    }

    fn arg(d: &mut stellar_xdr::CreateContractArgsV2, i: usize, v: ScVal) {
        let mut args = d.constructor_args.to_vec();
        args[i] = v;
        d.constructor_args = args.try_into().unwrap();
    }

    #[test]
    fn passkey_profile_matches_the_contracts_manifest() {
        let pp = PasskeyProfile::testnet();
        assert_eq!(hex::encode(pp.account_wasm), PASSKEY_ACCOUNT_WASM);
        assert_eq!(pp.pools.len(), 3);
        assert!(pp
            .pools
            .iter()
            .all(|r| hex::encode(r.wasm) == PASSKEY_POOL_WASM));
        // The profile's pools are the lock's current pools, the hidden-sender relay's set.
        for (i, r) in pp.pools.iter().enumerate() {
            assert_eq!(
                r.pool,
                contract_bytes(crate::private_relay::PRIVATE_POOLS[i]).unwrap()
            );
        }
        assert!(Policy::testnet().passkey.is_some());
    }

    #[test]
    fn real_testnet_passkey_deployment_is_sponsorable() {
        let (d, a) = real_passkey_deploy();
        let plan = classify(&HostFunction::CreateContractV2(d), &[a], &Policy::testnet()).unwrap();
        let pp = PasskeyProfile::testnet();
        assert_eq!(plan.kind, "deploy");
        assert_eq!(plan.code[0], (pp.verifier, pp.verifier_wasm));
        assert_eq!(plan.code[1], (pp.policy, pp.policy_wasm));
        assert_eq!(plan.code.len(), 5);
    }

    #[test]
    fn passkey_deployment_refusals() {
        let (d0, a) = real_passkey_deploy();
        let pp = PasskeyProfile::testnet();
        let check = |edit: &dyn Fn(&mut stellar_xdr::CreateContractArgsV2), code: &'static str| {
            let mut d = d0.clone();
            edit(&mut d);
            assert_eq!(deploy_with(&d, &a), Err(Reject::Forbidden(code)), "{code}");
        };
        // Wrong account WASM: not the profile, and not the shared kit account either.
        check(
            &|d| d.executable = ContractExecutable::Wasm(Hash([0xAB; 32])),
            "DEPLOY_WASM_NOT_ALLOWED",
        );
        // Wrong verifier, policy or pool code.
        check(
            &|d| arg(d, 1, ScVal::Address(c(0x77))),
            "DEPLOY_VERIFIER_NOT_ALLOWED",
        );
        check(
            &|d| arg(d, 5, ScVal::Address(c(0x78))),
            "DEPLOY_POLICY_NOT_ALLOWED",
        );
        check(
            &|d| {
                arg(
                    d,
                    4,
                    ScVal::Bytes(ScBytes(BytesM::try_from(vec![0u8; 32]).unwrap())),
                )
            },
            "DEPLOY_POOL_CODE",
        );
        // An extra rule: one more pool, a missing pool, or pools reordered.
        let ScVal::Vec(Some(pools)) = &d0.constructor_args[3] else {
            panic!()
        };
        let mut extra = pools.0.to_vec();
        extra.push(extra[0].clone());
        check(
            &|d| {
                arg(
                    d,
                    3,
                    ScVal::Vec(Some(ScVec(extra.clone().try_into().unwrap()))),
                )
            },
            "DEPLOY_POOLS_NOT_ALLOWED",
        );
        let fewer: Vec<ScVal> = pools.0[1..].to_vec();
        check(
            &|d| {
                arg(
                    d,
                    3,
                    ScVal::Vec(Some(ScVec(fewer.clone().try_into().unwrap()))),
                )
            },
            "DEPLOY_POOLS_NOT_ALLOWED",
        );
        let mut swapped = pools.0.to_vec();
        swapped.swap(0, 1);
        check(
            &|d| {
                arg(
                    d,
                    3,
                    ScVal::Vec(Some(ScVec(swapped.clone().try_into().unwrap()))),
                )
            },
            "DEPLOY_POOLS_NOT_ALLOWED",
        );
        // Limits: above the profile's, zero, an extra token, a missing token; another period.
        let ScVal::Map(Some(limits)) = &d0.constructor_args[6] else {
            panic!()
        };
        for (i, v) in [(0usize, pp.max_daily_limit + 1), (1, 0)] {
            let mut m = limits.0.to_vec();
            m[i].val = ScVal::I128(stellar_xdr::Int128Parts {
                hi: 0,
                lo: v as u64,
            });
            check(
                &|d| arg(d, 6, ScVal::Map(Some(ScMap(m.clone().try_into().unwrap())))),
                "DEPLOY_LIMITS_INVALID",
            );
        }
        let mut m = limits.0.to_vec();
        m.push(stellar_xdr::ScMapEntry {
            key: ScVal::Address(c(0x99)),
            val: m[0].val.clone(),
        });
        check(
            &|d| arg(d, 6, ScVal::Map(Some(ScMap(m.clone().try_into().unwrap())))),
            "DEPLOY_LIMITS_INVALID",
        );
        let m: Vec<_> = limits.0[1..].to_vec();
        check(
            &|d| arg(d, 6, ScVal::Map(Some(ScMap(m.clone().try_into().unwrap())))),
            "DEPLOY_LIMITS_INVALID",
        );
        check(&|d| arg(d, 7, ScVal::U32(1)), "DEPLOY_LIMITS_INVALID");
        // A key whose credential id doesn't give the salt; a guardian that isn't the deployer; a contract deployer.
        check(
            &|d| {
                arg(
                    d,
                    0,
                    ScVal::Bytes(ScBytes(
                        BytesM::try_from([vec![4u8], vec![1u8; 64], b"x".to_vec()].concat())
                            .unwrap(),
                    )),
                )
            },
            "DEPLOY_SALT_MISMATCH",
        );
        check(
            &|d| arg(d, 2, ScVal::Address(g([5; 32]))),
            "DEPLOYER_NOT_GUARDIAN",
        );
        check(
            &|d| {
                let ContractIdPreimage::Address(p) = &mut d.contract_id_preimage else {
                    panic!()
                };
                p.address = c(0x44);
            },
            "DEPLOYER_NOT_ALLOWED",
        );
        // Fewer constructor arguments (another constructor shape).
        check(
            &|d| d.constructor_args = d.constructor_args[..7].to_vec().try_into().unwrap(),
            "DEPLOY_CONSTRUCTOR_INVALID",
        );
        // Authorisation: another signer, another deployment, a sub-invocation, no entry.
        let mut other = a.clone();
        if let SorobanCredentials::Address(cred) = &mut other.credentials {
            cred.address = g([5; 32]);
        }
        assert_eq!(
            classify(
                &HostFunction::CreateContractV2(d0.clone()),
                &[other],
                &Policy::testnet()
            ),
            Err(Reject::Forbidden("DEPLOY_AUTH_MISMATCH"))
        );
        let mut d_other = d0.clone();
        let ScVal::Map(Some(m)) = &d0.constructor_args[6] else {
            panic!()
        };
        let mut m = m.0.to_vec();
        m[0].val = ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 5 });
        arg(
            &mut d_other,
            6,
            ScVal::Map(Some(ScMap(m.try_into().unwrap()))),
        );
        assert_eq!(
            classify(
                &HostFunction::CreateContractV2(d_other),
                std::slice::from_ref(&a),
                &Policy::testnet()
            ),
            Err(Reject::Forbidden("DEPLOY_AUTH_MISMATCH"))
        );
        let mut nested = a.clone();
        nested.root_invocation.sub_invocations =
            vec![nested.root_invocation.clone()].try_into().unwrap();
        assert_eq!(
            classify(
                &HostFunction::CreateContractV2(d0.clone()),
                &[nested],
                &Policy::testnet()
            ),
            Err(Reject::Forbidden("DEPLOY_AUTH_MISMATCH"))
        );
        assert_eq!(
            classify(
                &HostFunction::CreateContractV2(d0.clone()),
                &[a.clone(), a.clone()],
                &Policy::testnet()
            ),
            Err(Reject::Forbidden("DEPLOY_AUTH_COUNT"))
        );
        let mut v2 = a.clone();
        if let SorobanCredentials::Address(cred) = &v2.credentials {
            v2.credentials = SorobanCredentials::AddressV2(cred.clone());
        }
        assert_eq!(
            classify(
                &HostFunction::CreateContractV2(d0.clone()),
                &[v2],
                &Policy::testnet()
            ),
            Err(Reject::Forbidden("DEPLOY_CREDENTIALS"))
        );
    }

    #[test]
    fn real_testnet_passkey_shield_is_sponsorable_as_that_account_only() {
        let (call, a) = real_passkey_shield();
        let plan = classify(
            &HostFunction::InvokeContract(call.clone()),
            std::slice::from_ref(&a),
            &Policy::testnet(),
        )
        .unwrap();
        let pp = PasskeyProfile::testnet();
        let account =
            contract_bytes("CC2SGIEGM2ZXJQSS5KSDPAK5XFZU6FIYU7X2HYMRH37BJCKWVUUYFXWS").unwrap();
        assert_eq!(
            plan,
            Plan {
                kind: "pool",
                // Not "any allowlisted account": exactly the passkey profile's code.
                wallets: vec![],
                tokens: vec![pp.pools[0].token],
                code: vec![
                    (pp.pools[0].pool, pp.pools[0].wasm),
                    (account, pp.account_wasm)
                ],
            }
        );
    }

    #[test]
    fn passkey_transact_refusals() {
        let (call, a) = real_passkey_shield();
        let p = Policy::testnet();
        let run = |call: &InvokeContractArgs, a: &SorobanAuthorizationEntry| {
            classify(
                &HostFunction::InvokeContract(call.clone()),
                std::slice::from_ref(a),
                &p,
            )
        };
        // The nested transfer goes elsewhere, or is of another token or amount.
        let sub = |edit: &dyn Fn(&mut InvokeContractArgs)| {
            let mut a = a.clone();
            let mut subs = a.root_invocation.sub_invocations.to_vec();
            let SorobanAuthorizedFunction::ContractFn(t) = &mut subs[0].function else {
                panic!()
            };
            edit(t);
            a.root_invocation.sub_invocations = subs.try_into().unwrap();
            run(&call, &a)
        };
        let set = |t: &mut InvokeContractArgs, i: usize, v: ScVal| {
            let mut args = t.args.to_vec();
            args[i] = v;
            t.args = args.try_into().unwrap();
        };
        assert_eq!(
            sub(&|t| set(t, 1, ScVal::Address(g([5; 32])))),
            Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
        );
        assert_eq!(
            sub(&|t| set(t, 1, ScVal::Address(c(0x60)))),
            Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
        );
        assert_eq!(
            sub(&|t| t.contract_address =
                ScAddress::Contract(ContractId(Hash(PasskeyProfile::testnet().pools[1].token)))),
            Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
        );
        assert_eq!(
            sub(&|t| set(t, 2, ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 1 }))),
            Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
        );
        assert_eq!(
            sub(&|t| t.function_name = ScSymbol(StringM::try_from("approve").unwrap())),
            Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
        );
        // An extra call under the deposit.
        let mut extra = a.clone();
        let mut subs = extra.root_invocation.sub_invocations.to_vec();
        subs.push(subs[0].clone());
        extra.root_invocation.sub_invocations = subs.try_into().unwrap();
        assert_eq!(
            run(&call, &extra),
            Err(Reject::Forbidden("POOL_DEPOSIT_TRANSFER"))
        );
        // Another contract than a locked pool (a passkey account can't be sponsored for it).
        let mut other = call.clone();
        other.contract_address = c(0x51);
        let mut oa = a.clone();
        oa.root_invocation.function = SorobanAuthorizedFunction::ContractFn(other.clone());
        assert_eq!(run(&other, &oa), Err(Reject::Forbidden("POOL_NOT_ALLOWED")));
        // A withdrawal or in-pool transfer from the account (linkable).
        let mut w = call.clone();
        let mut args = w.args.to_vec();
        args[1] = ext_data(-5);
        w.args = args.try_into().unwrap();
        let mut wa = a.clone();
        wa.root_invocation.function = SorobanAuthorizedFunction::ContractFn(w.clone());
        wa.root_invocation.sub_invocations = VecM::default();
        assert_eq!(run(&w, &wa), Err(Reject::Forbidden("POOL_SENDER_LINKABLE")));
        // The authorisation is for another call than the one submitted.
        let mut changed = call.clone();
        let mut args = changed.args.to_vec();
        args[0] = ScVal::Void;
        changed.args = args.try_into().unwrap();
        assert_eq!(
            run(&changed, &a),
            Err(Reject::Forbidden("POOL_AUTH_MISMATCH"))
        );
        // The shared-kit account path is unchanged: its legacy pools still need its own WASM.
        let legacy = Policy::testnet();
        let call = transact_call(0x50, c(0x44), 13);
        let e = pool_entry(&call, c(0x44), vec![sac_transfer(0x33, c(0x44), 0x50, 13)]);
        assert_eq!(
            classify(&HostFunction::InvokeContract(call), &[e], &legacy),
            Err(Reject::Forbidden("POOL_NOT_ALLOWED"))
        );
    }

    #[test]
    fn the_passkey_relay_refuses_mainnet() {
        assert!(Policy::for_network("Public Global Stellar Network ; September 2015").is_none());
        assert!(Policy::for_network(crate::relayer::TESTNET_PASSPHRASE)
            .is_some_and(|p| p.passkey.is_some()));
    }
}
