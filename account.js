/**
 * flyai-agent-log/account: Quantum Accounts on Robinhood Chain (QuantumAccount.sol + QuantumAccountFactory.sol). A
 * wallet of one's own where every transaction needs the owner's wallet (msg.sender) AND a post-quantum one-time
 * signature over exactly the calls it runs. It holds ETH, any token and NFTs directly, and runs any calls (payments,
 * swaps, NFT transfers), batched, with one signature.
 *
 *   const qa = new Accounts({ factory });
 *   const at = await qa.accountOf(owner);                   // known before it exists: funds can arrive first
 *   tx = await qa.createTx(phrase, owner);                  // once, from the owner's wallet
 *   p  = await qa.prepareExecute({ phrase, owner, calls })  // signs with key #index; send p.tx from the owner's wallet
 *
 * Keys come from the same 24 words as the vault but under their own domain ("fly.ai QuantumAccount v1|"), so a key of
 * the account and a key of the vault never share a secret (a WOTS signature can reveal a chain's start).
 *
 * ONE KEY SIGNS ONE MESSAGE: keep a prepared call and resend it; never sign different calls with the same index. A
 * valid signature always burns its key on chain, even if its calls fail or it arrives after its deadline.
 */
import { keccak_256 } from "@noble/hashes/sha3.js";
import { CHAIN_ID, RPC, DEFAULT_DEADLINE_SECONDS, keyHash, normalize, phraseValid, sign, verifyKeyHash } from "./vault.js";

/** QuantumAccountFactory on Robinhood Chain (deployed 2026-12-09; accounts are BeaconProxies, upgradable only through the 30-day timelock). */
export const FACTORY = "0x29eb567e01fA5b0b769a350a89ed1203dE552B99";
export const ACCOUNT_DOMAIN = "fly.ai QuantumAccount v1|";

const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => {
  const s = String(h).replace(/^0x/, "");
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`not hex: ${h}`);
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
};
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const k = (b) => keccak_256(b);
const MAX = (1n << 256n) - 1n;
function uint(v, bits = 256) {
  const n = BigInt(v);
  if (n < 0n || n > (bits === 256 ? MAX : (1n << BigInt(bits)) - 1n)) throw new Error(`out of range for uint${bits}: ${v}`);
  return unhex(n.toString(16).padStart(64, "0"));
}
function address(a) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(a))) throw new Error(`not an address: ${a}`);
  return cat(new Uint8Array(12), unhex(a));
}
function b32(h) { const b = unhex(h); if (b.length !== 32) throw new Error(`not 32 bytes: ${h}`); return b; }
const selector = (sig) => k(utf8(sig)).slice(0, 4);
const pad32 = (b) => cat(b, new Uint8Array((32 - (b.length % 32)) % 32));
const words = (data) => { const b = unhex(data); const out = []; for (let i = 0; i < b.length; i += 32) out.push(b.slice(i, i + 32)); return out; };

/** The 32-byte secret every account key comes from (same words as the vault, another domain). */
export function accountSeed(phrase) {
  if (!phraseValid(phrase)) throw new Error("not a valid 24-word quantum phrase");
  return k(utf8(ACCOUNT_DOMAIN + normalize(phrase)));
}
/** QuantumAccount.keyContext(index): verifier and account are both the account. */
export const accountKeyContext = (account, index, { chainId = CHAIN_ID } = {}) =>
  hex(k(cat(uint(chainId), address(account), address(account), uint(index, 64))));
export const accountKey = (phrase, account, index, opts) => keyHash(accountSeed(phrase), index, accountKeyContext(account, index, opts));

/** abi.encode of one Call[] element area: length, offsets, then each (address to, uint256 value, bytes data). */
function encodeCallsArray(calls) {
  const elems = calls.map((c) => {
    const data = unhex(c.data ?? "0x");
    return cat(address(c.to), uint(c.value ?? 0n), uint(96), uint(data.length), pad32(data));
  });
  let off = 32 * calls.length;
  const offsets = elems.map((e) => { const o = uint(off); off += e.length; return o; });
  return cat(uint(calls.length), ...offsets, ...elems);
}
/** keccak256(abi.encode(calls)), as the account computes it. */
export const callsHash = (calls) => hex(k(cat(uint(32), encodeCallsArray(calls))));

const EXECUTE = k(utf8("QuantumAccount.execute"));
const CANCEL = k(utf8("QuantumAccount.cancelRecovery"));
export function executeDigest({ account, index, key, calls, deadline, nextKey, chainId = CHAIN_ID }) {
  return hex(k(cat(EXECUTE, uint(chainId), address(account), address(account), uint(index, 64), b32(key),
    unhex(callsHash(calls)), uint(deadline, 64), b32(nextKey))));
}
export function accountCancelDigest({ account, index, key, deadline, nextKey, chainId = CHAIN_ID }) {
  return hex(k(cat(CANCEL, uint(chainId), address(account), address(account), uint(index, 64), b32(key), uint(deadline, 64), b32(nextKey))));
}

// ---- calls to send from the owner's wallet ----
const tx = (to, data, value = 0n) => ({ to, data: hex(data), value: BigInt(value) });
export const createTx = (factory, key0) => tx(factory, cat(selector("create(bytes32)"), b32(key0)));
export function executeTx(account, { calls, deadline, sig, nextKey }) {
  const callsEnc = encodeCallsArray(calls), sigEnc = cat(uint(sig.length), ...sig.map(b32));
  const head = cat(uint(128), uint(deadline, 64), uint(128 + callsEnc.length), b32(nextKey));
  return tx(account, cat(selector("execute((address,uint256,bytes)[],uint64,bytes32[],bytes32)"), head, callsEnc, sigEnc));
}
export function accountCancelTx(account, { deadline, sig, nextKey }) {
  return tx(account, cat(selector("cancelRecovery(uint64,bytes32[],bytes32)"), uint(deadline, 64), uint(96), b32(nextKey), uint(sig.length), ...sig.map(b32)));
}
export const startAccountRecoveryTx = (account, newKey) => tx(account, cat(selector("startRecovery(bytes32)"), b32(newKey)));
export const finishAccountRecoveryTx = (account) => tx(account, selector("finishRecovery()"));

// ---- call builders for what the account runs ----
export const call = {
  eth: (to, value) => ({ to, value: BigInt(value), data: "0x" }),
  erc20Transfer: (token, to, amount) => ({ to: token, value: 0n, data: hex(cat(selector("transfer(address,uint256)"), address(to), uint(amount))) }),
  erc20Approve: (token, spender, amount) => ({ to: token, value: 0n, data: hex(cat(selector("approve(address,uint256)"), address(spender), uint(amount))) }),
  erc721Send: (collection, from, to, id) => ({ to: collection, value: 0n, data: hex(cat(selector("safeTransferFrom(address,address,uint256)"), address(from), address(to), uint(id))) }),
  erc1155Send: (collection, from, to, id, amount) => ({ to: collection, value: 0n,
    data: hex(cat(selector("safeTransferFrom(address,address,uint256,uint256,bytes)"), address(from), address(to), uint(id), uint(amount), uint(160), uint(0))) }),
};

/** Reads Quantum Accounts and prepares signed calls. */
export class Accounts {
  constructor({ rpc = RPC, factory = FACTORY, chainId = CHAIN_ID } = {}) {
    if (!factory) throw new Error("no Quantum Account factory on this chain yet: pass `factory`");
    Object.assign(this, { rpc, factory, chainId });
  }
  async #rpc(method, params) {
    const res = await fetch(this.rpc, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = await res.json();
    if (j.error) throw new Error(`${method}: ${j.error.message ?? JSON.stringify(j.error)}`);
    return j.result;
  }
  #call(to, data) { return this.#rpc("eth_call", [{ to, data: typeof data === "string" ? data : hex(data) }, "latest"]); }
  async now() { return BigInt((await this.#rpc("eth_getBlockByNumber", ["latest", false])).timestamp); }
  /** The account of `owner`, whether or not it exists yet. */
  async accountOf(owner) { return "0x" + (await this.#call(this.factory, cat(selector("accountOf(address)"), address(owner)))).slice(-40); }
  async exists(account) { const c = await this.#rpc("eth_getCode", [account, "latest"]); return c && c !== "0x"; }
  /** { exists, owner, key, index, recoveryAt, recoveryKey } of `account`. */
  async state(account) {
    if (!(await this.exists(account))) return { exists: false, owner: null, key: "0x" + "00".repeat(32), index: 0n, recoveryAt: 0, recoveryKey: "0x" + "00".repeat(32) };
    const read = (sig) => this.#call(account, selector(sig));
    const [o, kk, i, r, rk] = await Promise.all([read("owner()"), read("key()"), read("index()"), read("recoveryAt()"), read("recoveryKey()")]);
    return { exists: true, owner: "0x" + o.slice(-40), key: kk, index: BigInt(i), recoveryAt: Number(BigInt(r)), recoveryKey: rk };
  }
  async remoteExecuteDigest(account, { calls, deadline, nextKey }) {
    const callsEnc = encodeCallsArray(calls);
    return this.#call(account, cat(selector("executeDigest((address,uint256,bytes)[],uint64,bytes32)"), uint(96), uint(deadline, 64), b32(nextKey), callsEnc));
  }
  async remoteCancelDigest(account, { deadline, nextKey }) {
    return this.#call(account, cat(selector("cancelDigest(uint64,bytes32)"), uint(deadline, 64), b32(nextKey)));
  }
  /** The create call for `owner`'s account, with key #0 of `phrase` under the account's (future) address. */
  async createTx(phrase, owner) {
    const at = await this.accountOf(owner);
    return { account: at, tx: createTx(this.factory, accountKey(phrase, at, 0, { chainId: this.chainId })) };
  }
  async #unlock(phrase, owner) {
    const account = await this.accountOf(owner);
    const s = await this.state(account);
    if (!s.exists) throw new Error("this wallet has no Quantum Account yet: create it first");
    if (s.owner.toLowerCase() !== owner.toLowerCase()) throw new Error("this wallet isn't the account's owner");
    const seed = accountSeed(phrase);
    if (keyHash(seed, s.index, accountKeyContext(account, s.index, { chainId: this.chainId })) !== s.key)
      throw new Error(`this phrase isn't the account's current key (key #${s.index + 1n})`);
    return { account, s, seed };
  }
  async phraseMatches(phrase, owner) {
    const account = await this.accountOf(owner), s = await this.state(account);
    return s.exists && phraseValid(phrase) && accountKey(phrase, account, s.index, { chainId: this.chainId }) === s.key;
  }
  #signed(account, s, seed, local, remote) {
    if (local !== remote) throw new Error("the account computes a different digest: refusing to sign");
    const ctx = accountKeyContext(account, s.index, { chainId: this.chainId });
    const sig = sign(seed, s.index, ctx, local);
    if (verifyKeyHash(ctx, local, sig) !== s.key) throw new Error("signature check failed");
    return sig;
  }
  /** Sign `calls` with the current key. Send `tx` from the owner's wallet. SIGNS ONCE PER KEY: keep it and resend it. */
  async prepareExecute({ phrase, owner, calls, deadline }) {
    const { account, s, seed } = await this.#unlock(phrase, owner);
    const dl = BigInt(deadline ?? (await this.now()) + BigInt(DEFAULT_DEADLINE_SECONDS));
    const nextKey = keyHash(seed, s.index + 1n, accountKeyContext(account, s.index + 1n, { chainId: this.chainId }));
    const norm = calls.map((c) => ({ to: c.to, value: BigInt(c.value ?? 0n), data: c.data ?? "0x" }));
    const digest = executeDigest({ account, index: s.index, key: s.key, calls: norm, deadline: dl, nextKey, chainId: this.chainId });
    const sig = this.#signed(account, s, seed, digest, await this.remoteExecuteDigest(account, { calls: norm, deadline: dl, nextKey }));
    return { kind: "execute", owner, account, index: s.index, key: s.key, digest, deadline: dl, nextKey, tx: executeTx(account, { calls: norm, deadline: dl, sig, nextKey }) };
  }
  async prepareCancelRecovery({ phrase, owner, deadline }) {
    const { account, s, seed } = await this.#unlock(phrase, owner);
    if (!s.recoveryAt) throw new Error("no recovery is pending");
    const dl = BigInt(deadline ?? (await this.now()) + BigInt(DEFAULT_DEADLINE_SECONDS));
    const nextKey = keyHash(seed, s.index + 1n, accountKeyContext(account, s.index + 1n, { chainId: this.chainId }));
    const digest = accountCancelDigest({ account, index: s.index, key: s.key, deadline: dl, nextKey, chainId: this.chainId });
    const sig = this.#signed(account, s, seed, digest, await this.remoteCancelDigest(account, { deadline: dl, nextKey }));
    return { kind: "cancelRecovery", owner, account, index: s.index, key: s.key, digest, deadline: dl, nextKey, tx: accountCancelTx(account, { deadline: dl, sig, nextKey }) };
  }
  /** The account's quantumVersion() (1 if it has none). 2 = skipExecute, and recovery moves to the next index. */
  async version(account) {
    try { return Number(BigInt(await this.#call(account, selector("quantumVersion()")))); } catch { return 1; }
  }
  /** Lost the phrase: a key of a NEW phrase, and the call to start a 30-day recovery from the owner's wallet. On a v2
   *  account a finished recovery moves to the next index (0.14.6, ERC-8499 review), so the key is for index + 1. */
  async prepareRecovery({ newPhrase, owner }) {
    const account = await this.accountOf(owner), s = await this.state(account);
    if (!s.exists) throw new Error("this wallet has no Quantum Account yet");
    const at = (await this.version(account)) >= 2 ? s.index + 1n : s.index;
    const key = accountKey(newPhrase, account, at, { chainId: this.chainId });
    return { kind: "startRecovery", owner, account, index: at, key, tx: startAccountRecoveryTx(account, key) };
  }
}
