/**
 * flyai-agent-log/agent-core: the Agent for any JavaScript runtime (browsers included). State (the one-time-key journal,
 * day logs) goes through a `store` with read(name) and write(name, text): `localStorageStore()` in a browser, a file
 * store in Node (flyai-agent-log/agent, which also has Agent.fromEnv). Everything else is the same as there.
 *
 * flyai-agent-log/agent: one object for an AI agent on Robinhood Chain. Its wallet sends its own transactions, its
 * tokens sit in fly.ai's Quantum Vault (wallet AND post-quantum one-time key to take anything out), and its trades go
 * into a post-quantum signed daily log (ERC-8547) checked by fly.ai's validators.
 *
 *   const agent = Agent.fromEnv();                 // FLYAI_AGENT_KEY (+ FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID)
 *   await agent.setupVault();                      // once: makes a 24-word phrase if there is none, registers key #0
 *   await agent.deposit("FLYAI", "250000");        // approves if needed, then deposits
 *   await agent.withdraw("FLYAI", "1000");         // back to the agent's wallet: signs with the next one-time key
 *   await agent.pay("USDG", "5", "0xRecipient");   // straight from the vault to someone else
 *   await agent.status();
 *
 * ONE KEY SIGNS ONE MESSAGE. Every signed call is written to the journal (state dir, pending.json) BEFORE any node
 * sees it. If it doesn't get mined, the same call is sent again; a different one is never signed with that key.
 *
 * Amounts are decimal strings in token units ("1.5") or bigints in base units (1500000000000000000n).
 */
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { gcm } from "@noble/ciphers/aes.js";
import { CHAIN_ID, RPC, TOKENS, VAULT, Vault, approveTx, depositEthTx, depositTx, finishRecoveryTx, newPhrase, phraseValid, seedOf, setupTx } from "./vault.js";
import { Client, SERVER, generateKey, signDay, tradeLine } from "./index.js";
import { Accounts, call as acall, finishAccountRecoveryTx } from "./account.js";

const ZERO_KEY = /^0x0{64}$/;
const hex = (b) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => {
  const s = String(h).replace(/^0x/, "");
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`not hex: ${h}`);
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
};
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const json = (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x), 2);
const plain = (v) => JSON.parse(json(v));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a));
/** Relay's API (swaps). */
export const RELAY = "https://api.relay.link";
/** FreshnessRegistry on Robinhood Chain (reserve-then-sign; deployed 2026-12-09, proxy behind the 30-day timelock, Sourcify exact) */
export const FRESHNESS_REGISTRY = "0xd9f75599CAaE8eD8F7dAd216CB989C35F64c00F8";
const FRESHNESS_REGISTRY_BLOCK = 134_129_249;   // its first block on Robinhood Chain
// Reserved(address indexed owner, address indexed target, uint64 indexed index, bytes32 key, bytes32 digest, uint64 deadline)
const RESERVED_TOPIC = "0x08a7a7f78ec72220ff133105e49a491db8ee8b7bf21daf00e1ff545d6ff0663a";
const RESERVE_SEL = "090d7d19";        // reserve(address,uint64,bytes32,bytes32,uint64): target, index, key, digest, deadline
const RESERVATION_SEL = "e460194d";    // reservation(address,address,uint64,bytes32): owner, target, index, key
const word = (v) => (typeof v === "string" && v.startsWith("0x") && v.length === 42 ? v.slice(2).toLowerCase().padStart(64, "0") : BigInt(v).toString(16).padStart(64, "0"));
/** An ABI-encoded string return (or a bytes32 one, as some old tokens give). */
function abiString(r) {
  const h = String(r ?? "0x").slice(2);
  if (h.length === 64) return new TextDecoder().decode(unhex(h).filter((b) => b !== 0));
  if (h.length < 128) return "";
  const off = Number(BigInt("0x" + h.slice(0, 64))) * 2, len = Number(BigInt("0x" + h.slice(off, off + 64)));
  return new TextDecoder().decode(unhex(h.slice(off + 64, off + 64 + len * 2)));
}

// ---- RLP and EIP-1559 transactions (all a wallet needs) ----

function bytesOfInt(n) {
  n = BigInt(n);
  if (n < 0n) throw new Error("negative");
  if (n === 0n) return new Uint8Array();
  let h = n.toString(16); if (h.length % 2) h = "0" + h;
  return unhex(h);
}
function rlpLen(len, offset) {
  if (len < 56) return Uint8Array.of(offset + len);
  const l = bytesOfInt(len);
  return cat(Uint8Array.of(offset + 55 + l.length), l);
}
export function rlp(x) {
  if (Array.isArray(x)) { const body = cat(...x.map(rlp)); return cat(rlpLen(body.length, 0xc0), body); }
  const b = x instanceof Uint8Array ? x : typeof x === "bigint" || typeof x === "number" ? bytesOfInt(x) : unhex(x);
  if (b.length === 1 && b[0] < 0x80) return b;
  return cat(rlpLen(b.length, 0x80), b);
}
/** The address of a secp256k1 private key. */
export function addressOf(privateKey) {
  const pub = secp256k1.getPublicKey(unhex(privateKey), false);
  return checksum(hex(keccak_256(pub.slice(1)).slice(12)));
}
export function checksum(a) {
  const s = String(a).toLowerCase().replace(/^0x/, "");
  const h = hex(keccak_256(new TextEncoder().encode(s))).slice(2);
  return "0x" + [...s].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join("");
}
/** EIP-191 personal_sign of `text`: 65 bytes r || s || v (v = 27 or 28), as wallets return it. */
export function signMessage(text, privateKey) {
  const m = new TextEncoder().encode(String(text));
  const hash = keccak_256(cat(new TextEncoder().encode(`Ethereum Signed Message:
${m.length}`), m));
  const sig = secp256k1.sign(hash, unhex(privateKey), { prehash: false, format: "recovered", lowS: true });
  return hex(cat(sig.slice(1, 65), Uint8Array.of(27 + sig[0])));
}
/** Sign an EIP-1559 transaction: returns the raw transaction (0x02…) ready for eth_sendRawTransaction. */
export function signTransaction(t, privateKey) {
  const fields = [BigInt(t.chainId), BigInt(t.nonce), BigInt(t.maxPriorityFeePerGas), BigInt(t.maxFeePerGas), BigInt(t.gas),
    unhex(t.to), BigInt(t.value ?? 0n), unhex(t.data ?? "0x"), []];
  const hash = keccak_256(cat(Uint8Array.of(2), rlp(fields)));
  const sig = secp256k1.sign(hash, unhex(privateKey), { prehash: false, format: "recovered", lowS: true });
  const recovery = sig[0], r = sig.slice(1, 33), s = sig.slice(33, 65);
  return hex(cat(Uint8Array.of(2), rlp([...fields, BigInt(recovery), BigInt(hex(r)), BigInt(hex(s))])));
}

// ---- a small JSON-RPC client ----

class Rpc {
  constructor(url) { this.url = url; }
  async call(method, params = []) {
    const res = await fetch(this.url, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = await res.json();
    if (j.error) { const e = new Error(`${method}: ${j.error.message ?? JSON.stringify(j.error)}`); e.data = j.error.data; throw e; }
    return j.result;
  }
}

/** A wallet from a private key: sends EIP-1559 transactions on its own. */
export class KeyWallet {
  constructor(privateKey, { rpc = RPC, chainId = CHAIN_ID } = {}) {
    if (!/^(0x)?[0-9a-fA-F]{64}$/.test(String(privateKey))) throw new Error("the private key is 32 bytes of hex");
    this.#key = String(privateKey).startsWith("0x") ? privateKey : "0x" + privateKey;
    this.address = addressOf(this.#key);
    this.rpc = new Rpc(rpc);
    this.chainId = chainId;
  }
  #key;
  async signMessage(text) { return signMessage(text, this.#key); }
  async sendTransaction({ to, data = "0x", value = 0n, gas }) {
    const [nonce, gasPrice, tip] = await Promise.all([
      this.rpc.call("eth_getTransactionCount", [this.address, "pending"]),
      this.rpc.call("eth_gasPrice"),
      this.rpc.call("eth_maxPriorityFeePerGas").catch(() => "0x0"),
    ]);
    const call = { from: this.address, to, data, value: "0x" + BigInt(value).toString(16) };
    const est = gas ?? BigInt(await this.rpc.call("eth_estimateGas", [call]));
    const raw = signTransaction({ chainId: this.chainId, nonce: BigInt(nonce), maxPriorityFeePerGas: BigInt(tip),
      maxFeePerGas: BigInt(gasPrice) * 2n + BigInt(tip), gas: (BigInt(est) * 13n) / 10n, to, value: BigInt(value), data }, this.#key);
    return this.rpc.call("eth_sendRawTransaction", [raw]);
  }
}

// ---- the signing record, encrypted under the 24 words ----

const RECORD_TAG = new TextEncoder().encode("fly.ai QuantumVault journal v1|");
const b64u = (b) => { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const unb64u = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
/** The AES-256 key that seals a vault's signing record: keccak256("fly.ai QuantumVault journal v1|" || seed). */
export const recordKey = (phrase) => keccak_256(cat(RECORD_TAG, seedOf(phrase)));
/** Seal a record object: "fqj1." + base64url(iv(12) || AES-256-GCM ciphertext || tag(16)). */
export function sealRecord(record, phrase) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  return "fqj1." + b64u(cat(iv, gcm(recordKey(phrase), iv).encrypt(new TextEncoder().encode(JSON.stringify(record)))));
}
export function openRecord(blob, phrase) {
  if (!String(blob).startsWith("fqj1.")) throw new Error("not a vault signing record (fqj1.…)");
  const raw = unb64u(String(blob).slice(5).trim());
  try { return JSON.parse(new TextDecoder().decode(gcm(recordKey(phrase), raw.slice(0, 12)).decrypt(raw.slice(12)))); }
  catch { throw new Error("this record wasn't sealed with these 24 words"); }
}

/** Thrown when this device can't prove the vault's current one-time key is unused. */
export class NoRecordError extends Error {
  constructor(index) {
    super(`this device has no record of one-time key #${index + 1}: another device with the same 24 words may already have `
      + "signed with it. A restored record (restoreRecord / importRecord) lets this device send a signed call it holds again, but "
      + "never sign a new one: a backup can't prove it is the latest. Send the waiting call, or start a recovery. Only if you are "
      + "sure no other device signed anything that wasn't mined, call trustCurrentKey().");
    this.code = "no-record"; this.index = index;
  }
}

// ---- where state lives ----

/** In memory only (lost on exit): fine for tests, NOT for real withdrawals. */
export function memoryStore() {
  const m = new Map();
  return { read: (name) => (m.has(name) ? m.get(name) : null), write: (name, text) => { m.set(name, text); }, where: (name) => `memory:${name}` };
}
/** A browser's localStorage, under `prefix`. */
export function localStorageStore(prefix = "flyai-agent:") {
  return { read: (name) => globalThis.localStorage.getItem(prefix + name), write: (name, text) => globalThis.localStorage.setItem(prefix + name, text),
    where: (name) => `localStorage ${prefix}${name}` };
}

// ---- account mode: a Quantum Account behind the same interface the Agent uses for the vault ----

const EXECUTION_FAILED = hex(keccak_256(new TextEncoder().encode("ExecutionFailed(uint64,bytes32,bytes)")));
const SIGNED_TOO_LATE = hex(keccak_256(new TextEncoder().encode("SignedTooLate(uint64,uint64)")));
/** The reason inside ExecutionFailed(index, callsHash, bytes reason): CallFailed(i, inner) -> the inner Error(string) if any. */
function revertText(data) {
  try {
    const h = String(data).slice(2), off = Number(BigInt("0x" + h.slice(64, 128))) * 2, len = Number(BigInt("0x" + h.slice(off, off + 64)));
    let r = h.slice(off + 64, off + 64 + len * 2);
    if (r.startsWith("a51d2e75" /* CallFailed(uint256,bytes) */.slice(0, 8)) || r.length > 8) {
      const callIndex = r.length >= 72 ? Number(BigInt("0x" + r.slice(8, 72))) : null;
      const s = r.indexOf("08c379a0");                         // Error(string) somewhere inside
      if (s >= 0) { const t = r.slice(s + 8); const l = Number(BigInt("0x" + t.slice(64, 128))); return `call ${callIndex ?? "?"}: ` + new TextDecoder().decode(unhex(t.slice(128, 128 + l * 2))); }
      return `call ${callIndex ?? "?"} reverted`;
    }
    return "reverted";
  } catch { return "reverted"; }
}

class AccountBackend {
  constructor(accounts, owner, rpc) { Object.assign(this, { accounts, owner, rpc, chainId: accounts.chainId, vault: null, kind: "account" }); }
  async ready() { if (!this.vault) this.vault = checksum(await this.accounts.accountOf(this.owner)); return this.vault; }
  async account() { await this.ready(); return this.accounts.state(this.vault); }
  now() { return this.accounts.now(); }
  async balances(_owner, tokens = Object.values(TOKENS)) {
    await this.ready();
    const out = {};
    for (const t of tokens) out[t] = t === TOKENS.ETH ? BigInt(await this.rpc.call("eth_getBalance", [this.vault, "latest"]))
      : BigInt((await this.rpc.call("eth_call", [{ to: t, data: "0x70a08231" + this.vault.slice(2).toLowerCase().padStart(64, "0") }, "latest"])) || "0x0");
    return out;
  }
  async minFlyaiForOthers() { return 0n; }
  phraseMatches(phrase, owner) { return this.accounts.phraseMatches(phrase, owner); }
  prepareCancelRecovery(a) { return this.accounts.prepareCancelRecovery(a); }
  prepareRecovery(a) { return this.accounts.prepareRecovery(a); }
}

// ---- the agent ----

const DECIMALS = { [TOKENS.ETH]: 18, [TOKENS.FLYAI.toLowerCase()]: 18, [TOKENS.USDG.toLowerCase()]: 6, [TOKENS.NVDA.toLowerCase()]: 18 };

export class Agent {
  /**
   * @param o.privateKey  the agent wallet's key (or pass `wallet`: anything with `address` and `sendTransaction({to,data,value})` → hash)
   * @param o.phrase      the 24-word quantum phrase (else read from the store's vault-phrase.txt; setupVault makes one)
   * @param o.logSeed     32-byte hex seed of the agent's ML-DSA-65 log key (for recordTrade / submitDay)
   * @param o.agentId     the agent's ERC-8004 id (for submitDay)
   * @param o.store       where the journal, day logs and a made phrase live: { read(name), write(name, text) }
   * @param o.backup      where the sealed signing record is copied BEFORE any signature leaves this device:
   *                      { save(blob), load() } (e.g. flyaiBackup(agent), or your own). Optional, but without it a
   *                      vault restored on another device can't sign until the record is brought over.
   */
  constructor({ privateKey, wallet, phrase, logSeed, agentId, store, backup, account, freshness, rpc = RPC, vault = VAULT, chainId = CHAIN_ID, server = SERVER, relay = RELAY } = {}) {
    this.wallet = wallet ?? (privateKey ? new KeyWallet(privateKey, { rpc, chainId }) : null);
    if (!this.wallet?.address || typeof this.wallet.sendTransaction !== "function") throw new Error("give privateKey, or a wallet with address and sendTransaction");
    this.address = checksum(this.wallet.address);
    this.rpc = new Rpc(rpc);
    this.#opts = { rpc, vault, chainId, server, relay };
    // account mode (`account: { factory }`): the agent's assets live in its own Quantum Account, not the shared vault
    this.mode = account ? "account" : "vault";
    if (account) {
      this.accounts = new Accounts({ rpc, chainId, factory: account.factory ?? account });
      this.vault = new AccountBackend(this.accounts, this.address, this.rpc);
    } else this.vault = new Vault({ rpc, vault, chainId });
    if (!store || typeof store.read !== "function" || typeof store.write !== "function") throw new Error("give a store with read(name) and write(name, text)");
    this.store = store;
    this.backup = backup ?? null;
    // reserve-then-sign (0.12.0, optional): freshness from the chain instead of this device's own memory
    // finality (0.13.0, from an independent review): "receipt" = N blocks on top (trusts the sequencer), "safe" = its
    // batch is on the parent chain (Nitro's safe tag, minutes), "finalized" = that parent block is final (longer)
    this.freshness = freshness ? { registry: typeof freshness === "string" ? freshness : (freshness.registry ?? FRESHNESS_REGISTRY),
      // taken as given and checked below, never converted (0.14.1, from the phase 5 review: Number() let "3000" through)
      // only a missing setting gets its default; null is refused, as in Python
      confirmations: freshness.confirmations === undefined ? 2 : freshness.confirmations, finality: freshness.finality === undefined ? "receipt" : freshness.finality,
      timeoutMs: freshness.timeoutMs ?? null, pollMs: freshness.pollMs === undefined ? 3000 : freshness.pollMs,
      // where to start reading the registry's Reserved events (0.14.3): its first block, known for the default registry
      fromBlock: freshness.fromBlock === undefined
        ? (String(typeof freshness === "string" ? freshness : (freshness.registry ?? FRESHNESS_REGISTRY)).toLowerCase() === FRESHNESS_REGISTRY.toLowerCase() ? FRESHNESS_REGISTRY_BLOCK : 0)
        : freshness.fromBlock } : null;
    if (this.freshness && !this.freshness.registry) throw new Error("freshness: no FreshnessRegistry on this chain yet: pass { registry }");
    if (this.freshness && !["receipt", "safe", "finalized"].includes(this.freshness.finality))
      throw new Error('freshness.finality is "receipt", "safe" or "finalized"');
    // 0.14.0 (phase 4 review): settings checked, not coerced
    if (this.freshness) {
      const { confirmations: c, timeoutMs: t, pollMs: p } = this.freshness;
      if (!Number.isSafeInteger(c) || c < 0) throw new Error("freshness.confirmations is a whole number, 0 or more");
      if (!(typeof p === "number" && Number.isFinite(p) && p > 0)) throw new Error("freshness.pollMs is a number of milliseconds above 0");
      if (t !== null && !(typeof t === "number" && Number.isFinite(t) && t > 0)) throw new Error("freshness.timeoutMs is a number of milliseconds above 0 (or leave it out)");
      if (!Number.isSafeInteger(this.freshness.fromBlock) || this.freshness.fromBlock < 0) throw new Error("freshness.fromBlock is a block number, 0 or more");
    }
    this.relay = relay;
    this.agentId = agentId === undefined || agentId === null || agentId === "" ? null : Number(agentId);
    this.#phrase = phrase ?? null;
    this.#logSeed = logSeed ?? null;
    this.client = new Client(server);
  }
  #phrase; #logSeed; #opts;
  /** Account mode: resolves the account's address (known before it exists). Call it before exportRecord/importRecord. */
  async ready() { if (this.mode === "account") await this.vault.ready(); return this; }
  /** Where the agent's protected assets are: its Quantum Account (account mode) or the shared vault. */
  get holder() { return this.mode === "account" ? this.vault.vault : this.vault.vault; }

  // ---- state ----
  #where(name) { return this.store.where ? this.store.where(name) : name; }
  #read(name, fallback) { const t = this.store.read(name); return t === null || t === undefined ? fallback : JSON.parse(t); }
  #write(name, v) { this.store.write(name, json(v) + "\n"); }
  #phraseOrNull() {
    if (this.#phrase) return this.#phrase;
    const t = this.store.read("vault-phrase.txt");
    if (t === null || t === undefined) return null;
    const p = String(t).trim();
    if (!phraseValid(p)) throw new Error(`${this.#where("vault-phrase.txt")} isn't a valid 24-word phrase`);
    return (this.#phrase = p);
  }
  #needPhrase() {
    const p = this.#phraseOrNull();
    if (!p) throw new Error("no quantum phrase: run setupVault() first, or set FLYAI_VAULT_PHRASE");
    return p;
  }

  // ---- tokens and amounts ----
  /** "FLYAI" | "ETH" | "USDG" | "NVDA" | an address → the address. */
  token(t) {
    const a = TOKENS[String(t).toUpperCase()] ?? t;
    if (!isAddr(a)) throw new Error(`unknown token ${t}: use FLYAI, ETH, USDG, NVDA or an address`);
    return a;
  }
  async decimals(token) {
    const known = DECIMALS[token.toLowerCase()];
    if (known !== undefined) return known;
    return Number(BigInt(await this.rpc.call("eth_call", [{ to: token, data: "0x313ce567" }, "latest"])));
  }
  async units(token, amount) {
    if (typeof amount === "bigint") return amount;
    const d = await this.decimals(token);
    const [w, f = ""] = String(amount).replace(/[,_]/g, "").split(".");
    if (!/^\d*$/.test(w) || !/^\d*$/.test(f) || (w + f) === "" || f.length > d) throw new Error(`not an amount: ${amount}`);
    const n = BigInt(w || "0") * 10n ** BigInt(d) + BigInt((f + "0".repeat(d)).slice(0, d) || "0");
    if (n === 0n) throw new Error("amount is zero");
    return n;
  }
  async format(token, n) {
    const d = await this.decimals(token), s = n.toString().padStart(d + 1, "0");
    const f = s.slice(s.length - d).replace(/0+$/, "");
    return s.slice(0, s.length - d) + (f ? "." + f : "");
  }

  // ---- sending ----
  /** Send a call from the agent's wallet and wait for it. Throws if it reverts. */
  async send(tx, { wait = true, timeoutMs = 120_000 } = {}) {
    const hash = await this.wallet.sendTransaction({ to: tx.to, data: tx.data, value: BigInt(tx.value ?? 0n) });
    if (!wait) return { hash };
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const r = await this.rpc.call("eth_getTransactionReceipt", [hash]);
      if (r) {
        if (r.status !== "0x1") { const e = new Error(`transaction ${hash} reverted`); e.hash = hash; throw e; }
        return { hash, block: Number(BigInt(r.blockNumber)) };
      }
      await sleep(1000);
    }
    const e = new Error(`transaction ${hash} not mined after ${timeoutMs / 1000}s`); e.hash = hash; throw e;
  }
  async ethBalance() { return BigInt(await this.rpc.call("eth_getBalance", [this.address, "latest"])); }

  // ---- the wallet itself: balances, sending tokens and NFTs, swapping ----
  /** Balance of `token` in a wallet (default: the agent's), in base units. ETH is "ETH" or address 0. */
  async balanceOf(token, who = this.address) {
    const t = this.token(token);
    if (t === TOKENS.ETH) return BigInt(await this.rpc.call("eth_getBalance", [who, "latest"]));
    return BigInt(await this.#ethCall(t, "0x70a08231" + word(who)));
  }
  async #ethCall(to, data) { const r = await this.rpc.call("eth_call", [{ to, data }, "latest"]); return r === "0x" ? "0x0" : r; }
  /** { address, name, symbol, decimals } of an ERC-20 (or ETH). */
  async tokenInfo(token) {
    const t = this.token(token);
    if (t === TOKENS.ETH) return { address: t, name: "Ether", symbol: "ETH", decimals: 18 };
    const [name, symbol, decimals] = await Promise.all([
      this.rpc.call("eth_call", [{ to: t, data: "0x06fdde03" }, "latest"]).then(abiString).catch(() => ""),
      this.rpc.call("eth_call", [{ to: t, data: "0x95d89b41" }, "latest"]).then(abiString).catch(() => ""),
      this.decimals(t).catch(() => null)]);
    if (decimals === null || (!symbol && !name)) throw new Error(`${t} doesn't look like an ERC-20 token`);
    return { address: checksum(t), name, symbol, decimals };
  }
  /** Send ETH or an ERC-20 from the agent's wallet (not the vault). */
  async transfer(token, amount, to) {
    if (!isAddr(to)) throw new Error(`not an address: ${to}`);
    const t = this.token(token), n = await this.units(t, amount), have = await this.balanceOf(t);
    if (have < n) throw new Error(`the wallet holds ${await this.format(t, have)}, less than ${await this.format(t, n)}`);
    const tx = t === TOKENS.ETH ? { to, data: "0x", value: n } : { to: t, data: "0xa9059cbb" + word(to) + word(n), value: 0n };
    return { ...(await this.send(tx)), token: t, amount: n, to };
  }
  /** Is `collection` an ERC-1155 (else it's treated as ERC-721)? */
  async isErc1155(collection) {
    try { return BigInt(await this.#ethCall(collection, "0x01ffc9a7" + "d9b67a26".padEnd(64, "0"))) === 1n; } catch { return false; }
  }
  /** Send an NFT from the agent's wallet: ERC-721, or `amount` of an ERC-1155 id. Uses the safe transfer functions. */
  async sendNft(collection, id, to, amount = 1n) {
    if (!isAddr(collection) || !isAddr(to)) throw new Error("collection and to are addresses");
    const tokenId = BigInt(id), n = BigInt(amount);
    if (this.mode === "account") {                                   // from the account, signed with a one-time key
      await this.ready();
      const from = this.vault.vault;
      if (await this.isErc1155(collection)) {
        const have = BigInt(await this.#ethCall(collection, "0x00fdd58e" + word(from) + word(tokenId)));
        if (have < n) throw new Error(`the account holds ${have} of id ${tokenId}`);
        return { ...(await this.execute([acall.erc1155Send(collection, from, to, tokenId, n)], { label: "nft" })), standard: "ERC-1155", collection, id: tokenId, amount: n, to };
      }
      const owner = "0x" + (await this.#ethCall(collection, "0x6352211e" + word(tokenId))).slice(-40);
      if (owner.toLowerCase() !== from.toLowerCase()) throw new Error(`the account doesn't own #${tokenId} of ${collection}`);
      return { ...(await this.execute([acall.erc721Send(collection, from, to, tokenId)], { label: "nft" })), standard: "ERC-721", collection, id: tokenId, to };
    }
    if (await this.isErc1155(collection)) {
      const have = BigInt(await this.#ethCall(collection, "0x00fdd58e" + word(this.address) + word(tokenId)));
      if (have < n) throw new Error(`the wallet holds ${have} of id ${tokenId}`);
      const data = "0xf242432a" + word(this.address) + word(to) + word(tokenId) + word(n) + word(0xa0n) + word(0n);
      return { ...(await this.send({ to: collection, data, value: 0n })), standard: "ERC-1155", collection, id: tokenId, amount: n, to };
    }
    const owner = "0x" + (await this.#ethCall(collection, "0x6352211e" + word(tokenId))).slice(-40);
    if (owner.toLowerCase() !== this.address.toLowerCase()) throw new Error(`the wallet doesn't own #${tokenId} of ${collection}`);
    const data = "0x42842e0e" + word(this.address) + word(to) + word(tokenId);
    return { ...(await this.send({ to: collection, data, value: 0n })), standard: "ERC-721", collection, id: tokenId, to };
  }

  /**
   * A swap quote on Robinhood Chain through Relay (https://relay.link): `amount` of `from` into `to`. Nothing is sent.
   * `appFee`: { recipient, bps } to take a fee for your app (optional).
   */
  async quoteSwap(from, to, amount, { appFee } = {}) {
    const tin = this.token(from), tout = this.token(to), n = await this.units(tin, amount);
    const who = this.mode === "account" ? await this.ready().then(() => this.vault.vault) : this.address;   // who pays and gets
    const r = await fetch(this.relay + "/quote", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ user: who, recipient: who, originChainId: this.vault.chainId, destinationChainId: this.vault.chainId,
        originCurrency: tin, destinationCurrency: tout, amount: n.toString(), tradeType: "EXACT_INPUT",
        ...(appFee ? { appFees: [{ recipient: appFee.recipient, fee: String(appFee.bps) }] } : {}) }) });
    const q = await r.json();
    if (!r.ok || !q.steps) throw new Error(`no swap route: ${q.message ?? r.status}`);
    const out = q.details?.currencyOut ?? {};
    return { from: tin, to: tout, amountIn: n, amountOut: BigInt(out.amount ?? 0), amountOutText: out.amountFormatted ?? null,
      minOut: out.minimumAmount ? BigInt(out.minimumAmount) : null, fees: q.fees ?? null, quote: q, at: Date.now(), appFee: appFee ?? null };
  }
  /**
   * Swap through Relay. Every transaction in the quote is checked (only Relay's contracts, only the input token
   * approved) before it's sent. Relay's routes are short-lived: a `quoted` quote (from quoteSwap, shown to a user) older
   * than 10 seconds is fetched again, and the swap is refused if the new one gives more than `maxDrop` (default 1%)
   * less than the one shown.
   */
  async swap(from, to, amount, opts = {}) {
    let q = opts.quoted ?? (await this.quoteSwap(from, to, amount, opts));
    if (opts.quoted && Date.now() - (q.at ?? 0) > 10_000) {
      const fresh = await this.quoteSwap(q.from, q.to, q.amountIn, { appFee: q.appFee ?? opts.appFee });
      const floor = (q.amountOut * BigInt(Math.round((1 - (opts.maxDrop ?? 0.01)) * 10_000))) / 10_000n;
      if (fresh.amountOut < floor) throw new Error(`the price moved: you'd now get ${fresh.amountOutText} instead of ${q.amountOutText}. Get a new quote`);
      q = fresh;
    }
    const txs = await this.#checkRelay(q);
    if (this.mode === "account") {                                   // the whole route in one signed execute
      const r = await this.execute(txs.map((t) => ({ to: t.to, value: t.value, data: t.data })), { label: "swap" });
      return { hashes: [r.hash], keyIndex: r.keyIndex, from: q.from, to: q.to, amountIn: q.amountIn, amountOut: q.amountOut, amountOutText: q.amountOutText };
    }
    const hashes = [];
    for (const tx of txs) {
      try { hashes.push((await this.send(tx)).hash); } catch (e) {
        if (!/execution reverted|reverted/.test(String(e.message))) throw e;
        throw new Error(`the swap would fail on chain right now (the price moved, or the route expired): get a new quote${hashes.length ? " (the approve went through)" : ""}`);
      }
    }
    const id = q.quote.steps?.[0]?.requestId ?? null;
    let status = null;
    // same-chain swaps settle in the transaction itself; Relay's status is a courtesy, read for a few seconds only
    for (let i = 0; id && i < 4; i++) {
      status = (await (await fetch(`${this.relay}/intents/status/v2?requestId=${id}`)).json().catch(() => ({}))).status ?? null;
      if (status === "success" || status === "failure" || status === "refund") break;
      await sleep(2000);
    }
    return { hashes, requestId: id, status, from: q.from, to: q.to, amountIn: q.amountIn, amountOut: q.amountOut, amountOutText: q.amountOutText };
  }
  async #checkRelay(q) {
    const chains = (await (await fetch(this.relay + "/chains")).json()).chains ?? [];
    const c = chains.find((x) => Number(x.id) === this.vault.chainId);
    if (!c) throw new Error("Relay doesn't list this chain");
    const k = c.contracts ?? {};
    const calls = new Set([k.approvalProxy, k.erc20Router, k.relayReceiver, ...Object.values(k.v3 ?? {}),
      ...Object.values(c.protocol ?? {}).map((v) => v?.depository)].filter(Boolean).map((a) => a.toLowerCase()));
    const solvers = new Set((c.solverAddresses ?? []).map((a) => a.toLowerCase()));
    const nativeIn = q.from === TOKENS.ETH, txs = [];
    for (const step of q.quote.steps) {
      if (step.kind !== "transaction") throw new Error(`unexpected swap step: ${step.kind}`);
      for (const it of step.items ?? []) {
        const d = it.data ?? {}, toAddr = String(d.to ?? "").toLowerCase(), data = String(d.data ?? "0x"), value = BigInt(d.value ?? 0);
        if (Number(d.chainId ?? this.vault.chainId) !== this.vault.chainId) throw new Error("the swap has a transaction on another chain");
        if (value > (nativeIn ? q.amountIn : 0n)) throw new Error("the swap would send more ETH than you pay");
        if (data.slice(0, 10).toLowerCase() === "0x095ea7b3") {
          const spender = "0x" + data.slice(34, 74).toLowerCase(), allowance = BigInt("0x" + data.slice(74, 138));
          if (toAddr !== q.from.toLowerCase() || !calls.has(spender) || allowance > q.amountIn) throw new Error("the swap asks for an unexpected approve");
        } else if (!calls.has(toAddr) && !(solvers.has(toAddr) && data === "0x" && nativeIn)) {
          throw new Error(`the swap calls ${toAddr}, not one of Relay's contracts`);
        }
        txs.push({ to: d.to, data, value });
      }
    }
    if (!txs.length) throw new Error("the swap has no transactions");
    return txs;
  }

  // ---- vault ----
  /** Set the vault up once. Makes and saves a 24-word phrase if there is none. Safe to call again. */
  async setupVault() {
    if (this.mode === "account") return this.#setupAccount();
    const a = await this.vault.account(this.address);
    let phrase = this.#phraseOrNull(), made = false;
    if (!ZERO_KEY.test(a.key)) {
      if (!phrase) throw new Error("this wallet's vault is set up, but no phrase is here: set FLYAI_VAULT_PHRASE or put it in vault-phrase.txt");
      if (!(await this.vault.phraseMatches(phrase, this.address))) throw new Error("this phrase isn't the one behind this vault");
      return { already: true, address: this.address };
    }
    if (!phrase) {
      phrase = newPhrase(); made = true;
      this.store.write("vault-phrase.txt", phrase + "\n");
      this.#phrase = phrase;
    }
    const r = await this.send(setupTx(phrase, this.address, { vault: this.vault.vault, chainId: this.vault.chainId }));
    this.#setFresh(0);                                          // this device registered key #1: nobody has signed with it
    await this.#saveBackup(false);
    return { ...r, address: this.address, phraseFile: made ? this.#where("vault-phrase.txt") : null,
      note: made ? "24 new words saved: back them up offline. With this wallet they are the only way to take tokens out." : undefined };
  }

  async #setupAccount() {
    await this.ready();
    const at = this.vault.vault, s = await this.accounts.state(at);
    let phrase = this.#phraseOrNull(), made = false;
    if (s.exists) {
      if (s.owner.toLowerCase() !== this.address.toLowerCase()) throw new Error("this account belongs to another wallet");
      if (!phrase) throw new Error("this wallet's Quantum Account exists, but no phrase is here: set FLYAI_VAULT_PHRASE or put it in vault-phrase.txt");
      if (!(await this.accounts.phraseMatches(phrase, this.address))) throw new Error("this phrase isn't the one behind this account");
      return { already: true, address: this.address, account: at };
    }
    if (!phrase) {
      phrase = newPhrase(); made = true;
      this.store.write("vault-phrase.txt", phrase + "\n");
      this.#phrase = phrase;
    }
    const r = await this.send((await this.accounts.createTx(phrase, this.address)).tx);
    this.#setFresh(0);
    await this.#saveBackup(false);
    return { ...r, address: this.address, account: at, phraseFile: made ? this.#where("vault-phrase.txt") : null,
      note: made ? "24 new words saved: back them up offline. With this wallet they are the only way to move what the account holds." : undefined };
  }
  /** Account mode: run any calls from the account, signed with the next one-time key. `calls`: [{ to, value, data }] */
  async execute(calls, { label } = {}) {
    if (this.mode !== "account") throw new Error("execute is for account mode (give `account: { factory }`)");
    const norm = calls.map((c) => ({ to: checksum(c.to), value: BigInt(c.value ?? 0n), data: String(c.data ?? "0x").toLowerCase() }));
    const ask = { kind: "execute", ask: { label: label ?? null, calls: norm.map((c) => ({ to: c.to.toLowerCase(), value: c.value, data: c.data })) } };
    const phrase = this.#needPhrase();
    const r = await this.#oneTime(ask, () => this.accounts.prepareExecute({ phrase, owner: this.address, calls: norm }));
    // the account burns the key even when the calls fail (see QuantumAccount.sol): read what it says happened
    const receipt = await this.rpc.call("eth_getTransactionReceipt", [r.hash]);
    const mine = (receipt?.logs ?? []).filter((l) => l.address.toLowerCase() === this.vault.vault.toLowerCase());
    if (mine.some((l) => l.topics[0] === EXECUTION_FAILED)) {
      const l = mine.find((x) => x.topics[0] === EXECUTION_FAILED);
      const e = new Error(`the calls didn't run (one-time key #${r.keyIndex + 1} was used; sign again with the next one): ${revertText(l.data)}`);
      e.hash = r.hash; e.code = "calls-failed"; throw e;
    }
    if (mine.some((l) => l.topics[0] === SIGNED_TOO_LATE)) {
      const e = new Error(`it arrived after its deadline, so nothing ran (one-time key #${r.keyIndex + 1} was used)`);
      e.hash = r.hash; e.code = "too-late"; throw e;
    }
    return r;
  }
  /** Account mode: send what the shared vault holds into the account (one vault withdrawal to the account's address). */
  async moveFromVault(token, amount) {
    await this.ready();
    const legacy = new Agent({ wallet: this.wallet, phrase: this.#needPhrase(), store: this.store, backup: this.backup, ...this.#opts });
    return legacy.withdraw(token, amount, this.vault.vault);
  }

  /** Deposit `amount` of `token` (approves first when needed). Tokens other than FLYAI need 200,000 FLYAI in the vault. */
  async deposit(token, amount) {
    if (this.mode === "account") { await this.ready(); return this.transfer(token, amount, this.vault.vault); }
    const t = this.token(token), n = await this.units(t, amount);
    const a = await this.vault.account(this.address);
    if (ZERO_KEY.test(a.key)) throw new Error("no vault yet: run setupVault() first");
    if (t.toLowerCase() !== TOKENS.FLYAI.toLowerCase()) {
      const [min, have] = await Promise.all([this.vault.minFlyaiForOthers(), this.vault.balances(this.address, [TOKENS.FLYAI])]);
      if (have[TOKENS.FLYAI] < min) throw new Error(`deposit ${await this.format(TOKENS.FLYAI, min)} FLYAI first: other tokens (ETH included) need it in the vault`);
    }
    if (t === TOKENS.ETH) return { ...(await this.send(depositEthTx(n, { vault: this.vault.vault }))), token: t, amount: n };
    const allowance = BigInt(await this.rpc.call("eth_call", [{ to: t,
      data: "0xdd62ed3e" + this.address.slice(2).toLowerCase().padStart(64, "0") + this.vault.vault.slice(2).toLowerCase().padStart(64, "0") }, "latest"]));
    let approve = null;
    if (allowance < n) approve = (await this.send(approveTx(t, n, { vault: this.vault.vault }))).hash;
    return { ...(await this.send(depositTx(t, n, { vault: this.vault.vault }))), approve, token: t, amount: n };
  }

  #slot(index) { return `${this.vault.vault.toLowerCase()}:${this.address.toLowerCase()}:${index}`; }
  #recordId() {
    if (!this.vault.vault) throw new Error("call `await agent.ready()` first (account mode)");
    return `${this.vault.vault.toLowerCase()}:${this.address.toLowerCase()}`;
  }

  // ---- the signing record: what this device knows about the current one-time key ----
  // The chain can't show whether a key has signed something that was never mined. So this device signs at index i only
  // if it holds the signed call for i (then it sends that same call again), or it knows i is unused: it set the vault
  // up, its own signature at i-1 was mined, or the user said so (trustCurrentKey).
  // FAIL CLOSED (0.11.0, from an independent review): "i is unused" is only ever this device's own knowledge. A record
  // restored from a backup proves nothing about freshness: the seal stops tampering, not a backup handing back an OLDER
  // record (one from before i signed a call that was never mined). So a restored record can make this device send a
  // signed call again, never sign a new one: its "fresh" index is not imported and its entries don't count as ours.
  #fresh() { return this.#read("record.json", {})[this.#recordId()]?.fresh ?? null; }
  #setFresh(index) {
    const r = this.#read("record.json", {});
    r[this.#recordId()] = { ...(r[this.#recordId()] ?? {}), fresh: Number(index), at: new Date().toISOString() };
    this.#write("record.json", r);
  }
  #knowsUnused(index, journal) {
    if (this.#fresh() === Number(index)) return true;
    const prev = journal[this.#slot(BigInt(index) - 1n)];                 // our own call at i-1 moved the key to i
    return !!(prev && !prev.imported && (prev.done || prev.sent) && BigInt(index) > 0n);   // not one a backup told us of
  }
  /** What this device holds for this vault, sealed with the 24 words (a string you can keep anywhere). */
  exportRecord() {
    this.#recordId();
    // one record per owner wallet: every key chain it holds here (the shared vault's and its account's), newest two
    // keys of each (the current one, and the one before it that shows ours moved the chain on)
    const owner = this.address.toLowerCase(), journal = this.#read("pending.json", {}), freshAll = this.#read("record.json", {});
    const ids = new Set([...Object.keys(journal).map((k) => k.split(":").slice(0, 2).join(":")), ...Object.keys(freshAll)]
      .filter((id) => id.split(":")[1] === owner));
    const entries = {}, fresh = {};
    for (const id of ids) {
      Object.entries(journal).filter(([k]) => k.startsWith(id + ":")).sort((x, y) => Number(y[0].split(":").pop()) - Number(x[0].split(":").pop()))
        .slice(0, 2).forEach(([k, v]) => { entries[k] = v; });
      if (freshAll[id]?.fresh !== undefined) fresh[id] = freshAll[id].fresh;
    }
    // "fresh" stays in the format for older readers but is no longer filled: another device must not take it as proof
    void fresh;
    return sealRecord({ v: 2, owner, fresh: {}, entries, at: new Date().toISOString() }, this.#needPhrase());
  }
  /**
   * Bring a sealed record onto this device (from exportRecord or a backup). Its signed calls can be sent again from
   * here; it never lets this device sign a NEW call (fail closed: a backup can't prove it is the latest record).
   */
  importRecord(blob) {
    const r = openRecord(blob, this.#needPhrase());
    if (r.owner !== this.address.toLowerCase()) throw new Error("that record is for another wallet");
    const journal = this.#read("pending.json", {});
    for (const [k, v] of Object.entries(r.entries ?? {})) {
      const mine = journal[k];
      if (mine && mine.digest && v.digest && mine.digest !== v.digest) throw new Error(`two different calls were signed with key #${Number(k.split(":").pop()) + 1}: don't sign again, start a recovery`);
      if (!mine || (!mine.done && v.done) || (!mine.sent && v.sent)) journal[k] = { ...v, imported: mine ? !!mine.imported : true };
    }
    this.#write("pending.json", journal);
    return { entries: Object.keys(r.entries ?? {}).length, fresh: null, at: r.at };
  }
  /** Load the record from `backup` and bring it onto this device. */
  async restoreRecord() {
    if (!this.backup) throw new Error("no backup is set (give `backup` to the Agent)");
    const blob = await this.backup.load(this.#backupCtx());
    if (!blob) return { nothing: true };
    return this.importRecord(blob);
  }
  /**
   * The user's word that no other device signed with the current key and didn't send it. Unblocks signing. Only for
   * someone who is sure (one device, or every other device's record checked by hand): if another device signed
   * something with this key that never reached the chain, signing again here can let someone forge a third.
   */
  async trustCurrentKey() {
    await this.ready();
    const a = await this.vault.account(this.address);
    this.#setFresh(a.index);
    await this.#saveBackup(false);
    return { index: Number(a.index) };
  }
  #backupCtx() {
    return { owner: this.address, vault: this.vault.vault, chainId: this.vault.chainId,
      sign: typeof this.wallet.signMessage === "function" ? (text) => this.wallet.signMessage(text) : null };
  }
  /** Copy the sealed record to `backup`. `required`: a signature is about to leave, so a failure stops it. */
  async #saveBackup(required) {
    if (!this.backup) return;
    try {
      // merge what's already stored (another device, or this owner's other key chain) so nothing is dropped
      let stored = null;
      try { stored = await this.backup.load(this.#backupCtx()); } catch { /* unreachable: save below decides */ }
      if (stored) this.importRecord(stored);
      await this.backup.save(this.exportRecord(), this.#backupCtx());
    }
    catch (e) { if (required) throw new Error(`couldn't back up the signing record, so the signature never left this device: ${e.message}`); }
  }
  /** Can this device sign with the vault's current key? { index, canSign, why } */
  async recordState() {
    await this.ready();
    const a = await this.vault.account(this.address);
    if (ZERO_KEY.test(a.key)) return { index: 0, canSign: false, why: "no vault yet" };
    const journal = this.#read("pending.json", {}), kept = journal[this.#slot(a.index)];
    if (this.freshness) {
      const st = await this.#checkSlot(a.index, a.key, kept && kept.key === a.key ? kept : null);
      if (st === "taken") return { index: Number(a.index), canSign: false, why: "reserved on chain for a call this device doesn't hold" };
      if (st === "ours") return { index: Number(a.index), canSign: true, why: "a signed call is waiting: it will be sent again" };
      return { index: Number(a.index), canSign: true, why: "the key is free on chain: it will be reserved before signing" };
    }
    if (kept && kept.key === a.key) return { index: Number(a.index), canSign: true, why: "a signed call is waiting: it will be sent again" };
    return this.#knowsUnused(a.index, journal) ? { index: Number(a.index), canSign: true, why: "this device knows the key is unused" }
      : { index: Number(a.index), canSign: false, why: "no record of this key on this device" };
  }
  #sameAsk(p, w) {
    return p.kind === w.kind && (w.kind === "cancelRecovery" || json(p.ask) === json(w.ask ?? null));
  }
  // ---- reserve-then-sign (0.12.0, flytrade/QUANTUM-RECORD-COMMITMENT.md) ----
  // With `freshness`, a key is fresh when its slot in the FreshnessRegistry is empty: this device reserves the digest it
  // is about to sign there, from its wallet, and the signature leaves only once that reservation is `confirmations`
  // blocks deep. A slot taken by another digest means another device got there first: only that digest may be sent,
  // from a device that holds it. Can't read the registry: nothing is signed (fail closed).
  // slots are per (owner, key chain, index, KEY) (0.12.1): a recovery's new key at the same index gets a fresh slot
  async #reservation(index, key, blockTag = "latest") {
    const r = await this.rpc.call("eth_call", [{ to: this.freshness.registry,
      data: "0x" + RESERVATION_SEL + word(this.address) + word(this.vault.vault) + word(index) + String(key).slice(2).toLowerCase().padStart(64, "0") }, blockTag]);
    // at a past block from before the registry existed there is no code: nothing is reserved there yet (the read at
    // "latest", which every signing starts with, still fails closed on an unreadable registry)
    if (r === "0x" && blockTag !== "latest") return { digest: "0x" + "0".repeat(64), deadline: 0n, empty: true };
    if (typeof r !== "string" || r.length < 2 + 64 * 3) throw new Error("couldn't read the FreshnessRegistry, so nothing was signed");
    return { digest: "0x" + r.slice(2, 66), deadline: BigInt("0x" + r.slice(66, 130)), empty: /^0x0{64}$/.test("0x" + r.slice(2, 66)) };
  }
  async #reserve(index, key, digest, deadline) {
    const r = await this.send({ to: this.freshness.registry, value: 0n,
      data: "0x" + RESERVE_SEL + word(this.vault.vault) + word(index) + String(key).slice(2).toLowerCase().padStart(64, "0")
        + String(digest).slice(2).toLowerCase().padStart(64, "0") + word(deadline) })
      .catch(async (e) => {
        const now = await this.#reservation(index, key).catch(() => null);
        throw new Error(now && !now.empty && now.digest.toLowerCase() !== String(digest).toLowerCase()
          ? `key #${BigInt(index) + 1n} was just reserved by another device for another call: this one was not sent` : `couldn't reserve key #${BigInt(index) + 1n}: ${e.message}`);
      });
    void r;
    await this.#settled(index, key, digest);
  }
  /**
   * Waits until our reservation of key #index holds at the chosen finality, read from the registry AT that point of
   * the chain: `confirmations` blocks below the head ("receipt"), or the chain's "safe" / "finalized" block. A reservation
   * a reorg dropped never shows there; another device's shows its own digest. Either way, and on a timeout, it throws
   * and nothing is sent: sending again later sends the same call (0.13.0: the old wait went on after 5 minutes anyway).
   */
  async #settled(index, key, digest) {
    const f = this.freshness;
    return settleWait({ finality: f.finality, confirmations: f.confirmations, pollMs: f.pollMs, timeoutMs: f.timeoutMs, digest, keyNo: BigInt(index) + 1n,
      head: async () => Number(BigInt(await this.rpc.call("eth_blockNumber"))),
      hasTag: async (tag) => { const b = await this.rpc.call("eth_getBlockByNumber", [tag, false]); return !!b && b.number != null; },
      reservation: (tag) => this.#reservedBy(index, key, tag) });
  }
  /**
   * The reservation as of a past block (a number, or "safe" / "finalized"), from the registry's Reserved events up to
   * that block (0.14.3): public Robinhood Chain RPCs keep only recent state, and an eth_call at the safe or finalized
   * block fails there. A slot is written once, so an event at or before the block is the reservation at that block.
   */
  async #reservedBy(index, key, tag) {
    let to;
    if (/^0x[0-9a-f]+$/i.test(String(tag))) to = Number(BigInt(tag));
    else {
      const b = await this.rpc.call("eth_getBlockByNumber", [tag, false]);
      if (!b || b.number == null) throw new Error(`this RPC doesn't report "${tag}" blocks`);
      to = Number(BigInt(b.number));
    }
    const t = (v) => "0x" + word(v);
    const want = String(key).toLowerCase().slice(2).padStart(64, "0");
    for (let from = this.freshness.fromBlock; from <= to; from += 500_000) {
      const end = Math.min(to, from + 499_999);
      const logs = await this.rpc.call("eth_getLogs", [{ address: this.freshness.registry, fromBlock: "0x" + from.toString(16), toBlock: "0x" + end.toString(16),
        topics: [RESERVED_TOPIC, t(this.address), t(this.vault.vault), t(index)] }]);
      if (!Array.isArray(logs)) throw new Error("couldn't read the FreshnessRegistry's events, so nothing was sent");
      for (const l of logs) {
        const d = String(l.data ?? "").slice(2);
        if (d.slice(0, 64).toLowerCase() === want) return { digest: "0x" + d.slice(64, 128), deadline: BigInt("0x" + (d.slice(128, 192) || "0")), empty: false };
      }
    }
    return { digest: "0x" + "0".repeat(64), deadline: 0n, empty: true };
  }
  /** Where key #index stands in the FreshnessRegistry, against what this device holds. */
  async #checkSlot(index, key, kept) {
    const slot = await this.#reservation(index, key);
    if (slot.empty) return "free";
    if (kept && String(kept.digest).toLowerCase() === slot.digest.toLowerCase()) return "ours";
    return "taken";
  }

  /**
   * Sign with the current one-time key and send, through the journal. A call already signed with this key is sent
   * again instead (if it is the same ask); a different ask with the same key is refused.
   */
  async #oneTime(ask, prepare) {
    await this.ready();
    const a = await this.vault.account(this.address);
    if (ZERO_KEY.test(a.key)) throw new Error("no vault yet: run setupVault() first");
    const journal = this.#read("pending.json", {});
    const slot = this.#slot(a.index);
    let kept = journal[slot]?.key === a.key ? journal[slot] : null;
    const onChain = this.freshness ? await this.#checkSlot(a.index, a.key, kept) : null;    // throws: fail closed
    if (onChain === "taken") throw new Error(`key #${a.index + 1n} is reserved on chain for a call this device doesn't hold (another device signed it). `
      + "Send it from that device, or start a recovery (startRecovery). Nothing was signed.");
    // a reserved call that expired can't be swapped for a new one (the slot names it): send it as it is. A Quantum
    // Account then uses the key and runs nothing (SignedTooLate), which frees the next key.
    if (kept && onChain !== "ours" && BigInt(kept.deadline) < (await this.vault.now()) + 60n) {
      if (kept.sent) throw new Error(`key #${a.index + 1n} signed a ${kept.kind} that expired after it was sent, so that signature may be public. `
        + "Signing again with this key could let someone forge a third. Start a recovery with a new phrase instead (startRecovery).");
      delete journal[slot]; kept = null;                           // never left this machine: safe to sign again
    }
    if (kept && !this.#sameAsk(kept, ask)) throw new Error(`key #${a.index + 1n} already signed a different ${kept.kind} `
      + `(${JSON.stringify(kept.ask)}). Call resendPending() to finish it first; a one-time key can't sign two different calls.`);
    if (!kept) {
      if (!this.freshness && !this.#knowsUnused(a.index, journal)) throw new NoRecordError(Number(a.index));
      const p = await prepare();
      kept = { ...plain(p), ask: plain(ask.ask ?? null), sent: false, at: new Date().toISOString() };
      journal[slot] = kept;
      this.#write("pending.json", journal);                       // on disk before any node sees the signature
    }
    if (this.freshness && onChain !== "ours") await this.#reserve(a.index, a.key, kept.digest, kept.deadline);   // mined first
    else if (this.freshness) await this.#settled(a.index, a.key, kept.digest);     // reserved earlier: final enough now?
    journal[slot] = { ...kept, sent: true };
    this.#write("pending.json", journal);
    await this.#saveBackup(true);                                  // and backed up before it leaves this device
    const r = await this.send({ ...kept.tx, value: BigInt(kept.tx.value ?? 0) });
    const after = this.#read("pending.json", {});
    after[slot] = { ...after[slot], hash: r.hash, done: true };
    this.#write("pending.json", after);
    this.#setFresh(a.index + 1n);                                  // our signature moved the vault to the next key
    await this.#saveBackup(false);
    return { ...r, keyIndex: Number(a.index), kind: kept.kind };
  }

  /** Withdraw from the vault to the agent's wallet (or `to`). One or more tokens in one call. */
  async withdraw(token, amount, to = this.address) {
    const list = Array.isArray(token) ? token : [[token, amount]];
    const tokens = [], amounts = [];
    for (const [t, n] of list) { const a = this.token(t); tokens.push(a); amounts.push(await this.units(a, n)); }
    if (!isAddr(to)) throw new Error(`not an address: ${to}`);
    await this.ready();
    const have = await this.vault.balances(this.address, tokens);
    for (let i = 0; i < tokens.length; i++) if (have[tokens[i]] < amounts[i])
      throw new Error(`the ${this.mode} holds ${await this.format(tokens[i], have[tokens[i]])} of ${tokens[i]}, less than asked`);
    if (this.mode === "account") {
      const calls = tokens.map((t, i) => (t === TOKENS.ETH ? acall.eth(to, amounts[i]) : acall.erc20Transfer(t, to, amounts[i])));
      return { ...(await this.execute(calls, { label: "send" })), tokens, amounts, to };
    }
    const ask = { kind: "withdraw", ask: { tokens: tokens.map((x) => x.toLowerCase()), amounts, to: to.toLowerCase() } };
    const phrase = this.#needPhrase();
    const r = await this.#oneTime(ask, () => this.vault.prepareWithdraw({ phrase, owner: this.address, tokens, amounts, to }));
    return { ...r, tokens, amounts, to };
  }
  /** Pay someone straight from the vault. */
  pay(token, amount, to) { if (!isAddr(to)) throw new Error("pay needs a recipient address"); return this.withdraw(token, amount, to); }

  /** Send again a signed call that wasn't mined (after a crash, a timeout, or a revert you have since fixed). */
  async resendPending() {
    await this.ready();
    const a = await this.vault.account(this.address);
    const kept = this.#read("pending.json", {})[this.#slot(a.index)];
    if (!kept || kept.key !== a.key) return { nothing: true };
    return this.#oneTime({ kind: kept.kind, ask: kept.ask }, null);
  }

  /**
   * Lost phrase: a new phrase takes over after 30 days unless the old key cancels it. Saves the new phrase in the store,
   * or, with { save: false }, returns it (keep it safe yourself).
   */
  async startRecovery({ save = true } = {}) {
    await this.ready();
    const p = newPhrase();
    const r = await this.vault.prepareRecovery({ newPhrase: p, owner: this.address });
    if (save) this.store.write("vault-phrase.next.txt", p + "\n");
    const s = await this.send(r.tx);
    return { ...s, ...(save ? { newPhraseFile: this.#where("vault-phrase.next.txt") } : { newPhrase: p }),
      note: "after 30 days run finishRecovery(); then the new phrase is the vault's" };
  }
  /** After the delay: the new phrase's key takes over (give the Agent the new phrase from then on). */
  async finishRecovery() {
    await this.ready();
    const r = await this.send(this.mode === "account" ? finishAccountRecoveryTx(this.vault.vault) : finishRecoveryTx({ vault: this.vault.vault }));
    const a = await this.vault.account(this.address);
    this.#setFresh(a.index);                                       // the new phrase has never signed
    return r;
  }
  async cancelRecovery() {
    const phrase = this.#needPhrase();
    return this.#oneTime({ kind: "cancelRecovery", ask: null }, () => this.vault.prepareCancelRecovery({ phrase, owner: this.address }));
  }

  /** Everything at a glance, as plain JSON. */
  async status() {
    await this.ready();
    const [a, bal, eth] = await Promise.all([this.vault.account(this.address), this.vault.balances(this.address), this.ethBalance()]);
    const balances = {};
    for (const [sym, addr] of Object.entries(TOKENS)) balances[sym] = await this.format(addr, bal[addr]);
    const kept = this.#read("pending.json", {})[this.#slot(a.index)];
    return {
      address: this.address, chainId: this.vault.chainId, walletEth: await this.format(TOKENS.ETH, eth),
      mode: this.mode,
      vault: { address: this.vault.vault, setUp: !ZERO_KEY.test(a.key), keyIndex: Number(a.index), phraseHere: !!this.#phraseOrNull(),
        recovery: a.recoveryAt ? new Date(a.recoveryAt * 1000).toISOString() : null, balances,
        pending: kept && kept.key === a.key ? { kind: kept.kind, ask: kept.ask, sent: !!kept.sent, hash: kept.hash ?? null } : null,
        record: ZERO_KEY.test(a.key) ? null : (kept && kept.key === a.key) || this.#knowsUnused(a.index, this.#read("pending.json", {})) ? "known" : "missing",
        backup: !!this.backup },
      log: { agentId: this.agentId, key: !!this.#logSeed },
    };
  }

  // ---- the daily log (ERC-8547) ----
  #day(d = new Date()) { return (d instanceof Date ? d.toISOString() : String(d)).slice(0, 10); }
  /** Add one action to today's (UTC) log. `t`: { symbol, side, qty?, usd?, price?, tx?, tag?, chain?, token?, time? } */
  recordTrade(t) {
    const time = t.time ?? new Date();
    const line = tradeLine({ ...t, time });
    const day = this.#day(time instanceof Date ? time : new Date(time));
    const lines = this.#read(`log-${day}.json`, []);
    lines.push(line);
    this.store.write(`log-${day}.json`, JSON.stringify(lines, null, 1) + "\n");
    return { day, line, count: lines.length };
  }
  /** The ML-DSA-65 public key to publish in the agent's ERC-8004 registration file. */
  logPublicKey() { return generateKey(this.#needLogSeed()).publicKey; }
  #needLogSeed() {
    if (!this.#logSeed) throw new Error("no log key: set FLYAI_LOG_SEED (32-byte hex; make one with generateKey())");
    return this.#logSeed;
  }
  /** Sign a finished UTC day (default: yesterday) over the agent's wallet and send it to the validators. */
  async submitDay(day) {
    if (this.agentId === null) throw new Error("set agentId (FLYAI_AGENT_ID) to the agent's ERC-8004 id");
    const d = day ?? this.#day(new Date(Date.now() - 86_400_000));
    const lines = this.#read(`log-${d}.json`, []);
    const signed = signDay({ agentId: this.agentId, day: d, lines, secretKey: generateKey(this.#needLogSeed()).secretKey, wallets: [this.address] });
    return { day: d, trades: lines.length, ...(await this.client.submitDay(this.agentId, signed)) };
  }
}

// ---- a backup for the signing record on fly.ai's server ----

/** The message the owner's wallet signs to store a sealed record (the server checks it). */
export const recordBackupMessage = (owner, blob, ts) =>
  `fly.ai vault record
${String(owner).toLowerCase()}
${hex(keccak_256(new TextEncoder().encode(blob)))}
${ts}`;
/**
 * Keep the sealed signing record on fly.ai's mine server, so a vault restored on another device can sign. The record is
 * sealed with the 24 words before it leaves (the server can't read it), and only the vault owner's wallet can replace
 * it (each upload is signed). Needs a wallet that can sign messages (KeyWallet does).
 */
export function flyaiBackup({ server = SERVER } = {}) {
  const url = (owner) => `${server}/api/vault/record/${String(owner).toLowerCase()}`;
  return {
    async save(blob, ctx) {
      if (!ctx.sign) throw new Error("the wallet can't sign messages, so it can't back up to fly.ai");
      const ts = Math.floor(Date.now() / 1000);
      const signature = await ctx.sign(recordBackupMessage(ctx.owner, blob, ts));
      const r = await fetch(url(ctx.owner), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ blob, ts, signature }) });
      if (!r.ok) throw new Error(`fly.ai backup: ${(await r.json().catch(() => ({}))).error ?? r.status}`);
    },
    async load(ctx) {
      const r = await fetch(url(ctx.owner));
      if (r.status === 404) return null;
      if (!r.ok) throw new Error(`fly.ai backup: ${r.status}`);
      return (await r.json()).blob ?? null;
    },
  };
}
/** A backup kept in memory or any object with get/set (tests, or your own storage). */
export function simpleBackup(box = {}) {
  return { save: async (blob, ctx) => { box[ctx.owner.toLowerCase()] = blob; }, load: async (ctx) => box[ctx.owner.toLowerCase()] ?? null, box };
}

// ---- tools for LLM agents ----

/**
 * Tool definitions (name, description, input_schema) with a `run(input)` each, for any function-calling model
 * (Claude's tool use, OpenAI tools, MCP servers). Results are plain JSON.
 */
export function agentTools(agent) {
  const tok = { type: "string", description: "FLYAI, ETH, USDG, NVDA, or a token address" };
  const amt = { type: "string", description: "amount in token units, e.g. \"12.5\"" };
  const tools = [
    { name: "vault_status", description: "The agent's wallet, Quantum Vault balances, key index and any pending signed call.",
      input_schema: { type: "object", properties: {} }, run: () => agent.status() },
    { name: "vault_setup", description: "Set up the agent's Quantum Vault (once). Makes and saves a 24-word phrase if there is none.",
      input_schema: { type: "object", properties: {} }, run: () => agent.setupVault() },
    { name: "vault_deposit", description: "Move tokens from the agent's wallet into its Quantum Vault.",
      input_schema: { type: "object", properties: { token: tok, amount: amt }, required: ["token", "amount"] },
      run: ({ token, amount }) => agent.deposit(token, String(amount)) },
    { name: "vault_withdraw", description: "Take tokens out of the vault, to the agent's wallet or to another address. Uses one post-quantum one-time key.",
      input_schema: { type: "object", properties: { token: tok, amount: amt, to: { type: "string", description: "recipient address (default: the agent's wallet)" } }, required: ["token", "amount"] },
      run: ({ token, amount, to }) => agent.withdraw(token, String(amount), to ?? agent.address) },
    { name: "wallet_send", description: "Send ETH or a token from the agent's wallet (not the vault) to an address.",
      input_schema: { type: "object", properties: { token: tok, amount: amt, to: { type: "string", description: "recipient address" } }, required: ["token", "amount", "to"] },
      run: ({ token, amount, to }) => agent.transfer(token, String(amount), to) },
    { name: "swap", description: "Swap tokens in the agent's wallet on Robinhood Chain (through Relay).",
      input_schema: { type: "object", properties: { from: tok, to: tok, amount: { ...amt, description: "amount of `from` to sell, in token units" } }, required: ["from", "to", "amount"] },
      run: ({ from, to, amount }) => agent.swap(from, to, String(amount)) },
    { name: "vault_resend_pending", description: "Send again a signed vault call that wasn't mined.",
      input_schema: { type: "object", properties: {} }, run: () => agent.resendPending() },
    { name: "log_trade", description: "Record one action in today's post-quantum signed log.",
      input_schema: { type: "object", properties: { symbol: { type: "string" }, side: { type: "string", description: "buy, sell, deposit, withdraw…" },
        qty: { type: "string" }, usd: { type: "string" }, price: { type: "string" }, tx: { type: "string", description: "transaction hash" },
        tag: { type: "string" }, chain: { type: "string", description: "CAIP-2 chain, e.g. eip155:4663" },
        token: { type: "string", description: "ERC-20 contract address" }, time: { type: "string", description: "ISO time or Unix milliseconds" } }, required: ["symbol", "side"] },
      run: (t) => agent.recordTrade(t) },
  ];
  return tools.map((t) => ({ ...t, run: async (input = {}) => plain(await t.run(input)) }));
}

/**
 * The finality wait of reserve-then-sign (0.13.0; a hard deadline since 0.14.0, phase 4 review): until our digest holds
 * in the registry at the chosen point of the chain. Throws, and nothing is sent, on another digest there, on a chain
 * point the RPC doesn't report, or at the deadline, which a slow RPC can't stretch: an answer after it doesn't count.
 * Exported for tests; the chain reads are passed in.
 */
export async function settleWait({ finality, confirmations, pollMs, timeoutMs, digest, keyNo, head, hasTag, reservation, now = Date.now, wait = sleep }) {
  const want = String(digest).toLowerCase();
  const limit = timeoutMs ?? (finality === "receipt" ? 5 * 60_000 : finality === "safe" ? 45 * 60_000 : 90 * 60_000);
  const end = now() + limit;
  const late = () => new Error(`key #${keyNo}'s reservation isn't ${finality === "receipt" ? `${confirmations} blocks deep` : finality} after ${limit >= 60_000 ? `${Math.round(limit / 60_000)} min` : limit >= 10_000 ? `${Math.round(limit / 1000)} s` : `${(limit / 1000).toFixed(1)} s`}: nothing was sent (try again later: it sends the same call)`);
  const inTime = async (p) => {
    const left = end - now();
    if (left <= 0) throw late();
    let timer;
    try { return await Promise.race([p, new Promise((_, no) => { timer = setTimeout(() => no(late()), left); })]); }
    finally { clearTimeout(timer); }
  };
  for (;;) {
    let tag = finality;
    if (finality === "receipt") tag = "0x" + Math.max(0, (await inTime(head())) - confirmations).toString(16);
    else if (!(await inTime(hasTag(finality)))) throw new Error(`this RPC doesn't report "${finality}" blocks, so the reservation's finality can't be shown: nothing was sent`);
    const at = await inTime(reservation(tag));
    if (now() > end) throw late();
    if (!at.empty && at.digest.toLowerCase() === want) return;
    if (!at.empty) throw new Error(`key #${keyNo} is reserved for another call at the ${finality} point of the chain: nothing was sent`);
    if (now() + pollMs > end) throw late();
    await wait(pollMs);
  }
}
