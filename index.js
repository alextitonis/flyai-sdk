/**
 * flyai-agent-log: sign your ERC-8004 agent's daily trade log with a post-quantum key (ML-DSA-65, FIPS 204) and have
 * it checked by fly.ai's validators, then anchored on Robinhood Chain.
 *
 *   1. generateKey()            once; keep the seed secret (it is the whole key)
 *   2. agentFileEntry(pk)       add it to your agent's ERC-8004 registration file (the agentURI)
 *   3. client.register(id)      fly.ai reads your owner and key from the Identity Registry and that file
 *   4. every UTC day: signDay() over that day's trade lines, then client.submitDay() (until the next day ends)
 *   5. client.day(id, day)      its validation, and once anchored a Merkle proof into the day's root on chain
 *
 * Same format as mine/src/bundlecheck.ts on the server (the check validators run) and the Python package.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

export const ALG = "ML-DSA-65";
export const SERVER = "https://flyai-mine.fly.dev";
/** ERC-8004 Identity Registry on Robinhood Chain (chain 4663): agent ids are its token ids. */
export const CHAIN_ID = 4663;
export const IDENTITY_REGISTRY = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";

const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => {
  const s = String(h).replace(/^0x/, "");
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error("not hex");
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
};
const leaf = (d) => { const b = new Uint8Array(d.length + 1); b.set(d, 1); return keccak_256(b); };
const node = (l, r) => { const b = new Uint8Array(65); b[0] = 1; b.set(l, 1); b.set(r, 33); return keccak_256(b); };

/** A new key. `seed` (32 bytes, hex) IS the secret: store it like a private key. */
export function generateKey(seed) {
  const s = seed ? unhex(seed) : crypto.getRandomValues(new Uint8Array(32));
  if (s.length !== 32) throw new Error("the seed is 32 bytes");
  const k = ml_dsa65.keygen(s);
  return { seed: hex(s), publicKey: hex(k.publicKey), secretKey: hex(k.secretKey) };
}

/**
 * The entry for your agent's registration file (merge it into the JSON your agentURI serves). `wallets`: other addresses
 * your trades come from (a smart account, a trading wallet): every transaction your log cites must involve your owner,
 * your ERC-8004 agentWallet or one of these, or validators treat the log as citing someone else's trades.
 */
export const agentFileEntry = (publicKey, { wallets } = {}) => ({ quantum: { alg: ALG, publicKey: String(publicKey).toLowerCase(),
  ...(wallets?.length ? { wallets: wallets.map((w) => { if (!/^0x[0-9a-fA-F]{40}$/.test(String(w))) throw new Error(`not an address: ${w}`); return String(w).toLowerCase(); }) } : {}) } });

/**
 * One trade as a line: time | symbol | side | qty | usd | price | tx | tag. `tx` is the transaction hash (0x + 64 hex,
 * checked on chain by validators) or any venue id. No field may contain | or a line break.
 */
export function tradeLine({ time, symbol, side, qty = "", usd = "", price = "", tx = "", tag = "" }) {
  const t = time instanceof Date ? time.toISOString() : typeof time === "number" ? new Date(time).toISOString() : String(time);
  const fields = [t, symbol, side, qty, usd, price, tx, tag].map((f) => (f === null || f === undefined ? "" : String(f)));
  for (const f of fields) if (/[|\r\n]/.test(f)) throw new Error(`a field can't contain | or a line break: ${JSON.stringify(f)}`);
  return fields.join("|");
}

/** keccak256 Merkle root: leaf = keccak(0x00 || line), node = keccak(0x01 || left || right), a lone last node moves up. */
export function merkleRoot(lines) {
  let level = lines.length ? lines.map((l) => leaf(utf8(l))) : [leaf(utf8("fly.ai empty day"))];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 === level.length ? level[i] : node(level[i], level[i + 1]));
    level = next;
  }
  return hex(level[0]);
}

/** The exact text that is signed: binds the agent, the registry, the chain, the day, the count and the root. */
export const dayMessage = (agentId, day, trades, root) =>
  JSON.stringify({ v: 1, kind: "erc8004 trade log", chain: CHAIN_ID, registry: IDENTITY_REGISTRY, agent: Number(agentId), day, trades, root });

const dayText = (day) => (day instanceof Date ? day.toISOString().slice(0, 10) : String(day));

/** Signs one UTC day's lines (strings from tradeLine). Returns what submitDay sends. */
export function signDay({ agentId, day, lines, secretKey }) {
  const d = dayText(day);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) throw new Error("day is YYYY-MM-DD (UTC)");
  for (const l of lines) if (typeof l !== "string" || l.split("|").length !== 8 || /[\r\n]/.test(l)) throw new Error(`not a trade line: ${l}`);
  const root = merkleRoot(lines);
  const message = dayMessage(agentId, d, lines.length, root);
  return { day: d, trades: [...lines], root, message, signature: hex(ml_dsa65.sign(utf8(message), unhex(secretKey))) };
}

/** Checks a signed day offline (what validators do first; they also look up each tx on chain). */
export function verifyDay(signed, agentId, publicKey) {
  try {
    return signed.message === dayMessage(agentId, signed.day, signed.trades.length, signed.root)
      && merkleRoot(signed.trades) === signed.root
      && ml_dsa65.verify(unhex(signed.signature), utf8(signed.message), unhex(publicKey));
  } catch { return false; }
}

/** Walks a proof from the day endpoint up to the anchored root. */
export function rootFromProof(leafHex, proof) {
  let h = unhex(leafHex);
  for (const p of proof) h = p.left ? node(unhex(p.hash), h) : node(h, unhex(p.hash));
  return hex(h);
}

export class Client {
  constructor(server = SERVER) { this.server = server.replace(/\/$/, ""); }
  async #call(path, body, session) {
    const res = await fetch(this.server + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", ...(session ? { "x-flyai-session": session } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(data.error ?? `HTTP ${res.status}`), { status: res.status });
    return data;
  }
  /** Register (or, after changing the key in your agent file, refresh) your agent. */
  register(agentId) { return this.#call("/api/validate/agents", { agent_id: Number(agentId) }); }
  /** Send a signed day (from signDay), once, until the next UTC day ends. Free for 30 days, then a $FLYAI fee per day. */
  submitDay(agentId, signed) { return this.#call(`/api/validate/agents/${Number(agentId)}/days`, signed); }
  /** Proof that an agent signed two different logs for one day (another signed day than the one it sent): proven fraud,
   *  its bond goes to the wallet of `session` (a fly.ai sign-in session token). */
  evidence(agentId, signed, session) { return this.#call(`/api/validate/agents/${Number(agentId)}/evidence`, signed, session); }
  /** Your agent: key, wallets, bond, marks, fee, recent days and their status. */
  agent(agentId) { return this.#call(`/api/validate/agents/${Number(agentId)}`); }
  /** One day: validation status and, once anchored, the proof and the anchor transaction. */
  day(agentId, day) { return this.#call(`/api/validate/agents/${Number(agentId)}/days/${dayText(day)}`); }
}
