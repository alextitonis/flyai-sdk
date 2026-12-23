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
export const agentFileEntry = (publicKey, { wallets } = {}) => ({ postQuantum: { alg: ALG, publicKey: String(publicKey).toLowerCase(),
  ...(wallets?.length ? { wallets: wallets.map((w) => { if (!/^0x[0-9a-fA-F]{40}$/.test(String(w))) throw new Error(`not an address: ${w}`); return String(w).toLowerCase(); }) } : {}) } });

/**
 * One trade as a line: time | symbol | side | qty | usd | price | tx | tag. `tx` is the transaction hash (0x + 64 hex,
 * checked on chain by validators) or any venue id. No field may contain | or a line break.
 */
/**
 * One trade as a line: time | symbol | side | qty | usd | price | tx | tag, and with `chain` (CAIP-2, e.g. "eip155:4663")
 * also | chain | token (0.4.0, ERC-8547): naming the token contract the trade moved lets validators require that token's
 * own Transfer, so a contract emitting fake events naming your wallet can't pass for your trade.
 */
export function tradeLine({ time, symbol, side, qty = "", usd = "", price = "", tx = "", tag = "", chain, token }) {
  const t = time instanceof Date ? time.toISOString() : typeof time === "number" ? new Date(time).toISOString() : String(time);
  const tok = chain && /^0x[0-9a-fA-F]{40}$/.test(String(token ?? "")) ? String(token).toLowerCase() : token;
  const fields = [t, symbol, side, qty, usd, price, tx, tag, ...(chain ? [chain, tok] : [])].map((f) => (f === null || f === undefined ? "" : String(f)));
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

/** A wallet set as ERC-8547 version 2 signs it: lowercase, unique, sorted. Throws on anything that isn't an address. */
export function walletSet(wallets) {
  const ws = [...new Set((wallets ?? []).map((w) => String(w).toLowerCase()))].sort();
  for (const w of ws) if (!/^0x[0-9a-f]{40}$/.test(w)) throw new Error(`not a wallet address: ${w}`);
  if (!ws.length || ws.length > 64) throw new Error("a wallet set has 1 to 64 addresses");
  return ws;
}
/** keccak256 of the set as a JSON array with no whitespace: the "wallets" field of a version 2 message. */
export const walletSetHash = (wallets) => hex(keccak_256(utf8(JSON.stringify(walletSet(wallets)))));
/**
 * Resolutions as version 3 signs them (ERC-8547, 2026-12-09): a later day settling earlier days' unsigned wallets.
 * `as` is "adopt" (the wallet was the agent's that day: its unlogged actions count as missing) or "disown" (it never was).
 * Lowercase wallets, sorted by day then wallet, one per (day, wallet), each day before `before`. Throws otherwise.
 */
export function resolutionList(resolutions, before) {
  const rs = (resolutions ?? []).map((r) => ({ day: String(r.day), wallet: String(r.wallet).toLowerCase(), as: r.as }))
    .sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : a.wallet < b.wallet ? -1 : a.wallet > b.wallet ? 1 : 0));
  if (!rs.length || rs.length > 64) throw new Error("1 to 64 resolutions");
  for (const r of rs) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(r.day) || (before && r.day >= before)) throw new Error(`a resolution names an earlier day: ${r.day}`);
    if (!/^0x[0-9a-f]{40}$/.test(r.wallet)) throw new Error(`not a wallet address: ${r.wallet}`);
    if (r.as !== "adopt" && r.as !== "disown") throw new Error(`a resolution is adopt or disown, not ${r.as}`);
  }
  if (new Set(rs.map((r) => `${r.day}:${r.wallet}`)).size !== rs.length) throw new Error("one resolution per (day, wallet)");
  return rs;
}
/** keccak256 of the resolutions as a JSON array ({day, wallet, as}, no whitespace): the "resolves" field of version 3. */
export const resolutionsHash = (resolutions) => hex(keccak_256(utf8(JSON.stringify(resolutionList(resolutions)))));
const sameResolutions = (rs, day) => { try { return Array.isArray(rs) && JSON.stringify(resolutionList(rs, day).map((r) => [r.day, r.wallet, r.as])) === JSON.stringify(rs.map((r) => [r.day, r.wallet, r.as])); } catch { return false; } };

/** Is this exactly a signed wallet set (already lowercase, unique and sorted)? */
const isWalletSet = (ws) => { try { return Array.isArray(ws) && JSON.stringify(walletSet(ws)) === JSON.stringify(ws); } catch { return false; } };

/**
 * The exact text that is signed: binds the agent, the registry, the chain, the day, the count and the root. With
 * `wallets` it is version 2 (ERC-8547): it also signs the agent's wallet set for the day, so changing who the agent
 * is takes this post-quantum key, not only the owner's classical one.
 */
export const dayMessage = (agentId, day, trades, root, wallets = null, resolutions = null) =>
  JSON.stringify({ v: wallets ? (resolutions?.length ? 3 : 2) : 1, kind: "erc8004 trade log", chain: CHAIN_ID, registry: IDENTITY_REGISTRY, agent: Number(agentId), day,
    ...(wallets ? { wallets: walletSetHash(wallets), ...(resolutions?.length ? { resolves: resolutionsHash(resolutions) } : {}) } : {}), trades, root });

const dayText = (day) => (day instanceof Date ? day.toISOString().slice(0, 10) : String(day));

/**
 * Signs one UTC day's lines (strings from tradeLine). Returns what submitDay sends. Give `wallets` (every address the
 * agent acted from or held assets in that day) to sign a version 2 message: recommended (ERC-8547). Add `resolutions`
 * ([{ day, wallet, as: "adopt" | "disown" }]) to settle earlier days' unsigned wallets: a version 3 message.
 */
export function signDay({ agentId, day, lines, secretKey, wallets, resolutions }) {
  const d = dayText(day);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) throw new Error("day is YYYY-MM-DD (UTC)");
  // 8 fields, or 10 with chain and token (tradeLine with chain/token, 0.4.0)
  for (const l of lines) if (typeof l !== "string" || ![8, 10].includes(l.split("|").length) || /[\r\n]/.test(l) || l.length > 400) throw new Error(`not a trade line (8 or 10 fields, one line, at most 400 characters as the validators require): ${l}`);
  const root = merkleRoot(lines);
  const ws = wallets ? walletSet(wallets) : null;
  if (resolutions?.length && !ws) throw new Error("resolutions need the day's wallet set (version 3 builds on version 2)");
  const rs = resolutions?.length ? resolutionList(resolutions, d) : null;
  const message = dayMessage(agentId, d, lines.length, root, ws, rs);
  return { day: d, trades: [...lines], root, ...(ws ? { wallets: ws } : {}), ...(rs ? { resolutions: rs } : {}), message,
    signature: hex(ml_dsa65.sign(utf8(message), unhex(secretKey))) };
}

/** Checks a signed day offline (what validators do first; they also look up each tx on chain). */
export function verifyDay(signed, agentId, publicKey) {
  try {
    const mv = JSON.parse(signed.message).v, v2 = mv === 2 || mv === 3, v3 = mv === 3;
    if (v2 && !isWalletSet(signed.wallets)) return false;
    if (v3 && !sameResolutions(signed.resolutions, signed.day)) return false;
    return signed.message === dayMessage(agentId, signed.day, signed.trades.length, signed.root, v2 ? signed.wallets : null, v3 ? signed.resolutions : null)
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

const leaf_ = leaf;

/**
 * ERC-8547 leaf formats. "pq-leaf-v1": leaf(utf8(message)). "pq-leaf-v2": keccak256(0x03 || keccak256(utf8(message))
 * || keccak256(signature)), so the anchored root commits to the signature too. fly.ai's validated days (FlyLogRootsV2)
 * use v2 from 2026-12-06; FlyLogRoots (the flies' own tree) stays v1.
 */
export function attestationLeaf(message, signature) {
  const b = new Uint8Array(65);
  b[0] = 3; b.set(keccak_256(utf8(message)), 1); b.set(keccak_256(unhex(signature)), 33);
  return hex(keccak_256(b));
}
export const leafOf = (format, message, signature) => (format === "pq-leaf-v2" ? attestationLeaf(message, signature) : hex(leaf_(utf8(message))));
// ---- checking any log yourself (2026-12-06): pull a signed day from fly.ai and verify every step locally ----

/** Where each kind of day root is anchored on Robinhood Chain (rootOf(unix day)). */
export const ANCHORS = {
  flies: "0xD73082220034a009f51408d902bb0De7416644E1",      // FlyLogRoots: the Trader Flies' daily root
  validated: "0x934410886BAd7F8060813b42153EAE6914539c30",  // FlyLogRootsV2: the validators' root (flies + agents)
};
export const RPC = "https://rpc.mainnet.chain.robinhood.com";

/**
 * The exact text a Trader Fly's key signs for a day: version 2 with its wallet set; version 4 with its ERC-8004 agent too
 * (chain, registry and agent id signed, review 12-12: the post-quantum signature binds the log to the identity).
 */
export const flyMessage = (fly, day, trades, root, wallets = null, agent = null, resolutions = null) => {
  const rs = resolutions?.length ? resolutionList(resolutions, day) : null;
  if (rs && (agent == null || !wallets)) throw new Error("v5 fly resolutions require an agent and the signed wallet set");
  return agent != null && wallets
    ? JSON.stringify({ v: rs ? 5 : 4, kind: "fly.ai trade log", fly: Number(fly), chain: CHAIN_ID, registry: IDENTITY_REGISTRY, agent: Number(agent), day,
        wallets: walletSetHash(wallets), ...(rs ? { resolves: resolutionsHash(rs) } : {}), trades, root })
    : JSON.stringify({ v: wallets ? 2 : 1, kind: "fly.ai trade log", fly: Number(fly), day, ...(wallets ? { wallets: walletSetHash(wallets) } : {}), trades, root });
};

async function ethCall(to, data, rpc) {
  const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }) });
  const j = await r.json();
  if (j.error || typeof j.result !== "string") throw new Error("eth_call failed");
  return j.result;
}
const sel = (sig) => "0x" + hex(keccak_256(utf8(sig))).slice(2, 10);
const word = (n) => BigInt(n).toString(16).padStart(64, "0");
/** An ERC-8004 agent's registration URI and owner, read from the Identity Registry. */
export async function agentRecord(agent, rpc = RPC) {
  const uriHex = (await ethCall(IDENTITY_REGISTRY, sel("tokenURI(uint256)") + word(agent), rpc)).slice(2);
  const off = Number(BigInt("0x" + uriHex.slice(0, 64))) * 2, len = Number(BigInt("0x" + uriHex.slice(off, off + 64)));
  const uri = new TextDecoder().decode(unhex("0x" + uriHex.slice(off + 64, off + 64 + len * 2)));
  const owner = "0x" + (await ethCall(IDENTITY_REGISTRY, sel("ownerOf(uint256)") + word(agent), rpc)).slice(-40);
  return { uri, owner: owner.toLowerCase() };
}

/** A signed day as fly.ai publishes it: the lines, message, signature, key, validation, proof and Bitcoin stamp. */
export async function fetchLog({ fly, agent, day, server = SERVER }) {
  const path = fly != null ? `fly/${Number(fly)}` : `agents/${Number(agent)}`;
  const res = await fetch(`${server.replace(/\/$/, "")}/api/validate/${path}/days/${dayText(day)}`);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error ?? `HTTP ${res.status}`), { status: res.status });
  return data;
}

async function rootOnChain(contract, day, rpc) {
  const unix = Math.round(Date.parse(`${day}T00:00:00Z`) / 86_400_000);
  const data = "0x" + hex(keccak_256(utf8("rootOf(uint32)"))).slice(2, 10) + unix.toString(16).padStart(64, "0");
  const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: contract, data }, "latest"] }) });
  const j = await r.json();
  if (j.error || typeof j.result !== "string") throw new Error("rootOf read failed");
  return "0x" + j.result.slice(2, 66);
}

/**
 * Checks a log step by step, on this machine. Each check: { id, ok: true | false | null (not decided yet, e.g. not
 * anchored yet), detail }. ok overall = no check failed. The signature, message, lines and proof are pure maths; the
 * on-chain root is read from Robinhood Chain; validators and Bitcoin are reported as published (`ots verify` checks
 * the Bitcoin proof independently).
 */
export async function checkLog(log, { rpc = RPC, onChain = true, server = SERVER } = {}) {
  const checks = [];
  const add = (id, ok, detail) => checks.push({ id, ok, detail });
  const isFly = log.fly != null;
  let sigOk = false;
  try { sigOk = ml_dsa65.verify(unhex(log.signature), utf8(log.message), unhex(log.public_key)); } catch { /* malformed */ }
  add("signature", sigOk, sigOk ? "ML-DSA-65 signature verifies with the published key" : "the signature does not match this message and key");
  // version 2 signs the wallet set: the log carries it as signed_wallets (lowercase, unique, sorted)
  let mv = 1;
  try { mv = JSON.parse(log.message).v; } catch { /* not JSON: fails below */ }
  const v2 = [2, 3, 4, 5].includes(mv), v3 = mv === 3 || mv === 5;
  // versions 4 and 5: a fly's message also signs its ERC-8004 identity; the log names the agent as fly_agent
  const ident = isFly && (mv === 4 || mv === 5);
  const fa = ident && Number.isInteger(log.fly_agent) ? log.fly_agent : null;
  const sw = v2 && isWalletSet(log.signed_wallets) ? log.signed_wallets : null;
  // version 3 also signs resolutions of earlier days' unsigned wallets (the log carries them in signing order)
  let rs = null;
  try { rs = v3 ? resolutionList(log.resolutions, log.day) : null; } catch { rs = null; }
  const canonical = (v2 && !sw) || (v3 && !rs) || (ident && fa == null) ? null
    : isFly ? flyMessage(log.fly, log.day, log.trades.length, log.root, sw, fa, rs) : dayMessage(log.agent, log.day, log.trades.length, log.root, sw, rs);
  add("message", log.message === canonical, log.message === canonical
    ? `signed text names ${isFly ? `fly #${log.fly}${fa != null ? ` (ERC-8004 agent ${fa})` : ""}` : `agent ${log.agent}`}, ${log.day}, ${log.trades.length} trades${sw ? `, ${sw.length} wallets` : ""} and the root`
    : v2 && !sw ? "a version 2 message needs its signed wallet set" : "the signed text doesn't match this log's id, day, count or root");
  const computed = merkleRoot(log.trades);
  add("lines", computed === log.root, computed === log.root ? "the trade lines hash to the signed root" : `the trade lines hash to ${computed}, not the signed root`);
  const leaf = leafOf(log.leaf_format, log.message, log.signature);
  const proofRoot = log.day_root && Array.isArray(log.proof) ? rootFromProof(leaf, log.proof) : null;
  add("proof", log.day_root ? proofRoot === log.day_root : null,
    !log.day_root ? "the day's root isn't made yet" : proofRoot === log.day_root ? "the Merkle proof leads from this log to the day's root" : "the proof doesn't lead to the day's root");
  const v = log.validation ?? {};
  add("validators", v.status === "valid" ? true : v.status === "invalid" ? false : null,
    v.status === "valid" ? `${v.said_valid ?? 0} of ${v.verdicts ?? 0} validators and the server found it valid` : v.status === "invalid" ? `invalid: ${v.reason}` : "still being checked");
  // the validated tree (FlyLogRootsV2) has its own leaf format, root and proof; a fly's top-level ones are FlyLogRoots'
  const vd = log.validated;
  const vRoot = vd ? vd.root : log.day_root;
  const vProof = vd ? (vd.root && Array.isArray(vd.proof) ? rootFromProof(leafOf(vd.leaf_format, log.message, log.signature), vd.proof) === vd.root : null)
    : proofRoot === log.day_root;
  if (vd && isFly) add("proof:validated", vd.root ? vProof : null,
    !vd.root ? "the validated day's root isn't made yet" : vProof ? `the ${vd.leaf_format} proof leads from this log to the validated day's root` : "the proof doesn't lead to the validated day's root");
  if (onChain && (log.day_root || vRoot)) {
    for (const [name, contract] of isFly ? [["flies", ANCHORS.flies], ["validated", ANCHORS.validated]] : [["validated", ANCHORS.validated]]) {
      const want = name === "flies" ? log.day_root : vRoot;
      const label = name === "flies" ? "FlyLogRoots" : "FlyLogRootsV2";
      if (!want) { add(`chain:${name}`, null, `${label}: this day's root isn't made yet`); continue; }
      try {
        const r = await rootOnChain(contract, log.day, rpc);
        const zero = /^0x0+$/.test(r);
        add(`chain:${name}`, zero ? null : r === want,
          zero ? `${label} has no root for ${log.day} yet` : r === want ? `${label} on Robinhood Chain holds this day root` : `the chain holds another root (${r})`);
      } catch { add(`chain:${name}`, null, "couldn't read Robinhood Chain"); }
    }
  }
  // the signed identity on chain: the agent's registration (set by its own wallet) names this fly, and its owner is in
  // the signed wallet set, so fly <-> agent <-> wallet is authenticated, not just the server's word (review 12-12)
  if (fa != null && onChain) {
    try {
      const rec = await agentRecord(fa, rpc);
      const uriOk = rec.uri === `${server.replace(/\/$/, "")}/api/agents/fly/${Number(log.fly)}.json`;
      const ownerOk = !!sw && sw.includes(rec.owner);
      add("identity", uriOk && ownerOk, uriOk && ownerOk ? `ERC-8004 agent ${fa}'s registration names fly #${log.fly}, and its owner ${rec.owner} is in the signed wallet set`
        : !uriOk ? `agent ${fa}'s registration (${rec.uri}) doesn't name fly #${log.fly}` : `agent ${fa}'s owner ${rec.owner} isn't in the signed wallet set`);
    } catch { add("identity", null, "couldn't read the Identity Registry"); }
  }
  // reported apart (ERC-8547 "Verification results"): they don't make a log fake, so they don't count toward ok
  const c = log.completeness;
  checks.push({ id: "completeness", separate: true, ok: c ? c.missing === 0 : null,
    detail: c ? (c.missing === 0 ? `all ${c.checked_transfers} of the agent's token transfers that day are in the log` : `${c.missing} of the agent's token transfers that day are missing from the log`) : "not checked for this log" });
  checks.push({ id: "current-key", separate: true, ok: log.key_now ? log.key_now.toLowerCase() === String(log.public_key).toLowerCase() : null,
    detail: !log.key_now ? "current key unknown" : log.key_now.toLowerCase() === String(log.public_key).toLowerCase() ? "the signing key is still the agent's key" : "the agent uses another key now (this log was signed by an earlier one)" });
  const b = log.bitcoin;
  add("bitcoin", b?.status === "bitcoin" ? true : null, b?.status === "bitcoin" ? `timestamped in Bitcoin block ${b.height}` : b ? "Bitcoin timestamp pending" : "no Bitcoin timestamp yet");
  return { ok: !checks.some((c) => c.ok === false && !c.separate), checks };
}

/**
 * A wrong copy of a log, to see the checks fail: "trade" changes one trade line (the lines no longer hash to the
 * signed root), "signature" flips one byte of the signature, "root" swaps the root in the signed text (the signature
 * no longer matches).
 */
export function tamper(log, how = "trade") {
  const c = JSON.parse(JSON.stringify(log));
  if (how === "trade" && c.trades.length) {
    const f = c.trades[0].split("|");
    f[4] = String((Number(f[4]) || 0) * 10 + 1);           // the usd amount, inflated
    c.trades[0] = f.join("|");
  } else if (how === "signature") {
    const s = c.signature.slice(2), i = 40;
    c.signature = "0x" + s.slice(0, i) + ((parseInt(s[i], 16) ^ 1).toString(16)) + s.slice(i + 1);
  } else if (how === "root") {
    const fake = "0x" + "11".repeat(32);
    c.message = c.message.replace(c.root, fake); c.root = fake;
  } else c.trades = [];
  return c;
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
  /** Pull a signed day (fly or agent) to check it yourself: fly.log({ fly: 615, day: "2026-12-04" }). */
  log(q) { return fetchLog({ ...q, server: this.server }); }
  /** Your agent: key, wallets, bond, marks, fee, recent days and their status. */
  agent(agentId) { return this.#call(`/api/validate/agents/${Number(agentId)}`); }
  /** One day: validation status and, once anchored, the proof and the anchor transaction. */
  day(agentId, day) { return this.#call(`/api/validate/agents/${Number(agentId)}/days/${dayText(day)}`); }
}
