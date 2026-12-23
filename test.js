// npm test: the package on its own (format, signing, tampering, the shared test vector with the Python package)
import { readFileSync } from "node:fs";
import { agentFileEntry, attestationLeaf, checkLog, dayMessage, flyMessage, leafOf, generateKey, merkleRoot, resolutionList, resolutionsHash, rootFromProof, signDay, tamper, tradeLine, verifyDay, walletSet, walletSetHash } from "./index.js";

let failed = 0;
const check = (name, ok, detail = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? `  (${detail})` : ""}`); if (!ok) failed++; };

const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
const k = generateKey(v.seed);
check("the same seed gives the vector's public key", k.publicKey === v.public_key);
check("generateKey() without a seed makes a fresh 32-byte seed", /^0x[0-9a-f]{64}$/.test(generateKey().seed));
check("agent file entry", agentFileEntry(k.publicKey).postQuantum.alg === "ML-DSA-65");
const lines = v.trades.map(tradeLine);
check("trade lines match the vector", JSON.stringify(lines) === JSON.stringify(v.lines), JSON.stringify(lines));
check("root matches the vector", merkleRoot(lines) === v.root);
check("message matches the vector", dayMessage(v.agent, v.day, lines.length, v.root) === v.message);
check("the vector's signature (made by Python) verifies", verifyDay({ day: v.day, trades: lines, root: v.root, message: v.message, signature: v.signature }, v.agent, v.public_key));
const s = signDay({ agentId: v.agent, day: v.day, lines, secretKey: k.secretKey });
check("a day signed here verifies", verifyDay(s, v.agent, k.publicKey));
check("not for another agent id", !verifyDay(s, v.agent + 1, k.publicKey));
check("not with another key", !verifyDay(s, v.agent, generateKey().publicKey));
check("not with a changed line", !verifyDay({ ...s, trades: [lines[0].replace("|NVDA|", "|TSLA|"), ...lines.slice(1)] }, v.agent, k.publicKey));
let threw = false; try { tradeLine({ time: 0, symbol: "A|B", side: "buy" }); } catch { threw = true; }
check("a field with | is refused", threw);
check("an empty day has the fixed empty root", merkleRoot([]) === v.empty_root);
const l3 = ["a", "b", "c"]; // proof for "c" (the lone last leaf moves up)
check("rootFromProof walks a proof", rootFromProof(v.proof_check.leaf, v.proof_check.proof) === merkleRoot(l3));
// a real published fly day (fly #615, 2026-12-04), checked offline: genuine, and each wrong copy fails where it should
const fx = JSON.parse(readFileSync(new URL("./log-fixture.json", import.meta.url), "utf8"));
const fails = async (l) => (await checkLog(l, { onChain: false })).checks.filter((c) => c.ok === false).map((c) => c.id).join(",");
check("a real published day checks out", (await checkLog(fx, { onChain: false })).ok);
check("a changed trade fails the lines", (await fails(tamper(fx, "trade"))) === "lines");
check("a flipped signature byte fails the signature", (await fails(tamper(fx, "signature"))) === "signature");
check("a swapped root fails signature, lines and proof", (await fails(tamper(fx, "root"))) === "signature,lines,proof");

// ERC-8547 pq-leaf-v2: the leaf commits to the signature, so a validated day's proof fails for a changed signature
check("pq-leaf-v2 leaf matches the vector", attestationLeaf(v.message, v.signature) === v.attestation_leaf_v2 && leafOf("pq-leaf-v2", v.message, v.signature) === v.attestation_leaf_v2);
{
  const other = "0x" + "ab".repeat(32), vproof = [{ hash: other, left: false }];
  const vroot = rootFromProof(attestationLeaf(fx.message, fx.signature), vproof);
  const withV = { ...fx, validated: { leaf_format: "pq-leaf-v2", leaf: attestationLeaf(fx.message, fx.signature), root: vroot, proof: vproof, in_day: true } };
  check("a validated pq-leaf-v2 day checks out", (await checkLog(withV, { onChain: false })).checks.find((c) => c.id === "proof:validated")?.ok === true);
  check("a changed signature fails the v2 proof too", (await fails(tamper(withV, "signature"))) === "signature,proof:validated");
}
{
  const l = tradeLine({ time: 0, symbol: "NVDA", side: "buy", tx: "0x" + "1".repeat(64), chain: "eip155:4663", token: "0xABC0000000000000000000000000000000000001" }).split("|");
  check("0.4.0: a line with chain also names the token (10 fields, lowercase)", l.length === 10 && l[8] === "eip155:4663" && l[9] === "0xabc0000000000000000000000000000000000001");
  check("without chain it stays 8 fields", tradeLine({ time: 0, symbol: "NVDA", side: "buy" }).split("|").length === 8);
}
{
  // 0.5.0: version 2 messages sign the agent's wallet set (ERC-8547); same vector as the Python package and the ERC
  const w = v.v2;
  check("v2: the wallet set is lowercased, deduplicated, sorted", JSON.stringify(walletSet(w.wallets_in)) === JSON.stringify(w.wallets));
  check("v2: hash matches the vector (and the ERC's)", walletSetHash(w.wallets_in) === w.wallet_set_hash
    && w.wallet_set_hash === "0x8f8424815a20dc3e774e893db7046c489d9b0b45c1ac49287461ca1f4eecbdd3");
  check("v2: message matches the vector", dayMessage(v.agent, v.day, lines.length, v.root, w.wallets) === w.message);
  const s2 = signDay({ agentId: v.agent, day: v.day, lines, secretKey: k.secretKey, wallets: w.wallets_in });
  check("v2: signDay carries the set and makes the vector's message", JSON.stringify(s2.wallets) === JSON.stringify(w.wallets) && s2.message === w.message);
  check("v2: the vector's signature verifies here", verifyDay({ day: v.day, trades: lines, root: v.root, wallets: w.wallets, message: w.message, signature: w.signature }, v.agent, v.public_key));
  check("v2: verifies", verifyDay(s2, v.agent, k.publicKey));
  check("v2: not with a wallet dropped", !verifyDay({ ...s2, wallets: w.wallets.slice(1) }, v.agent, k.publicKey));
  check("v2: not without its set", !verifyDay({ ...s2, wallets: undefined }, v.agent, k.publicKey));
  let bad = false; try { signDay({ agentId: v.agent, day: v.day, lines, secretKey: k.secretKey, wallets: ["0x12"] }); } catch { bad = true; }
  check("v2: a non-address in the set is refused", bad);
  // 0.10.0: version 3 adds resolutions of earlier days' unsigned wallets (ERC-8547); same vector as the Python package
  const r3 = v.v3;
  check("v3: resolutions are lowercased and sorted by day then wallet", JSON.stringify(resolutionList(r3.resolutions_in, v.day)) === JSON.stringify(r3.resolutions));
  check("v3: hash and message match the vector", resolutionsHash(r3.resolutions_in) === r3.resolutions_hash
    && dayMessage(v.agent, v.day, lines.length, v.root, w.wallets, r3.resolutions) === r3.message && JSON.parse(r3.message).v === 3);
  const s3 = signDay({ agentId: v.agent, day: v.day, lines, secretKey: k.secretKey, wallets: w.wallets_in, resolutions: r3.resolutions_in });
  check("v3: signDay makes the vector's message", s3.message === r3.message && JSON.stringify(s3.resolutions) === JSON.stringify(r3.resolutions));
  check("v3: the vector's signature verifies here", verifyDay({ day: v.day, trades: lines, root: v.root, wallets: w.wallets, resolutions: r3.resolutions, message: r3.message, signature: r3.signature }, v.agent, v.public_key));
  check("v3: verifies; not with a resolution flipped or dropped", verifyDay(s3, v.agent, k.publicKey)
    && !verifyDay({ ...s3, resolutions: s3.resolutions.map((x, i) => (i ? { ...x, as: x.as === "adopt" ? "disown" : "adopt" } : x)) }, v.agent, k.publicKey)
    && !verifyDay({ ...s3, resolutions: s3.resolutions.slice(1) }, v.agent, k.publicKey));
  let bad3 = false; try { signDay({ agentId: v.agent, day: v.day, lines, secretKey: k.secretKey, wallets: w.wallets_in, resolutions: [{ day: v.day, wallet: w.wallets[0], as: "adopt" }] }); } catch { bad3 = true; }
  check("v3: a resolution must name an earlier day", bad3);
  check("10-field lines sign (0.4.0 tradeLine with chain/token)", verifyDay(signDay({ agentId: v.agent, day: v.day, secretKey: k.secretKey,
    lines: [tradeLine({ time: 0, symbol: "NVDA", side: "buy", tx: "0x" + "1".repeat(64), chain: "eip155:4663", token: "0x" + "a".repeat(40) })] }), v.agent, k.publicKey));
  const log2 = { agent: v.agent, day: v.day, public_key: k.publicKey, trades: lines, root: v.root, message: s2.message, signature: s2.signature,
    signed_wallets: s2.wallets, validation: { status: "valid" } };
  const ids = async (l) => (await checkLog(l, { onChain: false })).checks.filter((c) => c.ok === false).map((c) => c.id).join(",");
  check("v2: checkLog passes a v2 log", (await ids(log2)) === "");
  check("v2: checkLog fails the message without its set, or with another", (await ids({ ...log2, signed_wallets: undefined })) === "message"
    && (await ids({ ...log2, signed_wallets: w.wallets.slice(1) })) === "message");
  check("v2: a fly's message signs the hash after the day", Object.keys(JSON.parse(flyMessage(1, v.day, 1, v.root, w.wallets))).join() === "v,kind,fly,day,wallets,trades,root");
}
{
  // version 4 (review 12-12): a fly's message also signs its ERC-8004 identity: chain, registry, agent
  const W = ["0x9906993c5be8639105fc513cea7f6ca84dd54a40"];
  const m4 = flyMessage(483, v.day, lines.length, v.root, W, 20801);
  check("v4: a fly's message names chain, registry and agent after the fly",
    Object.keys(JSON.parse(m4)).join() === "v,kind,fly,chain,registry,agent,day,wallets,trades,root" && JSON.parse(m4).v === 4 && JSON.parse(m4).agent === 20801);
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const kk = ml_dsa65.keygen(new Uint8Array(32).fill(7));
  const h = (b) => "0x" + Buffer.from(b).toString("hex");
  const log4 = { fly: 483, fly_agent: 20801, day: v.day, public_key: h(kk.publicKey), trades: lines, root: v.root, message: m4,
    signature: h(ml_dsa65.sign(new TextEncoder().encode(m4), kk.secretKey)), signed_wallets: W, validation: { status: "valid" } };
  const ids4 = async (l, o = { onChain: false }) => (await checkLog(l, o)).checks.filter((c) => c.ok === false).map((c) => c.id).join(",");
  check("v4: checkLog passes it offline", (await ids4(log4)) === "");
  check("v4: another fly_agent, or none, fails the message", (await ids4({ ...log4, fly_agent: 20844 })) === "message" && (await ids4({ ...log4, fly_agent: undefined })) === "message");
  if (process.env.ONCHAIN) {   // reads the Identity Registry on Robinhood Chain
    const id = async (l) => (await checkLog(l)).checks.find((c) => c.id === "identity");
    const good = await id(log4);
    check("v4 on chain: agent 20801's registration names fly #483 and its owner is in the signed set", good?.ok === true, good?.detail);
    const wrong = { ...log4, fly: 34, message: flyMessage(34, v.day, lines.length, v.root, W, 20801) };
    wrong.signature = h(ml_dsa65.sign(new TextEncoder().encode(wrong.message), kk.secretKey));
    check("v4 on chain: the same agent claimed by another fly fails identity", (await id(wrong))?.ok === false);
  }
}
{
  // version 5 combines the fly's ERC-8004 identity with wallet resolutions.
  const W = ["0x9906993c5be8639105fc513cea7f6ca84dd54a40"];
  const RR = [{ day: "2026-12-02", wallet: "0x9906993c5be8639105fc513cea7f6ca84dd54a40", as: "adopt" }];
  const m5 = flyMessage(483, v.day, lines.length, v.root, W, 20801, RR);
  check("v5: fly identity and resolutions are canonical",
    JSON.parse(m5).v === 5 && JSON.parse(m5).resolves === resolutionsHash(RR)
      && JSON.parse(m5).agent === 20801);
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const kk = ml_dsa65.keygen(new Uint8Array(32).fill(8));
  const h = (b) => "0x" + Buffer.from(b).toString("hex");
  const log5 = { fly: 483, fly_agent: 20801, day: v.day, public_key: h(kk.publicKey), trades: lines, root: v.root, message: m5,
    signature: h(ml_dsa65.sign(new TextEncoder().encode(m5), kk.secretKey)), signed_wallets: W, resolutions: RR, validation: { status: "valid" } };
  const ids5 = (await checkLog(log5, { onChain: false })).checks.filter((c) => c.ok === false).map((c) => c.id).join(",");
  check("v5: checkLog passes it offline", ids5 === "");
  check("v5: empty resolutions produce v4, missing identity is refused",
    JSON.parse(flyMessage(483, v.day, lines.length, v.root, W, 20801, [])).v === 4
      && (() => { try { flyMessage(483, v.day, lines.length, v.root, W, null, RR); return false; } catch { return true; } })());
}
console.log(failed ? `${failed} FAILED` : "all ok");
process.exit(failed ? 1 : 0);
