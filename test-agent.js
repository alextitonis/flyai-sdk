// npm test (part 3): the agent's wallet against transactions signed by viem (agent-vectors.json), RLP edge cases, and
// the tool definitions. The full flow (setup, deposit, withdraw, crash and resend) runs against a fork of Robinhood
// Chain: see the "Testing on a fork" part of the README.
import { readFileSync } from "node:fs";
import { Agent, addressOf, agentTools, checksum, openRecord, recordBackupMessage, rlp, sealRecord, signMessage, signTransaction } from "./agent.js";

let failed = 0;
const check = (name, ok, detail = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? `  (${detail})` : ""}`); if (!ok) failed++; };
const hex = (b) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

const V = JSON.parse(readFileSync(new URL("./agent-vectors.json", import.meta.url), "utf8"));
for (const [i, c] of V.cases.entries()) {
  check(`vector ${i}: address`, addressOf(c.privateKey) === c.address);
  const t = { ...c.tx, maxPriorityFeePerGas: BigInt(c.tx.maxPriorityFeePerGas), maxFeePerGas: BigInt(c.tx.maxFeePerGas), gas: BigInt(c.tx.gas), value: BigInt(c.tx.value), nonce: BigInt(c.tx.nonce) };
  check(`vector ${i}: raw transaction (nonce ${c.tx.nonce}, ${(c.tx.data.length - 2) / 2} data bytes)`, signTransaction(t, c.privateKey) === c.raw);
}
// RLP (the Ethereum wiki's examples)
check("rlp: empty string", hex(rlp(new Uint8Array())) === "0x80");
check("rlp: 0", hex(rlp(0n)) === "0x80");
check("rlp: 15", hex(rlp(15n)) === "0x0f");
check("rlp: 1024", hex(rlp(1024n)) === "0x820400");
check("rlp: [[], [[]], [[], [[]]]]", hex(rlp([[], [[]], [[], [[]]]])) === "0xc7c0c1c0c3c0c1c0");
check("rlp: 56-byte string has a long header", hex(rlp(new Uint8Array(56))).startsWith("0xb838"));
check("checksum (EIP-55 example)", checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed") === "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");

const agent = new Agent({ privateKey: V.cases[0].privateKey, stateDir: ".test-agent-state" });
check("Agent address from the key", agent.address === V.cases[0].address);
let threw = false; try { new Agent({}); } catch { threw = true; }
check("Agent without a key or wallet throws", threw);
check("token names", agent.token("flyai") === "0x0088CE7905025c4B5ea1d49aB6179B6aaADB3B9C" && agent.token("ETH") === "0x0000000000000000000000000000000000000000");
check("amounts in token units", (await agent.units(agent.token("USDG"), "1.5")) === 1_500_000n && (await agent.units(agent.token("FLYAI"), "2")) === 2n * 10n ** 18n);
threw = false; try { await agent.units(agent.token("USDG"), "1.0000001"); } catch { threw = true; }
check("too many decimals is refused", threw);
check("format", (await agent.format(agent.token("USDG"), 1_500_000n)) === "1.5");
const tools = agentTools(agent);
check("tools", tools.length === 8 && tools.every((t) => t.name && t.description && t.input_schema?.type === "object" && typeof t.run === "function"), tools.map((t) => t.name).join(","));
const logTradeTool = tools.find((t) => t.name === "log_trade");
const epochTrade = await logTradeTool.run({ symbol: "FLYAI", side: "buy", qty: "1", time: 0 });
check("record trade tool: time=0 is Unix epoch, not now", epochTrade.day === "1970-01-01" && epochTrade.line.startsWith("1970-01-01T00:00:00.000Z|"));

// the signing record: sealed with the 24 words, opened only with them; the backup message, signed like viem does
const R = V.record;
check("record: opens the shared vector", JSON.stringify(openRecord(R.blob, R.phrase)) === JSON.stringify(R.record));
check("record: seal and open again", JSON.stringify(openRecord(sealRecord(R.record, R.phrase), R.phrase)) === JSON.stringify(R.record));
threw = false; try { openRecord(R.blob, "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"); } catch { threw = true; }
check("record: other words can't open it", threw);
check("record: backup message", recordBackupMessage(V.cases[0].address, R.blob, R.ts) === R.message);
check("record: the message signed as viem signs it", signMessage(R.message, V.cases[0].privateKey) === R.signature);

// Quantum Account encoding (account-vectors.json; QuantumAccount.t.sol checks the same file against Solidity)
const { accountKey, accountKeyContext, callsHash, executeDigest, executeTx, accountCancelTx } = await import("./account.js");
const A = JSON.parse(readFileSync(new URL("./account-vectors.json", import.meta.url), "utf8"));
const ac = A.calls.map((c) => ({ ...c, value: BigInt(c.value) }));
check("account: key context and keys", accountKeyContext(A.account, 0) === A.ctx0 && accountKey(A.phrase, A.account, 0) === A.key0 && accountKey(A.phrase, A.account, 1) === A.key1);
check("account: calls hash", callsHash(ac) === A.callsHash);
check("account: execute digest", executeDigest({ account: A.account, index: 0, key: A.key0, calls: ac, deadline: BigInt(A.deadline), nextKey: A.key1 }) === A.digest);
check("account: execute and cancel calldata", executeTx(A.account, { calls: ac, deadline: BigInt(A.deadline), sig: A.sig, nextKey: A.key1 }).data === A.executeData
  && accountCancelTx(A.account, { deadline: BigInt(A.deadline), sig: A.sig, nextKey: A.key1 }).data === A.cancelData);

{
  // 0.11.0 fail closed: a restored record lets a device send a signed call it brings again, never sign a new one
  const { Agent: CoreAgent, memoryStore } = await import("./agent-core.js");
  const { newPhrase } = await import("./vault.js");
  const phrase = newPhrase(), pk = V.cases[0].privateKey, VAULTX = "0x00000000000000000000000000000000000000f7";
  const K3 = "0x" + "33".repeat(32);
  const dev = () => { const a = new CoreAgent({ privateKey: pk, phrase, store: memoryStore() });
    a.vault = { vault: VAULTX, chainId: 4663, account: async () => ({ key: K3, index: 3n }) }; return a; };
  const A = dev(), B = dev(), id = `${VAULTX.toLowerCase()}:${A.address.toLowerCase()}`;
  A.store.write("pending.json", JSON.stringify({ [`${id}:2`]: { key: "0x" + "22".repeat(32), kind: "withdraw", digest: "0x" + "aa".repeat(32), sent: true, done: true } }));
  A.store.write("record.json", JSON.stringify({ [id]: { fresh: 3 } }));
  check("fail closed: the device that moved the key on may sign with the next one", (await A.recordState()).canSign === true);
  B.importRecord(A.exportRecord());
  const sB = await B.recordState();
  check("fail closed: a restored record doesn't let another device sign a new call", sB.canSign === false, sB.why);
  check("fail closed: an exported record carries no fresh index", JSON.stringify(openRecord(A.exportRecord(), phrase).fresh) === "{}");
  const old = sealRecord({ v: 2, owner: A.address.toLowerCase(), fresh: { [id]: 3 }, entries: {}, at: "2026-12-08T00:00:00Z" }, phrase);
  const C = dev(); C.importRecord(old);
  check("fail closed: an older SDK's fresh index is ignored", (await C.recordState()).canSign === false);
  const a3 = JSON.parse(A.store.read("pending.json")); a3[`${id}:3`] = { key: K3, kind: "withdraw", digest: "0x" + "bb".repeat(32), sent: true };
  A.store.write("pending.json", JSON.stringify(a3));
  const D = dev(); D.importRecord(A.exportRecord());
  const sD = await D.recordState();
  check("fail closed: a signed call in the record can still be sent again from the other device", sD.canSign === true && /waiting/.test(sD.why), sD.why);
}

{
  // 0.13.0: file writes are atomic and flushed: temp file + fsync + rename, nothing left behind
  const { fileStore } = await import("./agent.js");
  const { memoryStore } = await import("./agent-core.js");
  const { mkdtempSync, readdirSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "flyai-store-"));
  const st = fileStore(dir);
  st.write("pending.json", "one\n"); st.write("pending.json", "two\n");
  check("file store: the last write wins and no temporary file is left", st.read("pending.json") === "two\n" && readdirSync(dir).join() === "pending.json", readdirSync(dir).join());
  let bad = false; try { new (await import("./agent-core.js")).Agent({ privateKey: V.cases[0].privateKey, store: memoryStore(), freshness: { finality: "soon" } }); } catch { bad = true; }
  check("freshness.finality must be receipt, safe or finalized", bad);
}

{
  // 0.14.0 (phase 4 review): settings checked, a hard finality deadline, hardened file writes
  const { Agent: Core, memoryStore, settleWait } = await import("./agent-core.js");
  const mk = (fr) => { try { new Core({ privateKey: V.cases[0].privateKey, store: memoryStore(), freshness: fr }); return "ok"; } catch (e) { return e.message; } };
  check("freshness settings: negative or fractional confirmations, zero/infinite poll, bad timeout are refused",
    /confirmations/.test(mk({ confirmations: -1 })) && /confirmations/.test(mk({ confirmations: 1.5 })) && /pollMs/.test(mk({ pollMs: 0 }))
      && /pollMs/.test(mk({ pollMs: Infinity })) && /timeoutMs/.test(mk({ timeoutMs: -5 })) && /timeoutMs/.test(mk({ timeoutMs: "60000" }))
      && mk({ confirmations: 0, pollMs: 10, timeoutMs: 1000 }) === "ok");
  check("freshness settings: numbers given as strings are refused, not converted (as in Python)",
    /confirmations/.test(mk({ confirmations: "2" })) && /pollMs/.test(mk({ pollMs: "3000" })) && /confirmations/.test(mk({ confirmations: true }))
      && /pollMs/.test(mk({ pollMs: null })) && mk({}) === "ok");
  check("freshness settings: finality null is refused, confirmations above 2^53-1 too (both as in Python, 0.14.2)",
    /finality/.test(mk({ finality: null })) && /confirmations/.test(mk({ confirmations: 2 ** 53 })) && mk({ confirmations: 2 ** 53 - 1 }) === "ok");
  check("freshness.fromBlock: a block number, 0 or more; the default registry starts at its own first block",
    /fromBlock/.test(mk({ fromBlock: -1 })) && /fromBlock/.test(mk({ fromBlock: "5" })) && mk({ fromBlock: 0 }) === "ok"
      && new Core({ privateKey: V.cases[0].privateKey, store: memoryStore(), freshness: {} }).freshness.fromBlock === 134_129_249);
  const on = new Core({ privateKey: V.cases[0].privateKey, store: memoryStore(), freshness: {} });
  check("freshness: {} switches the mode on with the defaults (as {} in Python)", on.freshness?.finality === "receipt" && on.freshness.confirmations === 2);
  const D = "0x" + "ab".repeat(32), OTHER = "0x" + "cd".repeat(32), E = "0x" + "00".repeat(32);
  const base = { finality: "receipt", confirmations: 2, pollMs: 20, digest: D, keyNo: 4n, head: async () => 100, hasTag: async () => true };
  const res = (d) => async () => ({ digest: d, empty: d === E });
  const run = (o) => settleWait({ ...base, ...o }).then(() => "ok", (e) => e.message);
  check("finality: our digest at the point: settled", (await run({ timeoutMs: 1000, reservation: res(D) })) === "ok");
  check("finality: another digest there: refused", /another call/.test(await run({ timeoutMs: 1000, reservation: res(OTHER) })));
  check("finality: not there before the deadline: refused", /isn't 2 blocks deep/.test(await run({ timeoutMs: 120, reservation: res(E) })));
  const t0 = Date.now();
  const slow = await run({ timeoutMs: 150, head: () => new Promise((r) => setTimeout(() => r(100), 5_000)), reservation: res(D) });
  check("finality: a slow RPC can't hold the wait past the deadline", /isn't 2 blocks deep/.test(slow) && Date.now() - t0 < 1_000, `${slow} ${Date.now() - t0} ms`);
  let clock = 0;
  const lateMatch = await settleWait({ ...base, timeoutMs: 100, now: () => clock, reservation: async () => { clock = 500; return { digest: D, empty: false }; } })
    .then(() => "ok", (e) => e.message);
  check("finality: our digest read only after the deadline doesn't count", /isn't 2 blocks deep/.test(lateMatch), lateMatch);
  check("finality: a chain point the RPC doesn't report: refused", /doesn't report "safe"/.test(await run({ finality: "safe", timeoutMs: 1000, hasTag: async () => false, reservation: res(D) })));

  const { fileStore } = await import("./agent.js");
  const fs = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = fs.mkdtempSync(join(tmpdir(), "flyai-store2-"));
  const st = fileStore(dir);
  const big = "x".repeat(3_000_000) + "\n";
  st.write("big.json", big);
  check("file store: a large write lands whole", st.read("big.json") === big && fs.readdirSync(dir).join() === "big.json");
  await Promise.all([0, 1, 2, 3].map(async (i) => st.write("race.json", `writer ${i}\n`)));
  check("file store: concurrent writers each use their own temp file; one whole value wins, none left behind",
    /^writer [0-3]\n$/.test(st.read("race.json")) && fs.readdirSync(dir).sort().join() === "big.json,race.json", fs.readdirSync(dir).join());
}

console.log(failed ? `${failed} FAILED` : "all agent checks passed");
process.exit(failed ? 1 : 0);
