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

console.log(failed ? `${failed} FAILED` : "all agent checks passed");
process.exit(failed ? 1 : 0);
