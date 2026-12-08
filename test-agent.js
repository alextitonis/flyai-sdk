// npm test (part 3): the agent's wallet against transactions signed by viem (agent-vectors.json), RLP edge cases, and
// the tool definitions. The full flow (setup, deposit, withdraw, crash and resend) runs against a fork of Robinhood
// Chain: see the "Testing on a fork" part of the README.
import { readFileSync } from "node:fs";
import { Agent, addressOf, agentTools, checksum, rlp, signTransaction } from "./agent.js";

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

console.log(failed ? `${failed} FAILED` : "all agent checks passed");
process.exit(failed ? 1 : 0);
