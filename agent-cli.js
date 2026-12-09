// `flyai-agent-log agent <command>`: the agent's wallet, Quantum Vault and daily log in one-line commands (JSON out).
// Keys come from the environment, never from arguments:
//   FLYAI_AGENT_KEY     the agent wallet's private key (sends the transactions; needs a little ETH on Robinhood Chain)
//   FLYAI_VAULT_PHRASE  the 24-word quantum phrase (else <state dir>/vault-phrase.txt; `setup` makes one)
//   FLYAI_LOG_SEED      32-byte hex seed of the ML-DSA-65 log key (for log-key and submit)
//   FLYAI_AGENT_ID      the agent's ERC-8004 id (for submit)
//   FLYAI_RECORD_BACKUP flyai: back the signing record up to fly.ai before every signature (a restored device needs it)
//
//   status                                         wallet, vault balances, key index, pending signed call
//   setup                                          set the vault up (once); makes the phrase if there is none
//   deposit  --token FLYAI --amount 250000         approve if needed, then deposit (ETH, USDG, NVDA need 200k FLYAI in first)
//   withdraw --token ETH --amount 0.01 [--to 0x…]  take out with the next one-time key (default: to the agent's wallet)
//   pay      --token USDG --amount 5 --to 0x…      pay someone straight from the vault
//   send     --token ETH --amount 0.01 --to 0x…    send from the wallet itself (not the vault)
//   send-nft --collection 0x… --id 7 --to 0x… [--amount 1]   send an NFT (ERC-721, or ERC-1155 with --amount)
//   swap     --from ETH --to USDG --amount 0.01    swap in the wallet through Relay (quote: add --quote-only)
//   token    --address 0x…                         name, symbol and decimals of a token
//   record   [--import fqj1.…] [--restore] [--trust]   this device's signing record: show it sealed (default), bring one in,
//                                                  load it from the backup, or say no other device signed (see the README)
//   resend                                         send again a signed call that wasn't mined
//   recover | cancel-recovery                      lost phrase (30-day takeover) | stop one with the current phrase
//   log      --symbol FLYAI --side buy [--qty --usd --price --tx --tag]   add a line to today's log
//   log-key                                        the public key and agent-file entry for the log key
//   submit   [--day YYYY-MM-DD]                    sign a day (default yesterday) over the wallet, send to validators
//   tools                                          the tool definitions for an LLM agent (JSON)
// Common: --state-dir .flyai-agent, --rpc <url>
import { Agent, agentTools } from "./agent.js";
import { agentFileEntry } from "./index.js";

const json = (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x), 2);

export async function runAgent(argv) {
  const [cmd, ...rest] = argv;
  const opt = {};
  for (let i = 0; i < rest.length; i++) {
    if (!rest[i].startsWith("--")) { console.error(`unexpected ${rest[i]}`); return 2; }
    opt[rest[i].slice(2)] = rest[i + 1]?.startsWith("--") || rest[i + 1] === undefined ? true : rest[++i];
  }
  const need = (k) => { if (opt[k] === undefined || opt[k] === true) throw new Error(`--${k} is needed`); return opt[k]; };
  const extra = {};
  if (opt["state-dir"]) extra.stateDir = opt["state-dir"];
  if (opt.rpc) extra.rpc = opt.rpc;
  const commands = {
    status: (a) => a.status(),
    setup: (a) => a.setupVault(),
    deposit: (a) => a.deposit(need("token"), String(need("amount"))),
    withdraw: (a) => a.withdraw(need("token"), String(need("amount")), opt.to ?? a.address),
    pay: (a) => a.pay(need("token"), String(need("amount")), need("to")),
    send: (a) => a.transfer(need("token"), String(need("amount")), need("to")),
    "send-nft": (a) => a.sendNft(need("collection"), need("id"), need("to"), BigInt(opt.amount ?? 1)),
    swap: async (a) => { if (opt["quote-only"]) { const { quote, ...q } = await a.quoteSwap(need("from"), need("to"), String(need("amount"))); return q; }
      return a.swap(need("from"), need("to"), String(need("amount"))); },
    token: (a) => a.tokenInfo(need("address")),
    record: async (a) => {
      if (opt.import) return a.importRecord(String(opt.import));
      if (opt.restore) return a.restoreRecord();
      if (opt.trust) return a.trustCurrentKey();
      return { ...(await a.recordState()), record: a.exportRecord() };
    },
    resend: (a) => a.resendPending(),
    recover: (a) => a.startRecovery(),
    "cancel-recovery": (a) => a.cancelRecovery(),
    log: (a) => a.recordTrade({ symbol: need("symbol"), side: need("side"), qty: opt.qty, usd: opt.usd, price: opt.price, tx: opt.tx, tag: opt.tag }),
    "log-key": (a) => { const pk = a.logPublicKey(); return { publicKey: pk, agentFileEntry: agentFileEntry(pk, { wallets: [a.address] }) }; },
    submit: (a) => a.submitDay(opt.day),
    tools: (a) => agentTools(a).map(({ run, ...t }) => t),
  };
  if (!commands[cmd]) { console.error(`agent commands: ${Object.keys(commands).join(", ")} (see the top of agent-cli.js)`); return 2; }
  try {
    const agent = Agent.fromEnv(process.env, extra);
    console.log(json(await commands[cmd](agent)));
    return 0;
  } catch (e) {
    console.error(e.message);
    return 1;
  }
}
