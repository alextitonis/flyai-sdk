/**
 * flyai-agent-log/agent: the Agent for Node. State lives in files under `stateDir` (default ".flyai-agent"), and
 * Agent.fromEnv() reads the keys from the environment. The Agent itself is in agent-core.js (browsers: import
 * "flyai-agent-log/agent-core" and give it localStorageStore()).
 *
 *   const agent = Agent.fromEnv();                 // FLYAI_AGENT_KEY (+ FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID)
 *   await agent.setupVault();                      // once: makes a 24-word phrase if there is none, registers key #0
 *   await agent.deposit("FLYAI", "250000");        // approves if needed, then deposits
 *   await agent.withdraw("FLYAI", "1000");         // back to the agent's wallet: signs with the next one-time key
 *   await agent.pay("USDG", "5", "0xRecipient");   // straight from the vault to someone else
 *   await agent.transfer("ETH", "0.01", "0x…");    // from the wallet itself
 *   await agent.swap("ETH", "USDG", "0.01");       // through Relay
 *   await agent.status();
 *
 * ONE KEY SIGNS ONE MESSAGE. Every signed vault call is written to the journal (stateDir/pending.json) BEFORE any node
 * sees it. If it doesn't get mined, the same call is sent again; a different one is never signed with that key.
 */
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { join } from "node:path";
import { Agent as CoreAgent, flyaiBackup } from "./agent-core.js";
import { FACTORY } from "./account.js";
import { RPC } from "./vault.js";

export * from "./agent-core.js";

/**
 * Files under `dir`, created 0600. A write is atomic and on disk before it returns (0.13.0, from an independent review):
 * the text goes to a temporary file in the same folder, is flushed (fsync), then renamed over the old file, and the
 * folder is flushed too where the system allows it. A crash leaves the old file or the new one, never half of either.
 * This is local storage: it can't tell a restored older copy of the folder from the latest one.
 */
export function fileStore(dir = ".flyai-agent") {
  const file = (name) => { mkdirSync(dir, { recursive: true }); return join(dir, name); };
  return {
    read: (name) => { const f = file(name); return existsSync(f) ? readFileSync(f, "utf8") : null; },
    write: (name, text) => {
      const f = file(name), tmp = `${f}.${process.pid}.${Date.now()}.tmp`;
      const fd = openSync(tmp, "w", 0o600);
      try { writeSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, f);
      try { const d = openSync(dir, "r"); try { fsyncSync(d); } finally { closeSync(d); } } catch { /* Windows can't fsync a folder */ }
    },
    where: (name) => file(name),
  };
}

export class Agent extends CoreAgent {
  /** As in agent-core, with `stateDir` (default ".flyai-agent") for a file store when no `store` is given. */
  constructor({ stateDir = ".flyai-agent", store, ...o } = {}) {
    super({ ...o, store: store ?? fileStore(stateDir) });
    this.stateDir = stateDir;
  }
  /** FLYAI_AGENT_KEY, FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID, FLYAI_STATE_DIR, FLYAI_RPC, FLYAI_RECORD_BACKUP=flyai, FLYAI_ACCOUNT=1 or FLYAI_ACCOUNT_FACTORY (account mode). */
  static fromEnv(env = process.env, extra = {}) {
    if (!env.FLYAI_AGENT_KEY && !extra.wallet && !extra.privateKey) throw new Error("set FLYAI_AGENT_KEY to the agent wallet's private key");
    return new Agent({ privateKey: env.FLYAI_AGENT_KEY, phrase: env.FLYAI_VAULT_PHRASE, logSeed: env.FLYAI_LOG_SEED,
      agentId: env.FLYAI_AGENT_ID, stateDir: env.FLYAI_STATE_DIR ?? ".flyai-agent", rpc: env.FLYAI_RPC ?? RPC,
      ...(env.FLYAI_RECORD_BACKUP === "flyai" ? { backup: flyaiBackup() } : {}),
      ...(env.FLYAI_ACCOUNT_FACTORY || (env.FLYAI_ACCOUNT === "1" && FACTORY) ? { account: { factory: env.FLYAI_ACCOUNT_FACTORY || FACTORY } } : {}), ...extra });
  }
}
