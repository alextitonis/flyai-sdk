export * from "./agent-core.js";
import { Agent as CoreAgent, type AgentOptions, type Store } from "./agent-core.js";

/** Files under `dir` (default ".flyai-agent"), created 0600. */
export declare function fileStore(dir?: string): Store;

/** The Agent for Node: state in files under `stateDir` unless a `store` is given. */
export declare class Agent extends CoreAgent {
  constructor(o?: Omit<AgentOptions, "store"> & { store?: Store; stateDir?: string });
  readonly stateDir: string;
  /** FLYAI_AGENT_KEY, FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID, FLYAI_STATE_DIR, FLYAI_RPC. */
  static fromEnv(env?: Record<string, string | undefined>, extra?: Partial<AgentOptions> & { stateDir?: string }): Agent;
}
