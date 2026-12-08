import type { Trade } from "./index.js";

export type Hex = string;
/** A decimal string in token units ("1.5") or a bigint in base units. */
export type Amount = string | bigint;
export interface Tx { to: string; data: Hex; value: bigint }
/** Anything that can send a transaction from the agent's address (a viem WalletClient wrapper, a hardware wallet, …). */
export interface WalletLike { address: string; sendTransaction(tx: { to: string; data: Hex; value: bigint }): Promise<Hex> }
export interface Sent { hash: Hex; block?: number }
export interface OneTimeSent extends Sent { keyIndex: number; kind: "withdraw" | "cancelRecovery" }

export declare function rlp(x: Uint8Array | bigint | number | string | unknown[]): Uint8Array;
export declare function addressOf(privateKey: Hex): string;
export declare function checksum(address: string): string;
export declare function signTransaction(t: { chainId: number | bigint; nonce: number | bigint; maxPriorityFeePerGas: bigint; maxFeePerGas: bigint; gas: bigint; to: string; value?: bigint; data?: Hex }, privateKey: Hex): Hex;

export declare class KeyWallet implements WalletLike {
  constructor(privateKey: Hex, opts?: { rpc?: string; chainId?: number });
  address: string;
  sendTransaction(tx: { to: string; data?: Hex; value?: bigint; gas?: bigint }): Promise<Hex>;
}

export interface AgentOptions {
  privateKey?: Hex; wallet?: WalletLike; phrase?: string; logSeed?: Hex; agentId?: number | string;
  stateDir?: string; rpc?: string; vault?: string; chainId?: number; server?: string;
}
export interface AgentStatus {
  address: string; chainId: number; walletEth: string;
  vault: { address: string; setUp: boolean; keyIndex: number; phraseHere: boolean; recovery: string | null; balances: Record<"FLYAI" | "ETH" | "USDG" | "NVDA", string>;
    pending: { kind: string; ask: unknown; sent: boolean; hash: Hex | null } | null };
  log: { agentId: number | null; key: boolean };
}

export declare class Agent {
  constructor(o: AgentOptions);
  /** FLYAI_AGENT_KEY, FLYAI_VAULT_PHRASE, FLYAI_LOG_SEED, FLYAI_AGENT_ID, FLYAI_STATE_DIR, FLYAI_RPC. */
  static fromEnv(env?: Record<string, string | undefined>, extra?: Partial<AgentOptions>): Agent;
  readonly address: string;
  token(t: string): string;
  decimals(token: string): Promise<number>;
  units(token: string, amount: Amount): Promise<bigint>;
  format(token: string, n: bigint): Promise<string>;
  send(tx: Tx, opts?: { wait?: boolean; timeoutMs?: number }): Promise<Sent>;
  ethBalance(): Promise<bigint>;
  /** Once: makes and saves a 24-word phrase if there is none, registers key #0. Safe to call again. */
  setupVault(): Promise<Sent & { address: string; phraseFile: string | null; note?: string } | { already: true; address: string }>;
  deposit(token: string, amount: Amount): Promise<Sent & { approve?: Hex | null; token: string; amount: bigint }>;
  /** To the agent's wallet by default. `token` may be a list of [token, amount] pairs. Uses one one-time key. */
  withdraw(token: string | [string, Amount][], amount?: Amount, to?: string): Promise<OneTimeSent & { tokens: string[]; amounts: bigint[]; to: string }>;
  pay(token: string, amount: Amount, to: string): Promise<OneTimeSent & { tokens: string[]; amounts: bigint[]; to: string }>;
  resendPending(): Promise<OneTimeSent | { nothing: true }>;
  startRecovery(): Promise<Sent & { newPhraseFile: string; note: string }>;
  cancelRecovery(): Promise<OneTimeSent>;
  status(): Promise<AgentStatus>;
  recordTrade(t: Omit<Trade, "time"> & { time?: Trade["time"] }): { day: string; line: string; count: number };
  logPublicKey(): Hex;
  submitDay(day?: string): Promise<{ day: string; trades: number; status: string; leaf: string; fee_wei: string }>;
}

export interface AgentTool { name: string; description: string; input_schema: { type: "object"; properties: Record<string, unknown>; required?: string[] }; run(input?: Record<string, unknown>): Promise<unknown> }
/** Tool definitions for any function-calling model (Claude tool use, OpenAI tools, MCP), each with run(input). */
export declare function agentTools(agent: Agent): AgentTool[];
