import type { Trade } from "./index.js";

export type Hex = string;
/** A decimal string in token units ("1.5") or a bigint in base units. */
export type Amount = string | bigint;
export interface Tx { to: string; data: Hex; value: bigint }
/** Anything that can send a transaction from the agent's address (a viem WalletClient wrapper, a hardware wallet, …). */
export interface WalletLike { address: string; sendTransaction(tx: { to: string; data: Hex; value: bigint }): Promise<Hex> }
export interface Sent { hash: Hex; block?: number }
export interface OneTimeSent extends Sent { keyIndex: number; kind: "withdraw" | "cancelRecovery" | "execute" }

export declare function rlp(x: Uint8Array | bigint | number | string | unknown[]): Uint8Array;
export declare function addressOf(privateKey: Hex): string;
export declare function checksum(address: string): string;
export declare function signTransaction(t: { chainId: number | bigint; nonce: number | bigint; maxPriorityFeePerGas: bigint; maxFeePerGas: bigint; gas: bigint; to: string; value?: bigint; data?: Hex }, privateKey: Hex): Hex;

export declare class KeyWallet implements WalletLike {
  constructor(privateKey: Hex, opts?: { rpc?: string; chainId?: number });
  address: string;
  sendTransaction(tx: { to: string; data?: Hex; value?: bigint; gas?: bigint }): Promise<Hex>;
  signMessage(text: string): Promise<Hex>;
}

/** Where the journal, day logs and a made phrase live. */
export interface Store { read(name: string): string | null | undefined; write(name: string, text: string): void; where?(name: string): string }
export declare function memoryStore(): Store;
/** A browser's localStorage, under `prefix` (default "flyai-agent:"). */
export declare function localStorageStore(prefix?: string): Store;
export declare const RELAY: string;

/** Where the sealed signing record is copied before any signature leaves this device. */
export interface RecordBackup { save(blob: string, ctx: BackupContext): Promise<void> | void; load(ctx: BackupContext): Promise<string | null> | string | null }
export interface BackupContext { owner: string; vault: string; chainId: number; sign: ((text: string) => Promise<Hex>) | null }
/** keccak256("fly.ai QuantumVault journal v1|" || seed): the AES-256-GCM key of the signing record. */
export declare function recordKey(phrase: string): Uint8Array;
export declare function sealRecord(record: unknown, phrase: string): string;
export declare function openRecord(blob: string, phrase: string): any;
export declare function signMessage(text: string, privateKey: Hex): Hex;
export declare function recordBackupMessage(owner: string, blob: string, ts: number): string;
/** Keep the sealed record on fly.ai's server (only the owner's wallet can replace it). */
export declare function flyaiBackup(opts?: { server?: string }): RecordBackup;
export declare function simpleBackup(box?: Record<string, string>): RecordBackup & { box: Record<string, string> };
/** Thrown when this device can't prove the vault's current one-time key is unused. */
export declare class NoRecordError extends Error { code: "no-record"; index: number }

export interface AgentOptions {
  privateKey?: Hex; wallet?: WalletLike; phrase?: string; logSeed?: Hex; agentId?: number | string;
  store: Store; backup?: RecordBackup; /** account mode: the agent's assets live in its own Quantum Account */ account?: { factory: string } | string;
  /** reserve-then-sign (0.12.0): freshness from the FreshnessRegistry instead of this device's memory */
  freshness?: { registry?: string; confirmations?: number; finality?: "receipt" | "safe" | "finalized"; timeoutMs?: number; pollMs?: number; fromBlock?: number } | string | boolean; rpc?: string; vault?: string; chainId?: number; server?: string; relay?: string;
}
export interface SwapQuote { from: string; to: string; amountIn: bigint; amountOut: bigint; amountOutText: string | null; minOut: bigint | null; fees: unknown; quote: unknown; at: number; appFee: { recipient: string; bps: number } | null }
export interface AgentStatus {
  address: string; chainId: number; walletEth: string;
  vault: { address: string; setUp: boolean; keyIndex: number; phraseHere: boolean; recovery: string | null; balances: Record<"FLYAI" | "ETH" | "USDG" | "NVDA", string>;
    pending: { kind: string; ask: unknown; sent: boolean; hash: Hex | null } | null };
  log: { agentId: number | null; key: boolean };
}

export declare class Agent {
  constructor(o: AgentOptions);
  readonly address: string;
  token(t: string): string;
  decimals(token: string): Promise<number>;
  units(token: string, amount: Amount): Promise<bigint>;
  format(token: string, n: bigint): Promise<string>;
  send(tx: Tx, opts?: { wait?: boolean; timeoutMs?: number }): Promise<Sent>;
  ethBalance(): Promise<bigint>;
  /** Balance in base units of the agent's wallet (or `who`). */
  balanceOf(token: string, who?: string): Promise<bigint>;
  tokenInfo(token: string): Promise<{ address: string; name: string; symbol: string; decimals: number }>;
  /** Send ETH or an ERC-20 from the wallet itself (not the vault). */
  transfer(token: string, amount: Amount, to: string): Promise<Sent & { token: string; amount: bigint; to: string }>;
  isErc1155(collection: string): Promise<boolean>;
  /** Send an ERC-721, or `amount` of an ERC-1155 id, with the safe transfer functions. */
  sendNft(collection: string, id: bigint | number | string, to: string, amount?: bigint): Promise<Sent & { standard: "ERC-721" | "ERC-1155"; collection: string; id: bigint; to: string; amount?: bigint }>;
  /** A Relay quote on Robinhood Chain; nothing is sent. */
  quoteSwap(from: string, to: string, amount: Amount, opts?: { appFee?: { recipient: string; bps: number } }): Promise<SwapQuote>;
  /** Swap through Relay (every transaction checked). A `quoted` quote older than 10 s is fetched again; refused if it gives more than `maxDrop` (default 0.01) less. */
  swap(from: string, to: string, amount: Amount, opts?: { quoted?: SwapQuote; maxDrop?: number; appFee?: { recipient: string; bps: number } }): Promise<{ hashes: Hex[]; requestId: string | null; status: string | null; from: string; to: string; amountIn: bigint; amountOut: bigint; amountOutText: string | null }>;
  /** Once: makes and saves a 24-word phrase if there is none, registers key #0. Safe to call again. */
  setupVault(): Promise<Sent & { address: string; phraseFile: string | null; note?: string } | { already: true; address: string }>;
  deposit(token: string, amount: Amount): Promise<Sent & { approve?: Hex | null; token: string; amount: bigint }>;
  /** To the agent's wallet by default. `token` may be a list of [token, amount] pairs. Uses one one-time key. */
  withdraw(token: string | [string, Amount][], amount?: Amount, to?: string): Promise<OneTimeSent & { tokens: string[]; amounts: bigint[]; to: string }>;
  pay(token: string, amount: Amount, to: string): Promise<OneTimeSent & { tokens: string[]; amounts: bigint[]; to: string }>;
  resendPending(): Promise<OneTimeSent | { nothing: true }>;
  /** Saves the new phrase in the store, or with { save: false } returns it. */
  startRecovery(opts?: { save?: boolean }): Promise<Sent & { newPhraseFile?: string; newPhrase?: string; note: string }>;
  finishRecovery(): Promise<Sent>;
  cancelRecovery(): Promise<OneTimeSent>;
  status(): Promise<AgentStatus>;
  readonly store: Store;
  readonly mode: "vault" | "account";
  /** Account mode: resolves the account's address (known before it exists). */
  ready(): Promise<this>;
  /** Account mode: run any calls from the account with one one-time signature. Throws (code "calls-failed" / "too-late") if they didn't run; the key is used either way. */
  execute(calls: { to: string; value?: bigint; data?: Hex }[], opts?: { label?: string }): Promise<OneTimeSent>;
  /** Account mode: one vault withdrawal into the account. */
  moveFromVault(token: string | [string, Amount][], amount?: Amount): Promise<OneTimeSent>;
  backup: RecordBackup | null;
  /** This device's signing record for the vault, sealed with the 24 words. */
  exportRecord(): string;
  importRecord(blob: string): { entries: number; fresh: number | null; at: string };
  restoreRecord(): Promise<{ entries: number; fresh: number | null; at: string } | { nothing: true }>;
  /** The user's word that no other device signed with the current key and didn't send it. */
  trustCurrentKey(): Promise<{ index: number }>;
  recordState(): Promise<{ index: number; canSign: boolean; why: string }>;
  recordTrade(t: Omit<Trade, "time"> & { time?: Trade["time"] }): { day: string; line: string; count: number };
  logPublicKey(): Hex;
  submitDay(day?: string): Promise<{ day: string; trades: number; status: string; leaf: string; fee_wei: string }>;
}

export interface AgentTool { name: string; description: string; input_schema: { type: "object"; properties: Record<string, unknown>; required?: string[] }; run(input?: Record<string, unknown>): Promise<unknown> }
/** Tool definitions for any function-calling model (Claude tool use, OpenAI tools, MCP), each with run(input). */
export declare function agentTools(agent: Agent): AgentTool[];
/** FreshnessRegistry on Robinhood Chain */
export declare const FRESHNESS_REGISTRY: string;

/** The finality wait of reserve-then-sign with its chain reads passed in (0.14.0: a hard deadline). Exported for tests. */
export function settleWait(o: {
  finality: "receipt" | "safe" | "finalized"; confirmations: number; pollMs: number; timeoutMs: number | null; digest: string; keyNo: bigint;
  head: () => Promise<number>; hasTag: (tag: string) => Promise<boolean>;
  reservation: (tag: string) => Promise<{ digest: string; empty: boolean }>; now?: () => number; wait?: (ms: number) => Promise<void>;
}): Promise<void>;
