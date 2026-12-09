export type Hex = string;
export interface Call { to: string; value: bigint; data: Hex }
export interface Tx { to: string; data: Hex; value: bigint }
/** QuantumAccountFactory on Robinhood Chain. */
export declare const FACTORY: string;
export declare const ACCOUNT_DOMAIN: "fly.ai QuantumAccount v1|";
export declare function accountSeed(phrase: string): Uint8Array;
export declare function accountKeyContext(account: string, index: bigint | number, opts?: { chainId?: number }): Hex;
export declare function accountKey(phrase: string, account: string, index: bigint | number, opts?: { chainId?: number }): Hex;
export declare function callsHash(calls: Call[]): Hex;
export declare function executeDigest(a: { account: string; index: bigint | number; key: Hex; calls: Call[]; deadline: bigint | number; nextKey: Hex; chainId?: number }): Hex;
export declare function accountCancelDigest(a: { account: string; index: bigint | number; key: Hex; deadline: bigint | number; nextKey: Hex; chainId?: number }): Hex;
export declare function createTx(factory: string, key0: Hex): Tx;
export declare function executeTx(account: string, a: { calls: Call[]; deadline: bigint | number; sig: Hex[]; nextKey: Hex }): Tx;
export declare function accountCancelTx(account: string, a: { deadline: bigint | number; sig: Hex[]; nextKey: Hex }): Tx;
export declare function startAccountRecoveryTx(account: string, newKey: Hex): Tx;
export declare function finishAccountRecoveryTx(account: string): Tx;
export declare const call: {
  eth(to: string, value: bigint | number): Call;
  erc20Transfer(token: string, to: string, amount: bigint | number): Call;
  erc20Approve(token: string, spender: string, amount: bigint | number): Call;
  erc721Send(collection: string, from: string, to: string, id: bigint | number): Call;
  erc1155Send(collection: string, from: string, to: string, id: bigint | number, amount: bigint | number): Call;
};
export interface AccountState { exists: boolean; owner: string | null; key: Hex; index: bigint; recoveryAt: number; recoveryKey: Hex }
export interface PreparedAccountCall { kind: "execute" | "cancelRecovery"; owner: string; account: string; index: bigint; key: Hex; digest: Hex; deadline: bigint; nextKey: Hex; tx: Tx }
export declare class Accounts {
  constructor(opts?: { rpc?: string; factory?: string; chainId?: number });
  /** The account of `owner`, whether or not it exists yet (CREATE2). */
  accountOf(owner: string): Promise<string>;
  exists(account: string): Promise<boolean>;
  state(account: string): Promise<AccountState>;
  now(): Promise<bigint>;
  createTx(phrase: string, owner: string): Promise<{ account: string; tx: Tx }>;
  phraseMatches(phrase: string, owner: string): Promise<boolean>;
  /** Signs with the account's CURRENT one-time key: keep the result and resend it; never prepare other calls for the same index. */
  prepareExecute(a: { phrase: string; owner: string; calls: Call[]; deadline?: bigint | number }): Promise<PreparedAccountCall>;
  prepareCancelRecovery(a: { phrase: string; owner: string; deadline?: bigint | number }): Promise<PreparedAccountCall>;
  prepareRecovery(a: { newPhrase: string; owner: string }): Promise<{ kind: "startRecovery"; owner: string; account: string; index: bigint; key: Hex; tx: Tx }>;
}
