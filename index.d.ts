export declare const ALG: "ML-DSA-65";
export declare const SERVER: string;
export declare const CHAIN_ID: number;
export declare const IDENTITY_REGISTRY: string;

export interface Key { seed: string; publicKey: string; secretKey: string }
export interface Trade { time: string | number | Date; symbol: string; side: string; qty?: string | number; usd?: string | number; price?: string | number; tx?: string; tag?: string }
export interface SignedDay { day: string; trades: string[]; root: string; message: string; signature: string }
export interface ProofStep { hash: string; left: boolean }

export declare function generateKey(seed?: string): Key;
export declare function agentFileEntry(publicKey: string, opts?: { wallets?: string[] }): { quantum: { alg: "ML-DSA-65"; publicKey: string; wallets?: string[] } };
export declare function tradeLine(t: Trade): string;
export declare function merkleRoot(lines: string[]): string;
export declare function dayMessage(agentId: number, day: string, trades: number, root: string): string;
export declare function signDay(a: { agentId: number; day: string | Date; lines: string[]; secretKey: string }): SignedDay;
export declare function verifyDay(signed: SignedDay, agentId: number, publicKey: string): boolean;
export declare function rootFromProof(leaf: string, proof: ProofStep[]): string;

export declare class Client {
  constructor(server?: string);
  register(agentId: number): Promise<any>;
  /** Proof that an agent signed two different logs for one day: its bond goes to your signed-in wallet. */
  evidence(agentId: number, signed: SignedDay, session: string): Promise<any>;
  submitDay(agentId: number, signed: SignedDay): Promise<{ status: string; day: string; leaf: string; fee_wei: string }>;
  agent(agentId: number): Promise<any>;
  day(agentId: number, day: string | Date): Promise<any>;
}
