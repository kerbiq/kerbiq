export const DEFAULT_API: string;
export const DEFAULT_INDEXER: string;
export const MAINNET_GENESIS: string;
export const NOTE_PREFIX: string;
export const MERKLE_NOTE_PREFIX: string;
export const MERKLE_SCHEME: 'kerbiq-merkle-v1';
export interface MerkleStep { side: 'L' | 'R'; hash: string }
export class KerbiqError extends Error { status?: number; body?: unknown; }
export interface KerbiqProof {
  kerbiq: 1;
  hash: { alg: 'sha256'; value: string };
  merkle?: { scheme: 'kerbiq-merkle-v1'; root: string; size: number; index: number; path: MerkleStep[] };
  file: { name: string; size: number } | null;
  chain: { network: 'algorand-mainnet'; genesisHash: string; txid: string; round: number; roundTime: string; sender: string; note: string };
  inclusion: { txProof: object | null; lightHeaderProof: object | null; stateProofRound: number | null; stateProof?: object };
  issuedBy: string; issuedAt: string;
}
export interface ClientOpts { apiKey?: string; apiUrl?: string; fetchImpl?: typeof fetch }
export interface Check { id: string; ok: boolean | null; detail: string }
export interface VerifyResult { valid: boolean; round?: number; time?: string; postQuantumChain?: boolean; checks: Check[] }
export function hashBytes(data: string | Uint8Array): string;
export function hashFile(path: string): Promise<string>;
export function stampHash(hash: string, opts?: ClientOpts): Promise<{ existing: boolean; proof: KerbiqProof }>;
export function stampFile(path: string, opts?: ClientOpts & { out?: string }): Promise<{ existing: boolean; proof: KerbiqProof; hash: string; out: string }>;
export function merkleLeaf(hashHex: string): string;
export function merkleTree(hashes: string[]): { root: string; paths: MerkleStep[][] };
export function merkleRootFromPath(hashHex: string, path: MerkleStep[]): string;
export function proofFromBatch(batch: object, leaf: { hash: string; index: number; path: MerkleStep[] }): KerbiqProof;
export function stampHashes(hashes: string[], opts?: ClientOpts & { batchSize?: number }): Promise<{ proofs: Map<string, KerbiqProof>; batches: object[]; existing: string[] }>;
export function stampFiles(paths: string[], opts?: ClientOpts & { batchSize?: number }): Promise<{ files: { file: string; hash: string; out: string; existing: boolean; proof: KerbiqProof }[]; batches: object[] }>;
export function fetchProof(q: { txid?: string; hash?: string }, opts?: ClientOpts): Promise<KerbiqProof>;
export function verifyProof(proof: KerbiqProof, opts?: { fileHash?: string; indexer?: string; fetchImpl?: typeof fetch }): Promise<VerifyResult>;
export function verifyFile(proofPath: string, originalPath?: string, opts?: { indexer?: string }): Promise<VerifyResult>;
