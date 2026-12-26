// kerbiq – zero-dependency client. Node >= 18 (global fetch + WebCrypto).
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile, writeFile, readdir, stat } from 'node:fs/promises';
import { join } from 'node:path';

export const DEFAULT_API = 'https://kerbiq.de/api/v1';
export const DEFAULT_INDEXER = 'https://mainnet-idx.4160.nodely.dev';
export const DEFAULT_ALGOD = 'https://mainnet-api.4160.nodely.dev';
export const DEFAULT_ANCHORS = 'https://raw.githubusercontent.com/kerbiq/kerbiq/main/stateproof/anchors';
export const MAINNET_GENESIS = 'wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=';
export const NOTE_PREFIX = 'kerbiq/v1:sha256:';
export const MERKLE_NOTE_PREFIX = 'kerbiq/v1:merkle-sha256:';
export const MERKLE_SCHEME = 'kerbiq-merkle-v1';
const HEX64 = /^[a-f0-9]{64}$/;

export class KerbiqError extends Error {
  constructor(message, status, body) { super(message); this.name = 'KerbiqError'; this.status = status; this.body = body; }
}

/** SHA-256 of a Buffer/Uint8Array/string, as lowercase hex. */
export function hashBytes(data) {
  return createHash('sha256').update(data).digest('hex');
}

/** SHA-256 of a file, streamed (works for large log archives). */
export function hashFile(path) {
  return new Promise((resolve, reject) => {
    const h = createHash('sha256');
    createReadStream(path).on('error', reject).on('data', c => h.update(c)).on('end', () => resolve(h.digest('hex')));
  });
}

// --- Merkle batches (scheme kerbiq-merkle-v1, see PROOF-FORMAT.md) ---
// leaf = SHA-256(0x00 || fileHash), node = SHA-256(0x01 || left || right), odd last node is carried up unchanged.
const sha = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const B0 = Buffer.from([0]), B1 = Buffer.from([1]);
export function merkleLeaf(hashHex) { return sha(B0, Buffer.from(hashHex, 'hex')).toString('hex'); }

/** Build a Merkle tree over SHA-256 hex hashes. Returns { root, paths } (paths[i] = [{side:'L'|'R', hash}]). */
export function merkleTree(hashes) {
  if (!hashes.length) throw new KerbiqError('empty batch');
  let level = hashes.map(h => sha(B0, Buffer.from(h, 'hex')));
  const pos = hashes.map((_, i) => i), paths = hashes.map(() => []);
  while (level.length > 1) {
    for (let i = 0; i < hashes.length; i++) {
      const p = pos[i];
      if (p % 2 === 0) { if (p + 1 < level.length) paths[i].push({ side: 'R', hash: level[p + 1].toString('hex') }); }
      else paths[i].push({ side: 'L', hash: level[p - 1].toString('hex') });
      pos[i] = p >> 1;
    }
    const next = [];
    for (let j = 0; j < level.length; j += 2) next.push(j + 1 < level.length ? sha(B1, level[j], level[j + 1]) : level[j]);
    level = next;
  }
  return { root: level[0].toString('hex'), paths };
}

/** Recompute the Merkle root from a file hash and its path. */
export function merkleRootFromPath(hashHex, path) {
  let h = sha(B0, Buffer.from(hashHex, 'hex'));
  for (const s of path) {
    if (!/^[a-f0-9]{64}$/.test(s?.hash || '') || (s.side !== 'L' && s.side !== 'R')) throw new KerbiqError('malformed Merkle path');
    const x = Buffer.from(s.hash, 'hex');
    h = s.side === 'L' ? sha(B1, x, h) : sha(B1, h, x);
  }
  return h.toString('hex');
}

/**
 * Stamp a SHA-256 hash via the KERBIQ API. Only the hash leaves your machine.
 * @returns {Promise<{existing:boolean, proof:object}>}
 */
export async function stampHash(hash, { apiKey = process.env.KERBIQ_API_KEY, apiUrl = process.env.KERBIQ_API_URL || DEFAULT_API, fetchImpl = fetch } = {}) {
  hash = String(hash).toLowerCase();
  if (!HEX64.test(hash)) throw new KerbiqError('hash must be 64 hex chars (SHA-256)');
  if (!apiKey) throw new KerbiqError('API key missing: pass {apiKey} or set KERBIQ_API_KEY');
  const r = await fetchImpl(`${apiUrl}/stamp.php`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ hash }),
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new KerbiqError(body.error || `HTTP ${r.status}`, r.status, body);
  return body;
}

/** Hash a file, stamp it, write `<file>.kerbiq.json` next to it. */
export async function stampFile(path, opts = {}) {
  const hash = await hashFile(path);
  const res = await stampHash(hash, opts);
  const out = opts.out || `${path}.kerbiq.json`;
  await writeFile(out, JSON.stringify(res.proof, null, 2));
  return { ...res, hash, out };
}

/** Build the full .kerbiq.json for one leaf from a batch API response. */
export function proofFromBatch(batch, leaf) {
  const { scheme, root, size, ...base } = batch;
  return { kerbiq: 1, hash: { alg: 'sha256', value: leaf.hash },
    merkle: { scheme, root, size, index: leaf.index, path: leaf.path }, file: null, ...base };
}

/**
 * Stamp many hashes with one Algorand transaction (Merkle batch). Each hash still gets its own proof.
 * Lists larger than your plan's batch limit are split automatically.
 * @returns {Promise<{proofs: Map<string, object>, batches: object[], existing: string[]}>}
 */
export async function stampHashes(hashes, opts = {}) {
  const { apiKey = process.env.KERBIQ_API_KEY, apiUrl = process.env.KERBIQ_API_URL || DEFAULT_API, fetchImpl = fetch } = opts;
  const list = [...new Set(hashes.map(h => String(h).toLowerCase()))];
  const bad = list.find(h => !HEX64.test(h));
  if (bad !== undefined) throw new KerbiqError(`not a SHA-256 hex hash: ${bad}`);
  if (!apiKey) throw new KerbiqError('API key missing: pass {apiKey} or set KERBIQ_API_KEY');
  let size = opts.batchSize || 10000;
  const proofs = new Map(), batches = [], existing = [];
  for (let i = 0; i < list.length;) {
    const chunk = list.slice(i, i + size);
    const r = await fetchImpl(`${apiUrl}/batch.php`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ hashes: chunk }),
    });
    const body = await r.json().catch(() => ({}));
    if (r.status === 413 && body.max && body.max < chunk.length) { size = body.max; continue; }
    if (!r.ok) throw new KerbiqError(body.error || `HTTP ${r.status}`, r.status, body);
    if (body.batch) { batches.push(body.batch); for (const l of body.leaves) proofs.set(l.hash, proofFromBatch(body.batch, l)); }
    for (const e of body.existing || []) { existing.push(e.hash); proofs.set(e.hash, await fetchProof({ hash: e.hash }, { apiUrl, fetchImpl })); }
    i += chunk.length;
  }
  return { proofs, batches, existing };
}

/** Hash files (directories are walked recursively), stamp them in batches, write `<file>.kerbiq.json` next to each. */
export async function stampFiles(paths, opts = {}) {
  const files = [];
  const walk = async p => {
    if ((await stat(p)).isDirectory()) { for (const e of await readdir(p)) await walk(join(p, e)); }
    else if (!p.endsWith('.kerbiq.json')) files.push(p);
  };
  for (const p of paths) await walk(p);
  const hashes = [];
  for (const f of files) hashes.push(await hashFile(f));
  const res = await stampHashes(hashes, opts);
  const out = [];
  for (let i = 0; i < files.length; i++) {
    const proof = res.proofs.get(hashes[i]);
    await writeFile(`${files[i]}.kerbiq.json`, JSON.stringify(proof, null, 2));
    out.push({ file: files[i], hash: hashes[i], out: `${files[i]}.kerbiq.json`, existing: res.existing.includes(hashes[i]), proof });
  }
  return { files: out, batches: res.batches };
}

/** Fetch the latest version of a proof (post-quantum fields are filled in 25–70 min after stamping). */
export async function fetchProof({ txid, hash }, { apiUrl = process.env.KERBIQ_API_URL || DEFAULT_API, fetchImpl = fetch } = {}) {
  const q = txid ? `txid=${encodeURIComponent(txid)}` : `hash=${encodeURIComponent(hash)}`;
  const r = await fetchImpl(`${apiUrl}/proof.php?${q}`);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new KerbiqError(body.error || `HTTP ${r.status}`, r.status, body);
  return body;
}

// Level 3: transaction -> block -> Falcon-signed state proof (src/stateproof.js, bundled, no dependencies).
async function checkStateProof(proof, tx, { algod, anchorsUrl, fetchImpl }) {
  const { checkPostQuantum } = await import('./stateproof.js');
  const get = async url => { const r = await fetchImpl(url); if (!r.ok) throw new KerbiqError(`HTTP ${r.status}`, r.status); return r; };
  return checkPostQuantum(proof, tx, { algod, getBytes: async url => new Uint8Array(await (await get(url)).arrayBuffer()),
    loadAnchors: anchorsUrl ? async n => (await get(`${anchorsUrl}/${n}.json`)).json() : null });
}

/**
 * Verify a proof against Algorand mainnet via a public indexer. Does not contact KERBIQ.
 * @param {object} proof  parsed .kerbiq.json
 * @param {{fileHash?:string, indexer?:string, algod?:string, anchorsUrl?:string|null}} opts
 */
export async function verifyProof(proof, { fileHash, indexer = DEFAULT_INDEXER, algod = DEFAULT_ALGOD, anchorsUrl = DEFAULT_ANCHORS, fetchImpl = fetch } = {}) {
  const checks = [];
  const add = (id, ok, detail) => checks.push({ id, ok, detail });
  const expected = String(proof?.hash?.value || '').toLowerCase();
  const txid = proof?.chain?.txid;
  if (!HEX64.test(expected)) add('format', false, 'proof has no valid sha256 value');
  if (!/^[A-Z2-7]{52}$/.test(txid || '')) add('format', false, 'proof has no valid transaction id');
  if (checks.length) return { valid: false, checks };

  if (fileHash) add('file', fileHash === expected, fileHash === expected ? 'file matches the stamped hash' : 'file does NOT match the stamped hash');

  const r = await fetchImpl(`${indexer}/v2/transactions/${txid}`);
  if (r.status === 404) { add('chain', false, 'transaction not found on Algorand mainnet'); return { valid: false, checks }; }
  if (!r.ok) throw new KerbiqError(`indexer HTTP ${r.status}`, r.status);
  const t = (await r.json()).transaction;
  add('network', t['genesis-hash'] === MAINNET_GENESIS, t['genesis-hash'] === MAINNET_GENESIS ? 'Algorand mainnet' : 'not mainnet');
  const note = Buffer.from(t.note || '', 'base64').toString('utf8');
  if (proof.merkle) {
    let root = null;
    try { if (proof.merkle.scheme === MERKLE_SCHEME) root = merkleRootFromPath(expected, proof.merkle.path || []); } catch {}
    const pathOk = root !== null && root === proof.merkle.root;
    add('merkle', pathOk, pathOk ? `hash is leaf ${proof.merkle.index + 1} of ${proof.merkle.size} in a Merkle batch` : 'Merkle path does not lead to the batch root');
    const noteOk = pathOk && note === MERKLE_NOTE_PREFIX + root;
    add('note', noteOk, noteOk ? 'Merkle root found unchanged in transaction note' : 'transaction note does not match the Merkle root');
  } else {
    add('note', note === NOTE_PREFIX + expected, note === NOTE_PREFIX + expected ? 'hash found unchanged in transaction note' : 'transaction note does not match hash');
  }
  const roundOk = !proof.chain.round || proof.chain.round === t['confirmed-round'];
  const time = new Date(t['round-time'] * 1000).toISOString();
  add('time', roundOk, `confirmed in round ${t['confirmed-round']} at ${time}`);
  const has = Boolean(proof.inclusion?.lightHeaderProof && proof.inclusion?.stateProof);
  const pq = has ? await checkStateProof(proof, t, { algod, anchorsUrl, fetchImpl }) : { ok: null };
  add('postQuantum', pq.ok, !has ? 'state proof chain not yet in this proof file (fetch again later)'
    : pq.ok ? `post-quantum chain verified: ${pq.signatures} Falcon signatures confirm the block (state proof up to round ${pq.stateProofRound}); start value from ${pq.anchor === 'list' ? 'the published anchor list' : 'the Algorand node, not in the published anchor list yet'}`
    : pq.ok === false ? `post-quantum chain does NOT match this stamp: ${pq.reason}`
    : `state proof chain included, but not checkable right now (${pq.reason})`);
  return { valid: checks.every(c => c.ok !== false), round: t['confirmed-round'], time, postQuantumChain: has, postQuantumVerified: pq.ok === true, postQuantumAnchor: pq.anchor ?? null, checks };
}

/** Convenience: verify a proof file, optionally against the original file. */
export async function verifyFile(proofPath, originalPath, opts = {}) {
  const proof = JSON.parse(await readFile(proofPath, 'utf8'));
  const fileHash = originalPath ? await hashFile(originalPath) : undefined;
  return verifyProof(proof, { ...opts, fileHash });
}
export * from './seal.js';
