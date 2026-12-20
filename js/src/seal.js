// Log sealing (kerbiq-seal-v1): seal append-only logs (JSONL, text) in segments.
// Each run seals the bytes written since the last run: a small manifest (byte range, SHA-256,
// Merkle root over the lines, link to the previous manifest) is stamped on Algorand.
// Editing, deleting or reordering anything already sealed breaks the check in verifyLog().
import { createHash } from 'node:crypto';
import { open, readFile, writeFile, readdir, mkdir, stat, unlink } from 'node:fs/promises';
import { join, basename } from 'node:path';
import { KerbiqError, merkleTree, merkleRootFromPath, stampHashes, verifyProof } from './index.js';

export const SEAL_SCHEME = 'kerbiq-seal-v1';
const hex = b => createHash('sha256').update(b).digest('hex');
const NL = 0x0a;

/** Folder that holds the manifests and proofs of a log: `<log>.kerbiq/`. */
export function sealDir(logPath) { return `${logPath}.kerbiq`; }
const manName = seq => `seal-${String(seq).padStart(6, '0')}.json`;

/** Canonical bytes of a manifest: keys in fixed order, no whitespace. The stamped hash is SHA-256 of these bytes. */
export function manifestBytes(m) {
  const o = { scheme: SEAL_SCHEME, log: m.log, seq: m.seq, from: m.from, to: m.to, lines: m.lines,
    sha256: m.sha256, lineRoot: m.lineRoot, prev: m.prev, sealedAt: m.sealedAt };
  return Buffer.from(JSON.stringify(o), 'utf8');
}

/** Split a buffer that ends with "\n" into lines (without the "\n") and return their SHA-256 hashes. */
export function lineHashes(buf) {
  const out = [];
  let s = 0;
  for (let i = 0; i < buf.length; i++) if (buf[i] === NL) { out.push(hex(buf.subarray(s, i))); s = i + 1; }
  return out;
}

async function readRange(path, from, to) {
  const fh = await open(path, 'r');
  try {
    const buf = Buffer.alloc(to - from);
    let off = 0;
    while (off < buf.length) {
      const { bytesRead } = await fh.read(buf, off, buf.length - off, from + off);
      if (!bytesRead) break;
      off += bytesRead;
    }
    return buf.subarray(0, off);
  } finally { await fh.close(); }
}

/** Load all manifests of a log in order. Returns [{ seq, file, bytes, manifest, proofFile }]. */
export async function loadSeals(logPath) {
  const dir = sealDir(logPath);
  let names;
  try { names = await readdir(dir); } catch { return []; }
  const list = [];
  for (const n of names.filter(n => /^seal-\d{6,}\.json$/.test(n)).sort()) {
    const file = join(dir, n);
    const bytes = await readFile(file);
    list.push({ seq: Number(n.slice(5, -5)), file, bytes, manifest: JSON.parse(bytes.toString('utf8')), proofFile: `${file}.kerbiq.json` });
  }
  return list;
}

/**
 * Seal the new part of one or more logs. All new segments go into one Merkle batch (one transaction).
 * Only complete lines are sealed; a half-written last line waits for the next run.
 * @returns {Promise<{ sealed: object[], skipped: object[], batches: object[] }>}
 */
export async function sealLogs(paths, opts = {}) {
  const now = opts.now || (() => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'));
  const pending = [], skipped = [];
  for (const logPath of paths) {
    const seals = await loadSeals(logPath);
    const last = seals.at(-1);
    const size = (await stat(logPath)).size;
    const from = last ? last.manifest.to : 0;
    if (size < from) throw new KerbiqError(`${logPath} is shorter than its sealed part (${size} < ${from} bytes). Was it truncated or rotated? Start a new log file and keep the old one with its .kerbiq folder.`);
    if (last) {
      const prevBytes = await readRange(logPath, last.manifest.from, last.manifest.to);
      if (hex(prevBytes) !== last.manifest.sha256) throw new KerbiqError(`${logPath}: the last sealed segment (seal ${last.seq}) was modified. Run verify-log for details.`);
    }
    const chunk = await readRange(logPath, from, size);
    const end = chunk.lastIndexOf(NL) + 1;
    if (end === 0) { skipped.push({ log: logPath, reason: size === from ? 'no new data' : 'no complete new line yet' }); continue; }
    const body = chunk.subarray(0, end);
    const lh = lineHashes(body);
    const manifest = { scheme: SEAL_SCHEME, log: basename(logPath), seq: (last?.seq || 0) + 1, from, to: from + end, lines: lh.length,
      sha256: hex(body), lineRoot: merkleTree(lh).root, prev: last ? hex(last.bytes) : null, sealedAt: now() };
    const bytes = manifestBytes(manifest);
    pending.push({ log: logPath, manifest, bytes, hash: hex(bytes), file: join(sealDir(logPath), manName(manifest.seq)) });
  }
  if (!pending.length) return { sealed: [], skipped, batches: [] };

  for (const p of pending) { await mkdir(sealDir(p.log), { recursive: true }); await writeFile(p.file, p.bytes); }
  let res;
  try { res = await stampHashes(pending.map(p => p.hash), opts); }
  catch (e) { for (const p of pending) await unlink(p.file).catch(() => {}); throw e; }
  const sealed = [];
  for (const p of pending) {
    const proof = res.proofs.get(p.hash);
    proof.file = { name: basename(p.file), size: p.bytes.length };
    await writeFile(`${p.file}.kerbiq.json`, JSON.stringify(proof, null, 2));
    sealed.push({ log: p.log, seq: p.manifest.seq, from: p.manifest.from, to: p.manifest.to, lines: p.manifest.lines, manifest: p.file, proof });
  }
  return { sealed, skipped, batches: res.batches };
}

/**
 * Verify a sealed log: byte ranges, hashes, the chain of manifests, and (unless offline) each stamp on Algorand.
 * @returns {Promise<{ valid: boolean, seals: number, sealedBytes: number, sealedLines: number, unsealedBytes: number, firstTime?: string, lastTime?: string, checks: {id:string, ok:boolean|null, detail:string}[] }>}
 */
export async function verifyLog(logPath, opts = {}) {
  const checks = [];
  const add = (id, ok, detail) => checks.push({ id, ok, detail });
  const seals = await loadSeals(logPath);
  const size = (await stat(logPath)).size;
  if (!seals.length) { add('seals', false, `no seals found in ${sealDir(logPath)}`); return { valid: false, seals: 0, sealedBytes: 0, sealedLines: 0, unsealedBytes: size, checks }; }
  let prev = null, lines = 0, firstTime, lastTime;
  for (const s of seals) {
    const m = s.manifest, tag = `seal ${s.seq}`;
    const bad = msg => add(`seal-${s.seq}`, false, `${tag}: ${msg}`);
    if (m.scheme !== SEAL_SCHEME || m.seq !== s.seq) { bad('unknown format or wrong sequence number'); continue; }
    if (!manifestBytes(m).equals(s.bytes)) { bad('manifest file is not in canonical form (edited?)'); continue; }
    if (m.seq !== (prev ? prev.manifest.seq + 1 : 1)) bad(`gap in the sequence (expected ${prev ? prev.manifest.seq + 1 : 1})`);
    if (m.from !== (prev ? prev.manifest.to : 0)) bad(`starts at byte ${m.from}, previous seal ended at ${prev ? prev.manifest.to : 0}`);
    if (m.prev !== (prev ? hex(prev.bytes) : null)) bad('link to the previous manifest is broken');
    if (m.to > size) { bad(`log is shorter than the sealed range (${size} < ${m.to} bytes)`); prev = s; continue; }
    const body = await readRange(logPath, m.from, m.to);
    if (hex(body) !== m.sha256) {
      const lh = lineHashes(body.at(-1) === NL ? body : Buffer.concat([body, Buffer.from([NL])]));
      bad(`bytes ${m.from}–${m.to} were MODIFIED after sealing` + (lh.length === m.lines ? ` (line count unchanged, ${m.lines} lines)` : ` (now ${lh.length} lines, sealed ${m.lines})`));
      prev = s; continue;
    }
    if (merkleTree(lineHashes(body)).root !== m.lineRoot) { bad('line root does not match'); prev = s; continue; }
    let proof;
    try { proof = JSON.parse(await readFile(s.proofFile, 'utf8')); } catch { bad(`proof file missing: ${s.proofFile}`); prev = s; continue; }
    const mh = hex(s.bytes);
    if (proof?.hash?.value !== mh) { bad('proof belongs to a different manifest'); prev = s; continue; }
    if (!opts.offline) {
      const v = await verifyProof(proof, { fileHash: mh, indexer: opts.indexer, fetchImpl: opts.fetchImpl });
      if (!v.valid) { bad('stamp NOT confirmed on Algorand: ' + v.checks.filter(c => c.ok === false).map(c => c.detail).join('; ')); prev = s; continue; }
    }
    const t = proof.chain?.roundTime || m.sealedAt;
    firstTime ??= t; lastTime = t;
    lines += m.lines;
    add(`seal-${s.seq}`, true, `${tag}: bytes ${m.from}–${m.to}, ${m.lines} lines, ${opts.offline ? 'stamped (not checked online)' : 'on Algorand'} at ${t}`);
    prev = s;
  }
  const sealedBytes = seals.at(-1).manifest.to;
  const unsealed = Math.max(0, size - sealedBytes);
  if (unsealed) add('tail', null, `${unsealed} bytes at the end are not sealed yet`);
  return { valid: checks.every(c => c.ok !== false), seals: seals.length, sealedBytes, sealedLines: lines, unsealedBytes: unsealed, firstTime, lastTime, checks };
}

/**
 * Proof for a single line (1-based), to show one log entry to an auditor without the rest of the log.
 * Contains the line hash, its Merkle path to the manifest's lineRoot, the manifest and the stamp proof.
 */
export async function proveLine(logPath, lineNo) {
  const seals = await loadSeals(logPath);
  let first = 1;
  for (const s of seals) {
    const m = s.manifest;
    if (lineNo < first + m.lines) {
      const body = await readRange(logPath, m.from, m.to);
      const lh = lineHashes(body);
      const i = lineNo - first;
      const { root, paths } = merkleTree(lh);
      if (root !== m.lineRoot) throw new KerbiqError(`seal ${s.seq} does not match the log anymore`);
      return { scheme: SEAL_SCHEME, line: lineNo, lineIndex: i, lineHash: lh[i], path: paths[i],
        manifest: m, stamp: JSON.parse(await readFile(s.proofFile, 'utf8')) };
    }
    first += m.lines;
  }
  throw new KerbiqError(`line ${lineNo} is not sealed yet`);
}

/** Check a line proof from proveLine(). Pass the line text (without "\n") to check it too. */
export async function verifyLineProof(lp, lineText, opts = {}) {
  const checks = [];
  const add = (id, ok, detail) => checks.push({ id, ok, detail });
  if (lineText !== undefined) {
    const ok = hex(Buffer.from(lineText, 'utf8')) === lp.lineHash;
    add('line', ok, ok ? 'line text matches' : 'line text does NOT match');
  }
  const rootOk = merkleRootFromPath(lp.lineHash, lp.path) === lp.manifest.lineRoot;
  add('path', rootOk, rootOk ? 'line is part of the sealed segment' : 'Merkle path does not lead to the line root');
  const mh = hex(manifestBytes(lp.manifest));
  const v = await verifyProof(lp.stamp, { fileHash: mh, indexer: opts.indexer, fetchImpl: opts.fetchImpl });
  for (const c of v.checks) checks.push(c);
  return { valid: checks.every(c => c.ok !== false), time: v.time, checks };
}

