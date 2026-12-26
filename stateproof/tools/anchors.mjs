#!/usr/bin/env node
// Extends the public anchor list: verifies every Algorand state proof since the last entry, one after the other.
// Each state proof is checked against the signer set committed by the one before it, so the whole list
// follows from its first entry. Usage: node tools/anchors.mjs <anchors dir> [max proofs]
import { readFile, writeFile, readdir, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import * as SP from '../dist/stateproof.mjs';

const dir = process.argv[2] || 'anchors', max = Number(process.argv[3] || Infinity);
const START = 67975680;  // interval of the first KERBIQ stamp, 2026-12-17
const ALGOD = process.env.ALGOD_URL || 'https://mainnet-api.4160.nodely.dev', INDEXER = process.env.INDEXER_URL || 'https://mainnet-idx.4160.nodely.dev';
const b64 = b => Buffer.from(b).toString('base64');
async function get(url, bin) {
  for (let i = 0; ; i++) {
    try { const r = await fetch(url, { signal: AbortSignal.timeout(60000) }); if (!r.ok) throw new Error(`HTTP ${r.status}`); return bin ? new Uint8Array(await r.arrayBuffer()) : await r.json(); }
    catch (e) { if (i >= 5) throw new Error(`${url}: ${e.message}`); await new Promise(r => setTimeout(r, 1000 * 2 ** i)); }
  }
}
await mkdir(dir, { recursive: true });
const files = new Map();
for (const f of await readdir(dir)) if (/^\d+\.json$/.test(f)) files.set(Number(f.slice(0, -5)), JSON.parse(await readFile(join(dir, f), 'utf8')));
const put = (last, a) => {
  const n = SP.anchorFileNumber(last), first = (n * SP.ANCHORS_PER_FILE + 1) * SP.INTERVAL;
  if (!files.has(n)) files.set(n, { first, step: SP.INTERVAL, voters: [], ln: [] });
  const f = files.get(n), i = (last - first) / SP.INTERVAL;
  while (f.voters.length < i) { f.voters.push(null); f.ln.push(0); }
  f.voters[i] = b64(a.voters); f.ln[i] = a.lnProvenWeight;
};
const save = async () => { for (const [n, f] of files) await writeFile(join(dir, `${n}.json`), JSON.stringify(f) + '\n'); };

let last, anchor;
if (files.size) { const f = files.get(Math.max(...files.keys())); last = f.first + (f.voters.length - 1) * SP.INTERVAL; anchor = SP.anchorFromList(f, last); }
else { last = START; anchor = SP.anchorFromHeader(SP.parseHeader(await get(`${ALGOD}/v2/blocks/${START - SP.INTERVAL}?header-only=true&format=msgpack`, true))); put(last, anchor); }

const tip = (await get(`${ALGOD}/v2/status`))['last-round'];
let done = 0;
const page = from => get(`${INDEXER}/v2/transactions?tx-type=stpf&limit=20&min-round=${from}&max-round=${Math.min(tip, from + 3000)}`);
let from = last + 1, seen = new Map();
while (from <= tip && done < max) {
  const starts = [0, 1, 2, 3].map(i => from + i * 3001).filter(r => r <= tip);
  for (const p of await Promise.all(starts.map(page))) for (const t of p.transactions) { const x = SP.fromIndexer(t['state-proof-transaction']); seen.set(x.message.LastAttestedRound, x); }
  while (seen.has(last) && done < max) {
    const x = seen.get(last), r = SP.verifyStateProof(x.message, x.proof, anchor);
    seen.delete(last); last += SP.INTERVAL; anchor = r.next; put(last, anchor); done++;
  }
  from += starts.length * 3001;
  console.log(`verified ${done}, next interval ends at round ${last}`);
  await save();
}
if (seen.size && done < max) throw new Error(`gap: state proof for round ${last} not found`);
await save();
console.log(`anchor list complete up to round ${last} (chain tip ${tip})`);
