import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, appendFile, readFile, rm, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sealLogs, verifyLog, proveLine, verifyLineProof, merkleTree, MAINNET_GENESIS, MERKLE_NOTE_PREFIX } from '../src/index.js';

// Fake KERBIQ API + indexer: batch.php builds a real Merkle tree, the indexer returns the root as note.
function fakeChain() {
  const txs = new Map(), txRound = new Map(); let n = 0;
  const res = (status, body) => ({ ok: status < 400, status, json: async () => body });
  return async (url, init) => {
    if (url.endsWith('/batch.php')) {
      const { hashes } = JSON.parse(init.body);
      const { root, paths } = merkleTree(hashes);
      const txid = 'A'.repeat(51) + 'BCDEFGHIJK'[n++];
      txs.set(txid, root); txRound.set(txid, 1000 + n);
      const batch = { scheme: 'kerbiq-merkle-v1', root, size: hashes.length,
        chain: { network: 'algorand-mainnet', genesisHash: MAINNET_GENESIS, txid, round: 1000 + n, roundTime: '2026-12-20T12:00:00Z', sender: 'S', note: MERKLE_NOTE_PREFIX + root },
        inclusion: { txProof: null, lightHeaderProof: null, stateProofRound: null }, issuedBy: 'test', issuedAt: '2026-12-20T12:00:00Z' };
      return res(201, { existing: [], batch, leaves: hashes.map((hash, index) => ({ hash, index, path: paths[index] })) });
    }
    const m = url.match(/\/v2\/transactions\/([A-Z2-7]{52})$/);
    if (m && txs.has(m[1])) return res(200, { transaction: { 'genesis-hash': MAINNET_GENESIS, note: Buffer.from(MERKLE_NOTE_PREFIX + txs.get(m[1])).toString('base64'), 'confirmed-round': txRound.get(m[1]), 'round-time': 1797768000 } });
    return res(404, {});
  };
}

test('seal, append, seal again, verify, detect tampering', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'kq-seal-'));
  const log = join(dir, 'agent.jsonl'), log2 = join(dir, 'other.log');
  const opts = { apiKey: 'kq_test', fetchImpl: fakeChain() };
  await writeFile(log, '{"a":1}\n{"a":2}\n{"a":3, partial');
  await writeFile(log2, 'x\n');

  let r = await sealLogs([log, log2], opts);
  assert.equal(r.sealed.length, 2);
  assert.equal(r.batches.length, 1, 'two logs, one transaction');
  assert.equal(r.sealed[0].lines, 2, 'half-written last line waits');

  r = await sealLogs([log], opts);
  assert.equal(r.sealed.length, 0);
  assert.equal(r.skipped[0].reason, 'no complete new line yet');

  await appendFile(log, '}\n{"a":4}\n');
  r = await sealLogs([log], opts);
  assert.equal(r.sealed[0].seq, 2);
  assert.equal(r.sealed[0].lines, 2);

  let v = await verifyLog(log, { fetchImpl: opts.fetchImpl });
  assert.equal(v.valid, true, JSON.stringify(v.checks));
  assert.equal(v.seals, 2);
  assert.equal(v.sealedLines, 4);
  assert.equal(v.unsealedBytes, 0);

  const lp = await proveLine(log, 3);
  assert.equal((await verifyLineProof(lp, '{"a":3, partial}', { fetchImpl: opts.fetchImpl })).valid, true);
  assert.equal((await verifyLineProof(lp, '{"a":3, partiaL}', { fetchImpl: opts.fetchImpl })).valid, false);

  const orig = await readFile(log, 'utf8');
  await writeFile(log, orig.replace('{"a":2}', '{"a":9}'));
  v = await verifyLog(log, { fetchImpl: opts.fetchImpl });
  assert.equal(v.valid, false);
  assert.match(v.checks.find(c => c.ok === false).detail, /seal 1: bytes 0–16 were MODIFIED/);
  await writeFile(log, orig.replace('{"a":4}', '{"a":5}'));
  await assert.rejects(sealLogs([log], opts), /last sealed segment \(seal 2\) was modified/);

  await writeFile(log, orig.slice(0, 10));
  await assert.rejects(sealLogs([log], opts), /shorter than its sealed part/);
  await rm(dir, { recursive: true });
});

test('a failed stamp leaves no manifest behind', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'kq-seal-'));
  const log = join(dir, 'a.log');
  await writeFile(log, 'line\n');
  const fail = async () => ({ ok: false, status: 429, json: async () => ({ error: 'limit' }) });
  await assert.rejects(sealLogs([log], { apiKey: 'kq_test', fetchImpl: fail }), /limit/);
  const v = await verifyLog(log, { offline: true });
  assert.equal(v.seals, 0);
  await rm(dir, { recursive: true });
});
