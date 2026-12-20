import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hashBytes, hashFile, stampHash, stampFile, verifyProof, MAINNET_GENESIS, NOTE_PREFIX, KerbiqError, merkleTree, merkleRootFromPath, stampHashes, proofFromBatch, MERKLE_NOTE_PREFIX } from '../src/index.js';

const H = hashBytes('hello');
const json = (status, body) => async () => ({ ok: status < 400, status, json: async () => body });

test('hashBytes / hashFile agree with known sha256', async () => {
  assert.equal(H, '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
  const p = join(tmpdir(), 'kq-h.txt'); await writeFile(p, 'hello');
  assert.equal(await hashFile(p), H);
});

test('stampHash rejects bad input before any network call', async () => {
  await assert.rejects(stampHash('xyz', { apiKey: 'kq_x', fetchImpl: () => { throw new Error('no'); } }), KerbiqError);
  await assert.rejects(stampHash(H, { apiKey: '', fetchImpl: () => { throw new Error('no'); } }), /API key/);
});

test('stampHash sends bearer key + hash, surfaces API errors', async () => {
  let seen;
  const ok = async (url, init) => { seen = { url, init }; return { ok: true, status: 201, json: async () => ({ existing: false, proof: { chain: { txid: 'T' } } }) }; };
  const r = await stampHash(H.toUpperCase(), { apiKey: 'kq_abc', apiUrl: 'https://x/api/v1', fetchImpl: ok });
  assert.equal(seen.url, 'https://x/api/v1/stamp.php');
  assert.equal(seen.init.headers.Authorization, 'Bearer kq_abc');
  assert.deepEqual(JSON.parse(seen.init.body), { hash: H });
  assert.equal(r.proof.chain.txid, 'T');
  await assert.rejects(stampHash(H, { apiKey: 'kq_abc', fetchImpl: json(429, { error: 'Daily limit reached' }) }), e => e.status === 429 && /Daily limit/.test(e.message));
});

test('stampFile writes proof next to file', async () => {
  const p = join(tmpdir(), 'kq-s.txt'); await writeFile(p, 'hello');
  const r = await stampFile(p, { apiKey: 'kq_abc', fetchImpl: json(201, { existing: false, proof: { hash: { value: H } } }) });
  assert.equal(r.hash, H);
  assert.equal(JSON.parse(await readFile(r.out, 'utf8')).hash.value, H);
  await rm(r.out);
});

const txid = 'A'.repeat(52);
const chainTx = note => json(200, { transaction: { 'genesis-hash': MAINNET_GENESIS, note: Buffer.from(note).toString('base64'), 'confirmed-round': 100, 'round-time': 1797500000 } });

test('verifyProof: valid proof + matching file', async () => {
  const r = await verifyProof({ hash: { value: H }, chain: { txid, round: 100 } }, { fileHash: H, fetchImpl: chainTx(NOTE_PREFIX + H) });
  assert.equal(r.valid, true);
  assert.equal(r.round, 100);
});

test('verifyProof: tampered file, wrong note, wrong round, missing tx', async () => {
  const p = { hash: { value: H }, chain: { txid, round: 100 } };
  assert.equal((await verifyProof(p, { fileHash: hashBytes('hellO'), fetchImpl: chainTx(NOTE_PREFIX + H) })).valid, false);
  assert.equal((await verifyProof(p, { fetchImpl: chainTx(NOTE_PREFIX + hashBytes('x')) })).valid, false);
  assert.equal((await verifyProof({ ...p, chain: { txid, round: 99 } }, { fetchImpl: chainTx(NOTE_PREFIX + H) })).valid, false);
  assert.equal((await verifyProof(p, { fetchImpl: json(404, {}) })).valid, false);
  assert.equal((await verifyProof({ hash: { value: 'z' }, chain: { txid: 'b' } })).valid, false);
});

test('verifyProof against real Algorand mainnet (non-KERBIQ tx must be invalid)', { skip: !process.env.KERBIQ_LIVE }, async () => {
  const live = await (await fetch('https://mainnet-idx.4160.nodely.dev/v2/transactions?limit=1&tx-type=pay')).json();
  const t = live.transactions[0];
  const r = await verifyProof({ hash: { value: H }, chain: { txid: t.id, round: t['confirmed-round'] } });
  assert.equal(r.checks.find(c => c.id === 'network').ok, true);
  assert.equal(r.checks.find(c => c.id === 'note').ok, false);
  assert.equal(r.valid, false);
});

// --- Merkle batches ---
const five = ['0', '1', '2', '3', '4'].map(hashBytes);

test('merkleTree matches the PHP server (fixed vector) and every path leads to the root', () => {
  const t = merkleTree(five);
  assert.equal(t.root, '4e23fb40d8876f1299cca9b3c28432a01b11d1a20126606914612892ff2e09a7');
  five.forEach((h, i) => assert.equal(merkleRootFromPath(h, t.paths[i]), t.root));
  for (const n of [1, 2, 3, 7, 16, 33]) {
    const hs = Array.from({ length: n }, (_, i) => hashBytes('x' + i)), tr = merkleTree(hs);
    hs.forEach((h, i) => assert.equal(merkleRootFromPath(h, tr.paths[i]), tr.root));
  }
  assert.notEqual(merkleTree([H]).root, H, 'single leaf is still domain-separated');
});

test('verifyProof: Merkle leaf valid, tampered path or foreign hash rejected', async () => {
  const t = merkleTree(five);
  const proof = i => ({ hash: { value: five[i] }, merkle: { scheme: 'kerbiq-merkle-v1', root: t.root, size: 5, index: i, path: t.paths[i] }, chain: { txid, round: 100 } });
  const fx = chainTx(MERKLE_NOTE_PREFIX + t.root);
  const ok = await verifyProof(proof(3), { fileHash: five[3], fetchImpl: fx });
  assert.equal(ok.valid, true);
  assert.ok(ok.checks.find(c => c.id === 'merkle').detail.includes('leaf 4 of 5'));
  const bad = proof(3); bad.merkle.path = structuredClone(bad.merkle.path); bad.merkle.path[0].hash = '0'.repeat(64);
  assert.equal((await verifyProof(bad, { fetchImpl: fx })).valid, false);
  const swapped = proof(3); swapped.hash.value = five[2];
  assert.equal((await verifyProof(swapped, { fetchImpl: fx })).valid, false);
  assert.equal((await verifyProof(proof(1), { fetchImpl: chainTx(MERKLE_NOTE_PREFIX + '0'.repeat(64)) })).valid, false);
});

test('stampHashes splits on 413, assembles proofs, fetches existing ones', async () => {
  const calls = [];
  const f = async (url, init) => {
    if (url.includes('proof.php')) return { ok: true, status: 200, json: async () => ({ hash: { value: five[0] }, chain: { txid } }) };
    const hs = JSON.parse(init.body).hashes; calls.push(hs.length);
    if (hs.length > 2) return { ok: false, status: 413, json: async () => ({ error: 'too many', max: 2 }) };
    const fresh = hs.filter(h => h !== five[0]), t = merkleTree(fresh);
    return { ok: true, status: 201, json: async () => ({
      existing: hs.includes(five[0]) ? [{ hash: five[0], txid }] : [],
      batch: { scheme: 'kerbiq-merkle-v1', root: t.root, size: fresh.length, chain: { txid, note: MERKLE_NOTE_PREFIX + t.root }, inclusion: {}, issuedBy: 'x', issuedAt: 'y' },
      leaves: fresh.map((h, i) => ({ hash: h, index: i, path: t.paths[i] })) }) };
  };
  const r = await stampHashes(five, { apiKey: 'kq_x', apiUrl: 'https://x', fetchImpl: f });
  assert.deepEqual(calls, [5, 2, 2, 1]);
  assert.equal(r.proofs.size, 5);
  assert.deepEqual(r.existing, [five[0]]);
  const p = r.proofs.get(five[2]);
  assert.equal(merkleRootFromPath(p.hash.value, p.merkle.path), p.merkle.root);
  assert.equal(p.chain.txid, txid);
});
