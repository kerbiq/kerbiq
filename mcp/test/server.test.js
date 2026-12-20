import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { hashBytes } from 'kerbiq';
import { createServer } from '../server.js';

const TXID = 'A'.repeat(52);
const chain = { network: 'algorand-mainnet', genesisHash: 'x', txid: TXID, round: 5, roundTime: '2026-12-20T10:00:00Z', sender: 'S', note: '' };
function mockFetch(calls) {
  return async (url, init = {}) => {
    calls.push({ url, body: init.body ? JSON.parse(init.body) : null, auth: init.headers?.Authorization });
    const j = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    if (url.endsWith('/stamp.php')) {
      const hash = JSON.parse(init.body).hash;
      return j(201, { existing: false, proof: { kerbiq: 1, hash: { alg: 'sha256', value: hash }, file: null, chain, inclusion: {}, issuedBy: 'kerbiq.de', issuedAt: 'now' } });
    }
    if (url.endsWith('/batch.php')) {
      const hashes = JSON.parse(init.body).hashes;
      return j(201, { existing: [], batch: { scheme: 'kerbiq-merkle-v1', root: 'r', size: hashes.length, chain, inclusion: {}, issuedBy: 'kerbiq.de', issuedAt: 'now' },
        leaves: hashes.map((h, i) => ({ hash: h, index: i, path: [] })) });
    }
    return j(404, { error: 'not found' });
  };
}
async function connect(opts) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  const server = createServer(opts); await server.connect(a);
  const client = new Client({ name: 't', version: '1' }); await client.connect(b);
  return client;
}

test('lists eight tools', async () => {
  const c = await connect({ apiKey: 'kq_x', fetchImpl: mockFetch([]) });
  const names = (await c.listTools()).tools.map(t => t.name).sort();
  assert.deepEqual(names, ['get_proof', 'seal_log', 'stamp_files', 'stamp_hash', 'stamp_hashes', 'stamp_text', 'verify_log', 'verify_proof']);
});

test('stamp_text sends only the hash and saves the proof', async () => {
  const calls = [], dir = await mkdtemp(join(tmpdir(), 'kq-'));
  const c = await connect({ apiKey: 'kq_x', fetchImpl: mockFetch(calls) });
  const out = join(dir, 'p.kerbiq.json');
  const r = await c.callTool({ name: 'stamp_text', arguments: { text: 'decision: approve loan 42', save_proof_to: out } });
  assert.ok(!r.isError, r.content[0].text);
  assert.equal(calls[0].body.hash, hashBytes(Buffer.from('decision: approve loan 42', 'utf8')));
  assert.ok(!JSON.stringify(calls).includes('approve loan'));
  assert.equal(calls[0].auth, 'Bearer kq_x');
  assert.equal(JSON.parse(await readFile(out, 'utf8')).chain.txid, TXID);
});

test('missing key gives a helpful message', async () => {
  const c = await connect({ apiKey: '', fetchImpl: mockFetch([]) });
  const r = await c.callTool({ name: 'stamp_hash', arguments: { hash: 'a'.repeat(64) } });
  assert.ok(r.isError);
  assert.match(r.content[0].text, /kerbiq\.eu\/en\/api-key/);
});

test('stamp_files writes proof files next to files', async () => {
  const calls = [], dir = await mkdtemp(join(tmpdir(), 'kq-'));
  await writeFile(join(dir, 'a.txt'), 'a'); await writeFile(join(dir, 'b.txt'), 'b');
  const c = await connect({ apiKey: 'kq_x', fetchImpl: mockFetch(calls) });
  const r = await c.callTool({ name: 'stamp_files', arguments: { paths: [dir] } });
  assert.ok(!r.isError, r.content[0].text);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].body.hashes.length, 2);
  const p = JSON.parse(await readFile(join(dir, 'a.txt.kerbiq.json'), 'utf8'));
  assert.equal(p.merkle.size, 2);
});

test('stamp_hashes uses one batch call', async () => {
  const calls = [];
  const c = await connect({ apiKey: 'kq_x', fetchImpl: mockFetch(calls) });
  const r = await c.callTool({ name: 'stamp_hashes', arguments: { hashes: ['a'.repeat(64), 'b'.repeat(64), 'c'.repeat(64)] } });
  assert.ok(!r.isError, r.content[0].text);
  assert.equal(calls.length, 1);
  assert.match(r.content[0].text, /Stamped 3 hashes in 1 transaction/);
});

test('verify_proof rejects input without proof', async () => {
  const c = await connect({ apiKey: 'kq_x', fetchImpl: mockFetch([]) });
  const r = await c.callTool({ name: 'verify_proof', arguments: {} });
  assert.ok(r.isError);
});

test('seal_log seals new lines once, then reports nothing new', async () => {
  const calls = [], dir = await mkdtemp(join(tmpdir(), 'kq-'));
  const log = join(dir, 'agent.jsonl');
  await writeFile(log, '{"step":1}\n{"step":2}\n');
  const c = await connect({ apiKey: 'kq_x', fetchImpl: mockFetch(calls) });
  const r1 = await c.callTool({ name: 'seal_log', arguments: { paths: [log] } });
  assert.equal(JSON.parse(r1.content[0].text.split('\n\n')[1]).sealed[0].lines, 2);
  assert.equal(calls.filter(x => x.url.endsWith('/batch.php')).length, 1);
  const r2 = await c.callTool({ name: 'seal_log', arguments: { paths: [log] } });
  assert.match(r2.content[0].text, /Nothing new/);
  const v = await c.callTool({ name: 'verify_log', arguments: { path: log } });
  assert.ok(v.content[0].text);
});
