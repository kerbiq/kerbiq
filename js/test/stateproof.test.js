import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { verifyProof } from '../src/index.js';
import * as SP from '../src/stateproof.js';

// A real KERBIQ stamp from Algorand mainnet (round 68054064) with everything needed to check it offline.
const FX = JSON.parse(readFileSync(new URL('../../stateproof/fixtures/stamp-68054064.json', import.meta.url), 'utf8'));
const fresh = () => structuredClone(FX);
const run = (f, { list = true } = {}) => SP.checkPostQuantum(f.proof, f.tx, {
  algod: 'x:', loadAnchors: list ? async () => f.anchors : null,
  getBytes: async u => { const r = u.match(/blocks\/(\d+)/)[1]; if (!f.headers[r]) throw new Error('HTTP 404'); return SP.b64ToBytes(f.headers[r]); },
});
const flip = (b64, i, bit = 1) => { const b = Buffer.from(b64, 'base64'); b[i] ^= bit; return b.toString('base64'); };

test('real stamp verifies, with the published start value and with the one from the node', async () => {
  const a = await run(fresh()), b = await run(fresh(), { list: false });
  assert.equal(a.ok, true); assert.equal(a.anchor, 'list'); assert.equal(a.signatures, 69); assert.equal(a.round, 68054064);
  assert.equal(b.ok, true); assert.equal(b.anchor, 'node');
});

test('every manipulated part is rejected', async () => {
  const cases = {
    'other note': f => { f.tx.note = Buffer.from('kerbiq/v1:sha256:' + '0'.repeat(64)).toString('base64'); },
    'other time': f => { f.tx['round-time'] -= 86400; },
    'other txid': f => { f.proof.chain.txid = 'A'.repeat(52); },
    'other round': f => { f.proof.chain.round++; },
    'rekey transaction': f => { f.tx['rekey-to'] = f.tx.sender; },
    'transaction path': f => { f.proof.inclusion.txProof.proof = flip(f.proof.inclusion.txProof.proof, 3); },
    'transaction index': f => { f.proof.inclusion.txProof.idx ^= 1; },
    'stib hash': f => { f.proof.inclusion.txProof.stibhash = flip(f.proof.inclusion.txProof.stibhash, 0); },
    'block path': f => { f.proof.inclusion.lightHeaderProof.proof = flip(f.proof.inclusion.lightHeaderProof.proof, 40); },
    'block index': f => { f.proof.inclusion.lightHeaderProof.index ^= 1; },
    'block header': f => { const r = f.proof.chain.round, b = f.headers[r]; f.headers[r] = flip(b, Buffer.from(b, 'base64').length - 40); },
    'header of another block': f => { f.headers[f.proof.chain.round] = f.headers[f.proof.inclusion.stateProofRound - 256]; },
    'headers commitment': f => { const m = f.proof.inclusion.stateProof.Message; m.BlockHeadersCommitment = flip(m.BlockHeadersCommitment, 1); },
    'voters commitment': f => { const m = f.proof.inclusion.stateProof.Message; m.VotersCommitment = flip(m.VotersCommitment, 1); },
    'next weight': f => { f.proof.inclusion.stateProof.Message.LnProvenWeight++; },
    'interval': f => { const m = f.proof.inclusion.stateProof.Message; m.FirstAttestedRound -= 256; m.LastAttestedRound -= 256; f.headers[m.LastAttestedRound - 256] = f.headers[m.LastAttestedRound]; },
    'start value': f => { f.anchors.voters[0] = flip(f.anchors.voters[0], 0); },
    'start weight': f => { f.anchors.ln[0]--; },
    'empty state proof': f => { f.proof.inclusion.stateProof.StateProof = 'gA=='; },
    'garbage state proof': f => { f.proof.inclusion.stateProof.StateProof = '!!'; },
    'no message': f => { delete f.proof.inclusion.stateProof.Message; },
    'no transaction path': f => { f.proof.inclusion.txProof = null; },
  };
  for (const [name, change] of Object.entries(cases)) { const f = fresh(); change(f); assert.equal((await run(f)).ok, false, name); }
});

test('a changed byte anywhere in the state proof is rejected', async () => {
  const f = fresh(), len = Buffer.from(f.proof.inclusion.stateProof.StateProof, 'base64').length, orig = f.proof.inclusion.stateProof.StateProof;
  for (let i = 0; i < 150; i++) {
    const pos = createHash('sha256').update('kerbiq' + i).digest().readUInt32LE(0) % len;
    f.proof.inclusion.stateProof.StateProof = flip(orig, pos, 1 << (i % 8));
    assert.equal((await run(f)).ok, false, `byte ${pos}`);
  }
});

test('network trouble is "not checkable", never "invalid"', async () => {
  const f = fresh(); f.headers = {};
  assert.equal((await run(f)).ok, null);
});

test('verifyProof reports the post-quantum chain', async () => {
  const net = f => async url => {
    const u = String(url), h = u.match(/blocks\/(\d+)/);
    if (h) return new Response(Buffer.from(f.headers[h[1]], 'base64'));
    if (u.includes('/v2/transactions/')) return Response.json({ transaction: f.tx });
    return new Response('', { status: 404 });
  };
  const good = await verifyProof(FX.proof, { fetchImpl: net(FX) });
  assert.equal(good.valid, true); assert.equal(good.postQuantumVerified, true); assert.equal(good.postQuantumAnchor, 'node');
  const f = fresh(); f.proof.inclusion.lightHeaderProof.index ^= 1;
  const bad = await verifyProof(f.proof, { fetchImpl: net(f) });
  assert.equal(bad.valid, false); assert.equal(bad.postQuantumVerified, false);
});

test('sumhash512 matches the reference vector', () => {
  // github.com/algorand/go-sumhash, sumhash512_test.go
  const v = {
    '': '591591c93181f8f90054d138d6fa85b63eeeb416e6fd201e8375ba05d3cb55391047b9b64e534042562cc61944930c0075f906f16710cdade381ee9dd47d10a0',
    'You must be the change you wish to see in the world. -Mahatma Gandhi': '5c5f63ac24392d640e5799c4164b7cc03593feeec85844cc9691ea0612a97caabc8775482624e1cd01fb8ce1eca82a17dd9d4b73e00af4c0468fd7d8e6c2e4b5',
  };
  for (const [m, hex] of Object.entries(v)) assert.equal(Buffer.from(SP.sumhash512(new TextEncoder().encode(m))).toString('hex'), hex);
});
