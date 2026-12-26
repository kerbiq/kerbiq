// KERBIQ state proof verifier: checks the post-quantum chain of a .kerbiq.json proof without trusting a node.
// transaction -> block (SHA-256) -> 256-block commitment (SHA-256) -> Algorand state proof (Falcon-1024 + sumhash512)
// Port of github.com/algorand/go-stateproof-verification. Runs in browsers and Node >= 18.
import { shake256 } from '@noble/hashes/sha3.js';
import { sha256, sha512_256 } from '@noble/hashes/sha2.js';

export const INTERVAL = 256;          // rounds covered by one state proof
export const ANCHORS_PER_FILE = 512;  // state proofs per anchor file
const MAINNET_GENESIS = 'wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=';
const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export class StateProofError extends Error { constructor(m) { super(m); this.name = 'StateProofError'; } }
const need = (cond, msg) => { if (!cond) throw new StateProofError(msg); };

// ---------------------------------------------------------------- bytes
const te = new TextEncoder(), utf = s => te.encode(s);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const le = (v, n) => { const o = new Uint8Array(n); let x = BigInt(v); for (let i = 0; i < n; i++) { o[i] = Number(x & 255n); x >>= 8n; } return o; };
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const isBytes = (x, n) => x instanceof Uint8Array && (n === undefined || x.length === n);
export function b64ToBytes(s) { const b = atob(s); const o = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) o[i] = b.charCodeAt(i); return o; }
function b32(bin) { let acc = 0, n = 0, o = ''; for (const x of bin) { acc = (acc << 8) | x; n += 8; while (n >= 5) { n -= 5; o += ALPHA[(acc >> n) & 31]; } acc &= (1 << n) - 1; } return n ? o + ALPHA[(acc << (5 - n)) & 31] : o; }
function addressToKey(s) {
  let acc = 0, n = 0; const o = [];
  for (const c of s) { const v = ALPHA.indexOf(c); need(v >= 0, 'bad address'); acc = (acc << 5) | v; n += 5; if (n >= 8) { n -= 8; o.push((acc >> n) & 255); acc &= (1 << n) - 1; } }
  need(o.length === 36, 'bad address');
  return Uint8Array.from(o.slice(0, 32));
}

// ---------------------------------------------------------------- msgpack (only what Algorand uses)
// Maps become Map objects, 64-bit integers BigInt, everything else as usual. `ranges` maps top-level keys to raw byte ranges.
export function msgpackDecode(b) {
  let p = 0; const dv = new DataView(b.buffer, b.byteOffset, b.byteLength); const ranges = new Map();
  const take = n => { need(p + n <= b.length, 'msgpack: truncated'); const s = p; p += n; return s; };
  const bytes = n => { const s = take(n); return b.slice(s, s + n); };
  const str = n => new TextDecoder().decode(bytes(n));
  const u8 = () => b[take(1)], u16 = () => dv.getUint16(take(2)), u32 = () => dv.getUint32(take(4));
  const arr = (n, d) => { const o = []; for (let i = 0; i < n; i++) o.push(val(d + 1)); return o; };
  const map = (n, d) => { const o = new Map(); for (let i = 0; i < n; i++) { const k = val(d + 1); need(!o.has(k), 'msgpack: duplicate key'); const s = p; o.set(k, val(d + 1)); if (d === 0) ranges.set(k, [s, p]); } return o; };
  function val(d) {
    need(d < 16, 'msgpack: too deep');
    const t = u8();
    if (t < 0x80) return t;
    if (t < 0x90) return map(t & 15, d);
    if (t < 0xa0) return arr(t & 15, d);
    if (t < 0xc0) return str(t & 31);
    switch (t) {
      case 0xc0: return null; case 0xc2: return false; case 0xc3: return true;
      case 0xc4: return bytes(u8()); case 0xc5: return bytes(u16()); case 0xc6: return bytes(u32());
      case 0xcc: return u8(); case 0xcd: return u16(); case 0xce: return u32(); case 0xcf: return dv.getBigUint64(take(8));
      case 0xd9: return str(u8()); case 0xda: return str(u16()); case 0xdb: return str(u32());
      case 0xdc: return arr(u16(), d); case 0xdd: return arr(u32(), d);
      case 0xde: return map(u16(), d); case 0xdf: return map(u32(), d);
    }
    throw new StateProofError('msgpack: unsupported type');
  }
  const value = val(0);
  need(p === b.length, 'msgpack: trailing bytes');
  return { value, ranges };
}
// canonical encoder: fields sorted by key, zero values omitted (Algorand rule)
function mpUint(v) {
  const x = BigInt(v), be = n => le(x, n).reverse();
  return x < 128n ? Uint8Array.of(Number(x)) : x < 256n ? cat([0xcc], be(1)) : x < 65536n ? cat([0xcd], be(2)) : x < 1n << 32n ? cat([0xce], be(4)) : cat([0xcf], be(8));
}
function mpMap(obj) {
  const keys = Object.keys(obj).filter(k => obj[k] !== undefined && obj[k] !== null && obj[k] !== 0 && obj[k] !== '' && obj[k].length !== 0).sort();
  need(keys.length < 16, 'msgpack: map too large');
  const str = s => { const u = utf(s); return u.length < 32 ? cat([0xa0 | u.length], u) : cat([0xd9, u.length], u); };
  const enc = v => typeof v === 'string' ? str(v) : isBytes(v) ? (v.length < 256 ? cat([0xc4, v.length], v) : cat([0xc5, v.length >> 8, v.length & 255], v)) : mpUint(v);
  return cat([0x80 | keys.length], ...keys.flatMap(k => [str(k), enc(obj[k])]));
}

// ---------------------------------------------------------------- sumhash512 (subset-sum hash, 8 x 1024 matrix)
let LO, HI;
function sumhashTables() {
  const raw = shake256(cat(le(64, 2), le(8, 2), le(1024, 2), utf('Algorand')), { dkLen: 65536 }), dv = new DataView(raw.buffer, raw.byteOffset);
  LO = new Uint32Array(8 * 128 * 256); HI = new Uint32Array(8 * 128 * 256);
  for (let t = 0; t < 1024; t++) {
    const lo = new Uint32Array(8), hi = new Uint32Array(8);
    for (let k = 0; k < 8; k++) { lo[k] = dv.getUint32((t * 8 + k) * 8, true); hi[k] = dv.getUint32((t * 8 + k) * 8 + 4, true); }
    for (let b = 0; b < 256; b++) {
      let l = 0, h = 0;
      for (let k = 0; k < 8; k++) if ((b >> k) & 1) { l += lo[k]; h += hi[k]; }
      LO[t * 256 + b] = l >>> 0; HI[t * 256 + b] = (h + Math.floor(l / 4294967296)) >>> 0;
    }
  }
}
export function sumhash512(m) {
  if (!LO) sumhashTables();
  const B = 64, P = 48, r = m.length % B, pad = new Uint8Array((r < P ? P - r : B + P - r) + 16);
  pad[0] = 1; pad.set(le(m.length * 8, 8), pad.length - 16);
  const d = cat(m, pad), c = new Uint8Array(128), out = new DataView(c.buffer, 0, 64), L = new Float64Array(8), H = new Float64Array(8);
  for (let o = 0; o < d.length; o += B) {
    c.set(d.subarray(o, o + B), 64);
    for (let i = 0; i < 8; i++) { let l = 0, h = 0; for (let j = 0, x = i * 32768; j < 128; j++, x += 256) { l += LO[x + c[j]]; h += HI[x + c[j]]; } L[i] = l; H[i] = h; }
    for (let i = 0; i < 8; i++) { out.setUint32(i * 8, L[i] >>> 0, true); out.setUint32(i * 8 + 4, (H[i] + Math.floor(L[i] / 4294967296)) >>> 0, true); }
  }
  return c.slice(0, 64);
}

// ---------------------------------------------------------------- vector commitments
const MA = utf('MA');
const bitrev = (i, d) => { let r = 0; for (let k = 0; k < d; k++) r = r * 2 + ((i >>> k) & 1); return r; };
/** Root of a vector commitment from some leaves (Map position -> leaf hash), sibling hints and depth. */
export function vectorCommitmentRoot(leaves, hints, depth, hash, size) {
  need(leaves.size > 0 && Number.isInteger(depth) && depth >= 0 && depth <= 20, 'commitment: bad shape');
  let level = [...leaves].map(([i, h]) => { need(Number.isInteger(i) && i >= 0 && i < 2 ** depth, 'commitment: position out of range'); return [bitrev(i, depth), h]; }).sort((a, b) => a[0] - b[0]);
  let used = 0;
  for (let l = 0; l < depth; l++) {
    const next = [];
    for (let i = 0; i < level.length; i++) {
      const [pos, h] = level[i]; let s;
      if (level[i + 1]?.[0] === (pos ^ 1)) s = level[++i][1];
      else { need(used < hints.length, 'commitment: path too short'); s = hints[used++]; if (!s || s.length === 0) s = new Uint8Array(size); }
      need(isBytes(s, size), 'commitment: bad node size');
      next.push([pos >>> 1, hash(pos & 1 ? cat(MA, s, h) : cat(MA, h, s))]);
    }
    level = next;
  }
  need(used === hints.length, 'commitment: path too long');
  return level[0][1];
}
const split32 = s => { const b = b64ToBytes(s || ''), o = []; need(b.length % 32 === 0, 'path: bad length'); for (let i = 0; i < b.length; i += 32) o.push(b.slice(i, i + 32)); return o; };

// ---------------------------------------------------------------- deterministic Falcon-1024 (verification only)
const N = 1024, Q = 12289, BOUND = 70265242;
/** Decodes the compressed signature polynomial. Strict: only the canonical encoding is accepted. */
export function falconDecode(sig) {
  need(isBytes(sig) && sig.length > 2 && sig[0] === 0xba, 'falcon: bad header');
  const b = sig.subarray(2), s2 = new Int16Array(N); let acc = 0, al = 0, v = 0;
  const pull = () => { need(v < b.length, 'falcon: truncated'); acc = ((acc << 8) | b[v++]) & 0xffff; };
  for (let u = 0; u < N; u++) {
    pull(); const c = (acc >>> al) & 255; let m = c & 127;
    for (;;) { if (al === 0) { pull(); al = 8; } al--; if ((acc >>> al) & 1) break; m += 128; need(m <= 2047, 'falcon: coefficient'); }
    need(!(m === 0 && (c & 128)), 'falcon: negative zero');
    s2[u] = c & 128 ? -m : m;
  }
  need(v === b.length && (acc & ((1 << al) - 1)) === 0, 'falcon: trailing data');
  return s2;
}
/** Checks that (c - s2*h, s2) is short, with c = hash of the message and h = public key. */
export function falconVerify(sig, s2, msg, key) {
  if (!isBytes(key, 1793) || key[0] !== 0x0a) return false;
  const h = new Uint16Array(N);
  for (let i = 0, p = 1, acc = 0, n = 0; i < N; i++) { while (n < 14) { acc = ((acc << 8) | key[p++]) & 0x3fffff; n += 8; } n -= 14; h[i] = (acc >>> n) & 16383; if (h[i] >= Q) return false; }
  const salt = new Uint8Array(40); salt[0] = sig[1]; salt[1] = 10; salt.set(utf('FALCON_DET'), 2);  // Algorand stores a salt version instead of a random salt
  const xof = shake256.create().update(cat(salt, msg)), c = new Uint16Array(N);
  for (let n = 0; n < N;) { const r = xof.xof(1024); for (let i = 0; i < 1024 && n < N; i += 2) { const w = (r[i] << 8) | r[i + 1]; if (w < 5 * Q) c[n++] = w % Q; } }
  // negacyclic product s2*h mod (x^1024 + 1) through one big-integer multiplication, 48 bits per coefficient
  const pack = a => { let o = ''; for (let i = N - 1; i >= 0; i--) o += ((a[i] + Q) % Q).toString(16).padStart(12, '0'); return BigInt('0x' + o); };
  const prod = (pack(s2) * pack(h)).toString(16).padStart(24 * N, '0'), at = i => parseInt(prod.slice(-12 * (i + 1), prod.length - 12 * i), 16);
  let norm = 0;
  for (let i = 0; i < N; i++) { let x = (((c[i] - at(i) + at(i + N)) % Q) + Q) % Q; if (x > Q >> 1) x -= Q; norm += x * x + s2[i] * s2[i]; }
  return norm <= BOUND;
}
function toConstantTime(sig, s2) {  // fixed-length form (12 bits per coefficient), which is what the signature tree commits to
  const out = new Uint8Array(1538); out[0] = 0xda; out[1] = sig[1];
  for (let i = 0, o = 2; i < N; i += 2) { const a = s2[i] & 4095, b = s2[i + 1] & 4095; out[o++] = a >> 4; out[o++] = ((a & 15) << 4) | (b >> 8); out[o++] = b & 255; }
  return out;
}

// ---------------------------------------------------------------- state proof
const SH = 64, sum = sumhash512;
function normalize(b64) {
  const s = msgpackDecode(b64ToBytes(b64)).value;
  const tree = t => ({ path: t.get('pth') || [], hash: t.get('hsh')?.get('t') || 0, depth: t.get('td') || 0 });
  const reveals = new Map();
  for (const [pos, r] of s.get('r')) {
    const sl = r.get('s'), g = sl.get('s'), p = r.get('p'), pk = p.get('p');
    reveals.set(pos, { l: BigInt(sl.get('l') || 0), sig: g.get('sig'), idx: g.get('idx') || 0, proof: tree(g.get('prf')), key: g.get('vkey').get('k'),
      cmt: pk.get('cmt'), life: BigInt(pk.get('lf') || 0), weight: BigInt(p.get('w') || 0) });
  }
  return { sigCommit: s.get('c'), weight: BigInt(s.get('w') || 0), sigTree: tree(s.get('S')), partTree: tree(s.get('P')), salt: s.get('v') || 0, reveals, positions: s.get('pr') };
}
/** Converts the indexer's JSON form of a state proof transaction to { message, proof }. */
export function fromIndexer(x) {
  const m = x.message, s = x['state-proof'], B = v => v ? b64ToBytes(v) : new Uint8Array(0);
  const tree = t => ({ path: (t.path || []).map(B), hash: t['hash-factory']?.['hash-type'] || 0, depth: t['tree-depth'] || 0 });
  const reveals = new Map();
  for (const r of s.reveals) {
    const sl = r['sig-slot'], g = sl.signature, p = r.participant;
    reveals.set(r.position || 0, { l: BigInt(sl['lower-sig-weight'] || 0), sig: B(g['falcon-signature']), idx: g['merkle-array-index'] || 0, proof: tree(g.proof), key: B(g['verifying-key']),
      cmt: B(p.verifier.commitment), life: BigInt(p.verifier['key-lifetime'] || 0), weight: BigInt(p.weight || 0) });
  }
  return {
    message: { BlockHeadersCommitment: m['block-headers-commitment'], VotersCommitment: m['voters-commitment'], LnProvenWeight: m['ln-proven-weight'], FirstAttestedRound: m['first-attested-round'], LastAttestedRound: m['latest-attested-round'] },
    proof: { sigCommit: B(s['sig-commit']), weight: BigInt(s['signed-weight']), sigTree: tree(s['sig-proofs']), partTree: tree(s['part-proofs']), salt: s['salt-version'] || 0, reveals, positions: s['positions-to-reveal'] },
  };
}
export function messageHash(m) {
  return sha256(cat(utf('spm'), mpMap({ b: b64ToBytes(m.BlockHeadersCommitment), v: b64ToBytes(m.VotersCommitment), P: m.LnProvenWeight, f: m.FirstAttestedRound, l: m.LastAttestedRound })));
}
function checkWeights(w, lnP, nr) {  // 256-bit strength target
  need(nr > 0 && nr <= 640, 'state proof: number of reveals'); need(w > 0n, 'state proof: no weight');
  const d = BigInt(w.toString(2).length - 1), T = 45427n, n = BigInt(nr);
  const y = w * w + (1n << (d + 2n)) * w + (1n << (2n * d)), x = 3n * 65536n * (w * w - (1n << (2n * d)));
  need(n * (x + d * (T - 1n) * y) >= (256n * T + n * lnP) * y, 'state proof: not enough signed stake');
}
/**
 * Verifies one state proof. Throws StateProofError when anything does not match.
 * @param message  { BlockHeadersCommitment, VotersCommitment, LnProvenWeight, FirstAttestedRound, LastAttestedRound }
 * @param stateProof  base64 msgpack (algod) or the `proof` from fromIndexer()
 * @param anchor  { voters: Uint8Array(64), lnProvenWeight } = who may sign, taken from the previous interval
 */
export function verifyStateProof(message, stateProof, anchor) {
  const first = message.FirstAttestedRound, last = message.LastAttestedRound;
  need(Number.isSafeInteger(last) && last % INTERVAL === 0 && first === last - INTERVAL + 1, 'state proof: bad interval');
  need(isBytes(anchor.voters, SH), 'state proof: bad anchor');
  let s; try { s = typeof stateProof === 'string' ? normalize(stateProof) : stateProof; } catch (e) { throw e instanceof StateProofError ? e : new StateProofError('state proof: malformed'); }
  need(isBytes(s.sigCommit, SH) && s.sigTree.hash === 1 && s.partTree.hash === 1, 'state proof: hash type');
  need(Array.isArray(s.positions), 'state proof: malformed');
  const data = messageHash(message), lnP = BigInt(anchor.lnProvenWeight);
  checkWeights(s.weight, lnP, s.positions.length);
  const sigs = new Map(), parts = new Map();
  for (const [pos, r] of s.reveals) {
    need(isBytes(r.sig) && isBytes(r.key, 1793) && isBytes(r.cmt, SH) && r.life > 0n && Number.isSafeInteger(r.idx), 'state proof: malformed reveal');
    need(r.sig[1] === s.salt && r.proof.hash === 1 && r.proof.depth <= 16, 'state proof: malformed reveal');
    const keyRound = BigInt(last) - BigInt(last) % r.life;
    const root = vectorCommitmentRoot(new Map([[r.idx, sum(cat(utf('KP'), le(0, 2), le(keyRound, 8), r.key))]]), r.proof.path, r.proof.depth, sum, SH);
    need(eq(root, r.cmt), 'state proof: one-time key does not belong to the participant');
    const s2 = falconDecode(r.sig);
    need(falconVerify(r.sig, s2, data, r.key), 'state proof: Falcon signature invalid');
    const path = new Uint8Array(1 + 16 * SH); path[0] = r.proof.depth;
    for (let i = 0; i < r.proof.depth; i++) if (r.proof.path[i]?.length) path.set(r.proof.path[i], 1 + (16 - r.proof.depth + i) * SH);
    sigs.set(pos, sum(cat(utf('sps'), le(r.l, 8), le(0, 2), toConstantTime(r.sig, s2), r.key, le(r.idx, 8), path)));
    parts.set(pos, sum(cat(utf('spp'), le(r.weight, 8), le(r.life, 8), r.cmt)));
  }
  need(eq(vectorCommitmentRoot(sigs, s.sigTree.path, s.sigTree.depth, sum, SH), s.sigCommit), 'state proof: signature tree');
  need(eq(vectorCommitmentRoot(parts, s.partTree.path, s.partTree.depth, sum, SH), anchor.voters), 'state proof: signers do not match the anchor');
  const xof = shake256.create().update(cat(utf('spc'), [0], anchor.voters, le(lnP, 8), s.sigCommit, le(s.weight, 8), data));
  const limit = (1n << 64n) / s.weight * s.weight;
  for (const p of s.positions) {
    let z; do { const q = xof.xof(8); z = new DataView(q.buffer, q.byteOffset, 8).getBigUint64(0, true); } while (z >= limit);
    const coin = z % s.weight, r = s.reveals.get(p);
    need(r && r.l <= coin && coin < r.l + r.weight, 'state proof: sampled signer missing');
  }
  return { signatures: s.reveals.size, signedStake: Number(s.weight / 1000000n), next: { voters: b64ToBytes(message.VotersCommitment), lnProvenWeight: message.LnProvenWeight } };
}

// ---------------------------------------------------------------- stamp transaction -> block -> interval
/** Rebuilds the stamp transaction from indexer fields; returns its raw bytes if the ID matches. */
export function stampTransactionBytes(t, txid) {
  const pay = t['payment-transaction'] || {};
  need(t['tx-type'] === 'pay' && !t.lease && !t.group && !t['rekey-to'] && !pay['close-remainder-to'], 'transaction: not a plain stamp');
  const raw = cat(utf('TX'), mpMap({ amt: pay.amount, fee: t.fee, fv: t['first-valid'], gen: t['genesis-id'], gh: b64ToBytes(t['genesis-hash']), lv: t['last-valid'],
    note: b64ToBytes(t.note || ''), rcv: addressToKey(pay.receiver), snd: addressToKey(t.sender), type: 'pay' }));
  need(b32(sha512_256(raw)) === txid, 'transaction: fields do not match the transaction ID');
  return raw;
}
/** SHA-256 transaction root of the block, from the stamp transaction and its Merkle path. */
export function blockTransactionRoot(raw, txProof) {
  need(txProof?.hashtype === 'sha256', 'transaction path: hash type');
  const path = split32(txProof.proof), stib = b64ToBytes(txProof.stibhash); need(isBytes(stib, 32), 'transaction path: malformed');
  need(path.length === (txProof.treedepth || 0), 'transaction path: depth');
  return vectorCommitmentRoot(new Map([[txProof.idx || 0, sha256(cat(utf('TL'), sha256(raw), stib))]]), path, path.length, sha256, 32);
}
/** Parses algod's `?header-only=true&format=msgpack` answer. The hash is computed here, not taken from the node. */
export function parseHeader(bytes) {
  const { value, ranges } = msgpackDecode(bytes), h = value.get('block'), r = ranges.get('block'); need(h && r, 'block header: malformed');
  const spt = h.get('spt')?.get(0);
  return { hash: sha512_256(cat(utf('BH'), bytes.subarray(r[0], r[1]))), round: Number(h.get('rnd')), time: Number(h.get('ts')), txn256: h.get('txn256'), genesis: h.get('gh'),
    voters: spt?.get('v'), onlineStake: BigInt(spt?.get('t') || 0) };
}
/** Start value for the interval ending at header.round + 256, read from a block header (not independently confirmed). */
export function anchorFromHeader(h) {
  need(h.round % INTERVAL === 0 && isBytes(h.voters, SH) && h.onlineStake > 0n, 'anchor header: no voters commitment');
  return { voters: h.voters, lnProvenWeight: Math.ceil(Math.log(Number(h.onlineStake * 1288490188n >> 32n)) * 65536) };
}
/** Anchor from a published list { first, voters: [base64|null], ln: [int] }, or null. */
export function anchorFromList(list, last) {
  const i = (last - (list?.first ?? NaN)) / INTERVAL, v = Number.isInteger(i) && i >= 0 ? list.voters?.[i] : null;
  return v ? { voters: b64ToBytes(v), lnProvenWeight: list.ln[i] } : null;
}
export const anchorFileNumber = last => Math.floor((last / INTERVAL - 1) / ANCHORS_PER_FILE);

/**
 * Full chain for one KERBIQ proof. All network data is passed in, nothing is fetched here.
 * @param proof   parsed .kerbiq.json with inclusion.txProof, lightHeaderProof and stateProof
 * @param tx      transaction from the indexer
 * @param header  parseHeader() of the stamp's block
 * @param anchor  { voters, lnProvenWeight }
 */
export function verifyChain(proof, tx, header, anchor) {
  const inc = proof.inclusion, round = proof.chain.round ?? tx['confirmed-round'], sp = inc.stateProof;
  const raw = stampTransactionBytes(tx, proof.chain.txid);
  need(tx['genesis-hash'] === MAINNET_GENESIS && eq(header.genesis, b64ToBytes(MAINNET_GENESIS)), 'block header: not mainnet');
  need(header.round === round, 'block header: wrong round');
  const root = blockTransactionRoot(raw, inc.txProof);
  need(isBytes(header.txn256, 32) && eq(root, header.txn256), 'transaction is not in this block');
  need(round >= sp.Message.FirstAttestedRound && round <= sp.Message.LastAttestedRound, 'state proof covers other rounds');
  const light = sha256(cat(utf('B256'), mpMap({ 1: header.hash, gh: header.genesis, r: round, tc: root })));
  const lp = inc.lightHeaderProof, path = split32(lp.proof);
  need((lp.index || 0) === round - sp.Message.FirstAttestedRound && path.length === 8, 'block path: wrong position');
  need(eq(vectorCommitmentRoot(new Map([[lp.index || 0, light]]), path, 8, sha256, 32), b64ToBytes(sp.Message.BlockHeadersCommitment)), 'block is not covered by the state proof');
  const r = verifyStateProof(sp.Message, sp.StateProof, anchor);
  return { round, time: header.time, stateProofRound: sp.Message.LastAttestedRound, signatures: r.signatures, signedStake: r.signedStake };
}

/**
 * Loads what is missing (block header, start value) and runs verifyChain().
 * @param opts.getBytes    async url => Uint8Array, throws on network errors
 * @param opts.loadAnchors async number => anchor file or null (published list); without an entry the start value comes from the node
 * @returns {{ok:true|false|null, anchor?:'list'|'node', reason?:string, stateProofRound?:number, signatures?:number, time?:number}}
 *          false = something does not match, null = could not be checked right now
 */
export async function checkPostQuantum(proof, tx, { algod, getBytes, loadAnchors }) {
  const url = r => `${algod}/v2/blocks/${r}?header-only=true&format=msgpack`;
  const last = proof.inclusion?.stateProof?.Message?.LastAttestedRound;
  if (!Number.isSafeInteger(last) || last < 2 * INTERVAL || last % INTERVAL) return { ok: false, reason: 'state proof: bad interval' };
  let rawHeader, rawAnchor, anchor = null;
  try {
    const list = loadAnchors ? await Promise.resolve(loadAnchors(anchorFileNumber(last))).catch(() => null) : null;
    anchor = anchorFromList(list, last);
    [rawHeader, rawAnchor] = await Promise.all([getBytes(url(tx['confirmed-round'])), anchor ? null : getBytes(url(last - INTERVAL))]);
  } catch (e) { return { ok: null, reason: e.message }; }
  const source = anchor ? 'list' : 'node';
  try {
    if (!anchor) { const h = parseHeader(rawAnchor); need(h.round === last - INTERVAL, 'anchor header: wrong round'); anchor = anchorFromHeader(h); }
    const r = verifyChain(proof, tx, parseHeader(rawHeader), anchor);
    need(r.time === tx['round-time'], 'block time does not match');
    return { ok: true, anchor: source, ...r };
  } catch (e) { return { ok: false, anchor: source, reason: e instanceof StateProofError ? e.message : 'malformed data' }; }
}
