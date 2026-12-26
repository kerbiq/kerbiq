// Compares the Falcon check with @noble/post-quantum: npm i && node test-differential.mjs
import { falcon1024 } from '@noble/post-quantum/falcon.js';
import * as SP from './dist/stateproof.mjs';
let a = 0, r = 0;
for (let i = 0; i < 60; i++) {
  const k = falcon1024.keygen(), m = crypto.getRandomValues(new Uint8Array(32)), salt = new Uint8Array(40); salt[1] = 10; salt.set(new TextEncoder().encode('FALCON_DET'), 2);
  // noble signs with a random salt; build the deterministic form through its hash-point API
  const { shake256 } = await import('@noble/hashes/sha3.js');
  const x = shake256.create().update(salt).update(m), c = new Uint16Array(1024);
  for (let n = 0; n < 1024;) { const b = x.xof(2), w = b[0] << 8 | b[1]; if (w < 61445) c[n++] = w % 12289; }
  const s2 = falcon1024.internal.sign(c, k.secretKey), sig = Uint8Array.of(0xba, 0);
  for (const [s, msg, key] of [[s2, m, k.publicKey], [s2.map((v, j) => j === i ? v + 400 * (i % 3) : v), m, k.publicKey], [s2, m.map((v, j) => j ? v : v ^ 1), k.publicKey], [s2.map(v => v * 2), m, k.publicKey]]) {
    const y = shake256.create().update(salt).update(msg), d = new Uint16Array(1024);
    for (let n = 0; n < 1024;) { const b = y.xof(2), w = b[0] << 8 | b[1]; if (w < 61445) d[n++] = w % 12289; }
    const want = falcon1024.internal.verify(s, d, key), got = SP.falconVerify(sig, s, msg, key);
    if (want !== got) throw new Error(`mismatch in case ${i}`);
    want ? a++ : r++;
  }
}
console.log(`identical: ${a} accepted, ${r} rejected`);
