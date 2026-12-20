#!/usr/bin/env node
import { readFile, writeFile, stat } from 'node:fs/promises';
import { hashFile, stampFile, stampFiles, verifyFile, fetchProof, KerbiqError } from '../src/index.js';

const HELP = `kerbiq – tamper-evident timestamps on Algorand

  kerbiq hash <file>                     print SHA-256 (nothing is sent)
  kerbiq stamp <file> [more files…]      stamp via API, writes <file>.kerbiq.json
                                         several files or a folder: one Merkle batch,
                                         one transaction, still one proof per file
                                         needs KERBIQ_API_KEY (free key: https://kerbiq.eu)
  kerbiq verify <proof.json> [file]      verify against Algorand mainnet (does not contact KERBIQ)
  kerbiq refresh <proof.json>            re-download proof (adds post-quantum chain after 25–70 min)

Exit code 0 = ok/valid, 1 = invalid or error.`;

const [cmd, ...args] = process.argv.slice(2);
const mark = ok => ok === true ? '✓' : ok === false ? '✗' : '·';

try {
  if (cmd === 'hash' && args[0]) {
    console.log(await hashFile(args[0]));
  } else if (cmd === 'stamp' && (args.length > 1 || (args[0] && (await stat(args[0])).isDirectory()))) {
    const r = await stampFiles(args);
    for (const f of r.files) console.log(`${f.existing ? 'already stamped' : 'stamped'}  ${f.file}  ->  ${f.out}`);
    for (const b of r.batches) console.log(`batch of ${b.size}: tx ${b.chain.txid}, round ${b.chain.round}, root ${b.root.slice(0, 16)}…`);
  } else if (cmd === 'stamp' && args.length) {
    for (const f of args) {
      const r = await stampFile(f);
      console.log(`${r.existing ? 'already stamped' : 'stamped'}  ${f}  ->  ${r.out}  (tx ${r.proof.chain.txid}, round ${r.proof.chain.round})`);
    }
  } else if (cmd === 'verify' && args[0]) {
    const r = await verifyFile(args[0], args[1]);
    for (const c of r.checks) console.log(`${mark(c.ok)} ${c.detail}`);
    console.log(r.valid ? 'VALID' : 'INVALID');
    process.exitCode = r.valid ? 0 : 1;
  } else if (cmd === 'refresh' && args[0]) {
    const old = JSON.parse(await readFile(args[0], 'utf8'));
    const p = await fetchProof(old.merkle ? { hash: old.hash.value } : { txid: old.chain.txid });
    if (old.file && !p.file) p.file = old.file;
    await writeFile(args[0], JSON.stringify(p, null, 2));
    console.log(p.inclusion?.stateProofRound ? `post-quantum chain added (state proof round ${p.inclusion.stateProofRound})` : 'post-quantum chain not available yet, try again later');
  } else {
    console.log(HELP);
    process.exitCode = cmd ? 1 : 0;
  }
} catch (e) {
  console.error(e instanceof KerbiqError ? `error: ${e.message}` : e);
  process.exitCode = 1;
}
