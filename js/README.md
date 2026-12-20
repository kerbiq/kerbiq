# kerbiq

Tamper-evident timestamps for files and logs. Hash locally, anchor the SHA-256 on Algorand mainnet, get a small `.kerbiq.json` proof that anyone can verify **without trusting KERBIQ**.

Why Algorand: its state proofs are signed with **Falcon**, a lattice-based scheme from the NIST post-quantum process. Most timestamping services rely on RSA/ECDSA.

```bash
npm i -g kerbiq
export KERBIQ_API_KEY=kq_...        # free key: https://kerbiq.eu/en/api-key/
kerbiq stamp audit-2026-12-17.log   # -> audit-2026-12-17.log.kerbiq.json
kerbiq verify audit-2026-12-17.log.kerbiq.json audit-2026-12-17.log
kerbiq stamp ./dataset/             # whole folder: one Merkle batch, one transaction, one proof per file
```

```js
import { stampFile, verifyFile } from 'kerbiq';
const { proof } = await stampFile('model-output.jsonl');          // only the hash is sent
const result = await verifyFile('model-output.jsonl.kerbiq.json', 'model-output.jsonl');
console.log(result.valid, result.time);

// many files, one transaction (Merkle batch); lists above your plan's batch limit are split automatically
import { stampFiles } from 'kerbiq';
const { files, batches } = await stampFiles(['./dataset']);
```

## What gets verified
1. The file's SHA-256 equals the stamped hash (computed locally).
2. The Algorand mainnet transaction exists and its note is `kerbiq/v1:sha256:<hash>`; round and time come from the chain. For batch proofs the Merkle path is recomputed to the root first, and the note must be `kerbiq/v1:merkle-sha256:<root>`.
3. Post-quantum chain (Merkle proofs up to a Falcon-signed state proof) is included in the proof file 25–70 minutes after stamping (`kerbiq refresh`). Cryptographic verification of that chain in this library is on the roadmap.

Verification talks only to a public Algorand indexer (default: Nodely), never to KERBIQ.

## Honest limits
- The anchoring transaction itself is Ed25519-signed; the post-quantum property comes from the state proof chain (step 3).
- KERBIQ proves existence and integrity at a point in time. It is not a notary, not a qualified eIDAS timestamp and not legal advice.

Proof format: [PROOF-FORMAT.md](https://github.com/kerbiq/kerbiq/blob/main/PROOF-FORMAT.md). Source: https://github.com/kerbiq/kerbiq · MIT licensed.

Using an AI agent? See [kerbiq-mcp](https://www.npmjs.com/package/kerbiq-mcp).
