# KERBIQ proof file `.kerbiq.json` (version 1)

A proof file shows that the SHA-256 fingerprint of a file was included in an Algorand mainnet transaction at a point in time. It contains everything needed to check this without KERBIQ.

## Stamp on the chain
- Transaction: payment of 0 ALGO to the sender's own address (fee: minimum fee, currently 0.001 ALGO).
- Note field (UTF-8): `kerbiq/v1:sha256:<64 hex chars>`
- Batches (since 2026-12-20): note `kerbiq/v1:merkle-sha256:<64 hex chars root>`, see "Merkle batches".

## File layout
```json
{
  "kerbiq": 1,
  "hash": { "alg": "sha256", "value": "<hex>" },
  "file": { "name": "optional.pdf", "size": 12345 },
  "chain": {
    "network": "algorand-mainnet",
    "genesisHash": "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=",
    "txid": "<52 Zeichen>",
    "round": 67964667,
    "roundTime": "2026-12-17T10:41:19Z",
    "sender": "<address>",
    "note": "kerbiq/v1:sha256:<hex>"
  },
  "inclusion": {
    "txProof": { "hashtype": "sha256", "idx": 0, "proof": "<base64>", "stibhash": "<base64>", "treedepth": 4 },
    "lightHeaderProof": { "index": 51, "proof": "<base64>", "treedepth": 8 },
    "stateProofRound": null
  },
  "issuedBy": "kerbiq.de",
  "issuedAt": "2026-12-17T10:42:00Z"
}
```

`file` is optional metadata and may be `null`. `inclusion.lightHeaderProof` and `inclusion.stateProofRound` are `null` until the state proof chain has been added (see limits).

## Merkle batches (`kerbiq-merkle-v1`)
Many fingerprints, one transaction. The proof file of a batch leaf is a normal v1 proof file with an additional `merkle` block; `chain.note` contains the root instead of the hash.

```json
"merkle": {
  "scheme": "kerbiq-merkle-v1",
  "root": "<64 hex>",
  "size": 5,
  "index": 3,
  "path": [ { "side": "L", "hash": "<64 hex>" }, { "side": "R", "hash": "<64 hex>" } ]
}
```

Rules:
- Leaf = SHA-256(0x00 ‖ file hash as 32 bytes). Node = SHA-256(0x01 ‖ left ‖ right). The prefixes separate leaves from nodes (as in RFC 6962), so no inner node can be passed off as a leaf.
- Leaves are in request order (duplicate hashes removed). With an odd number on a level, the last node moves up one level unchanged.
- `path` goes from the leaf to the root; `side` says on which side the sibling is. A batch with one hash has an empty path, and the root is then SHA-256(0x00 ‖ hash).
- Verify: recompute the root from `hash.value` and `path`; it must equal `merkle.root`, and the note must be `kerbiq/v1:merkle-sha256:<root>`. The rest as below.
- The path contains only tree hashes. The other files of the batch cannot be derived from them.
- Older verifiers (npm `kerbiq` 0.1.x) do not know the block and report batch proofs as invalid. From 0.2.0 and on the verify page (since 2026-12-20) they are checked. Single stamps are unchanged.

## Sealed logs (`kerbiq-seal-v1`)
For append-only logs. Each run seals the bytes written since the previous run (only complete lines, ending with `\n`). Files live next to the log in `<log>.kerbiq/`:

- `seal-000001.json`: manifest, stored as canonical JSON (exactly these keys in this order, no whitespace, UTF-8):
  `{"scheme":"kerbiq-seal-v1","log":"agent.jsonl","seq":1,"from":0,"to":4096,"lines":37,"sha256":"<hex>","lineRoot":"<hex>","prev":null,"sealedAt":"2026-12-20T12:00:00Z"}`
- `seal-000001.json.kerbiq.json`: a normal v1 proof file for the SHA-256 of the manifest bytes (usually a Merkle batch leaf).

Fields: `from`/`to` byte range in the log (`to` exclusive), `lines` number of lines, `sha256` of the bytes `from..to`, `lineRoot` = `kerbiq-merkle-v1` root over the SHA-256 of each line without its `\n`, `prev` = SHA-256 of the previous manifest file (null for the first).

Verify: manifests are numbered without gaps, each `from` equals the previous `to`, each `prev` matches, `sha256` and `lineRoot` match the log, and each manifest's proof is valid on chain. A single line can be disclosed with its hash, its Merkle path to `lineRoot`, the manifest and the proof (`kerbiq prove-line`). This shows a log was not changed after sealing; it cannot show that nothing was left out before a line was written.

## Second anchor: RFC 3161 (`rfc3161`, since 2026-12-21)

Optional. When present, the same value that went into the Algorand note (the file hash, or the Merkle root for batches) was also timestamped by an RFC 3161 time-stamping authority (TSA). This is an independent anchor that does not depend on Algorand at all, and it is the format auditors and archive standards already know.

```json
"rfc3161": {
  "scheme": "rfc3161",
  "tsa": "https://freetsa.org/tsr",
  "hashAlg": "sha256",
  "imprint": "<64 hex: hash.value, or merkle.root for batches>",
  "genTime": "2026-12-21T17:22:22Z",
  "token": "<base64 DER TimeStampToken (CMS SignedData)>"
}
```

Verify with OpenSSL (the token contains the TSA certificate; which root you need depends on `tsa`. The FreeTSA root is not in system CA stores, so keep a copy of it with your proofs):

```sh
jq -r .rfc3161.token proof.kerbiq.json | base64 -d > token.tst
curl -sO https://freetsa.org/files/cacert.pem
openssl ts -verify -token_in -in token.tst -digest <imprint> -CAfile cacert.pem   # tsa = https://freetsa.org/tsr
openssl ts -verify -token_in -in token.tst -digest <imprint> -CAfile /etc/ssl/certs/ca-certificates.crt   # tsa = http://timestamp.digicert.com
```

For a batch, first check the Merkle path from `hash.value` to `merkle.root` (as in "Merkle batches"), then verify the token against `merkle.root`.

Limits: KERBIQ uses free public TSAs (FreeTSA, with DigiCert as fallback; until 2026-12-22 the other way round). They are not qualified under eIDAS. If no TSA answers, the stamp is still made on Algorand and the file simply has no `rfc3161` field.

## Verification levels
1. **Fingerprint:** SHA-256 of the file = `hash.value` (computed locally; the file never leaves the machine).
2. **Chain entry:** the transaction `txid` exists on mainnet, its note is `kerbiq/v1:sha256:<hash>` (batch: Merkle path to the root first, then `kerbiq/v1:merkle-sha256:<root>`), and round and time match. Checkable through any public indexer or your own node.
3. **Post-quantum chain:** `txProof` (SHA-256 Merkle path) leads to the block's transaction commitment; `lightHeaderProof` leads from the block header to the commitment contained in an Algorand state proof. State proofs are signed with Falcon. This way the proof no longer depends on Ed25519 alone. The steps:
   1. Rebuild the transaction from the indexer fields; its ID must equal `chain.txid`.
   2. `txProof` must lead from the transaction to `txn256` in the block header.
   3. Hash the raw block header yourself (`GET /v2/blocks/{round}?header-only=true&format=msgpack`, `"BH"` + header, SHA-512/256). The header also contains the time.
   4. `lightHeaderProof` must lead from that header to `stateProof.Message.BlockHeadersCommitment`.
   5. Verify the state proof: signed stake, one-time key paths, every Falcon signature, signature tree, participant tree and the sampled positions.
   6. The participant tree must equal the start value (anchor) for this interval: `VotersCommitment` and `LnProvenWeight` of the previous state proof.

### Start values (anchors)
`stateproof/anchors/<n>.json` lists the start values; also at `https://kerbiq.de/api/v1/anchors.php?n=<n>`. Format: `{"first": <last round of the first interval>, "step": 256, "voters": [base64…], "ln": [int…]}` with `n = floor((LastAttestedRound / 256 - 1) / 512)`. `stateproof/tools/anchors.mjs` recomputes the list: every state proof since round 67975680 (the interval of the first KERBIQ stamp) is verified against the one before it, so the whole list follows from its first entry. That first entry was read from a block header. If an interval is not in the list yet, the verifiers read the start value from the block header at `LastAttestedRound - 256` and say so (`anchor: node`). In that case you rely on the node for this one value.

## Honest limits
- The transaction itself is signed with Ed25519. Post-quantum protection comes only from the state proof chain (level 3).
- A node can return `txProof` only for roughly the last 1,000 rounds (about 45 minutes), so KERBIQ fetches it right away.
- A state proof covers 256 rounds and appears only afterwards. The public node used by KERBIQ returns it only in a window of roughly 25 to 70 minutes after the stamp, so `lightHeaderProof` and `stateProofRound` are added in that window (`GET /api/v1/proof.php?hash=…` returns the updated file; `kerbiq refresh` updates a local file). Outside that window an archival node is needed.
- The verify page, npm (from 0.4.0) and Python (from 0.3.0) check all three levels. The verifier has not been audited by a third party. It was tested against the reference implementation by Algorand (go-stateproof-verification).
