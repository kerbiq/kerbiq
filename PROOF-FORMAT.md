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

## Verification levels
1. **Fingerprint:** SHA-256 of the file = `hash.value` (computed locally; the file never leaves the machine).
2. **Chain entry:** the transaction `txid` exists on mainnet, its note is `kerbiq/v1:sha256:<hash>` (batch: Merkle path to the root first, then `kerbiq/v1:merkle-sha256:<root>`), and round and time match. Checkable through any public indexer or your own node.
3. **Post-quantum chain:** `txProof` (SHA-256 Merkle path) leads to the block's transaction commitment; `lightHeaderProof` leads from the block header to the commitment contained in an Algorand state proof. State proofs are signed with Falcon. This way the proof no longer depends on Ed25519 alone.

## Honest limits
- The transaction itself is signed with Ed25519. Post-quantum protection comes only from the state proof chain (level 3).
- A node can return `txProof` only for roughly the last 1,000 rounds (about 45 minutes), so KERBIQ fetches it right away.
- A state proof covers 256 rounds and appears only afterwards. The public node used by KERBIQ returns it only in a window of roughly 25 to 70 minutes after the stamp, so `lightHeaderProof` and `stateProofRound` are added in that window (`GET /api/v1/proof.php?hash=…` returns the updated file; `kerbiq refresh` updates a local file). Outside that window an archival node is needed.
- The verify page and the npm client check levels 1 and 2. Cryptographic verification of level 3 is prepared but not yet implemented.
