# KERBIQ

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/github-com-kerbiq-kerbiq-tree-main-mcp)

Tamper-evident timestamps for files, logs and AI output. Hash locally, anchor the SHA-256 on Algorand mainnet, get a small `.kerbiq.json` proof that anyone can verify **without trusting KERBIQ**.

Website: [kerbiq.eu](https://kerbiq.eu) (EN) · [kerbiq.de](https://kerbiq.de) (DE) · Free API key: [kerbiq.eu/en/api-key](https://kerbiq.eu/en/api-key/) · API docs: [kerbiq.eu/en/docs](https://kerbiq.eu/en/docs/)

**No code?** Stamp files right in the browser at [kerbiq.eu/en/stamp](https://kerbiq.eu/en/stamp/). Only the fingerprint leaves your machine:

![Stamping a file in the browser and opening its public proof page](docs/demo.gif)

| Folder | Package | What it is |
| --- | --- | --- |
| [`js/`](js/) | [`kerbiq`](https://www.npmjs.com/package/kerbiq) | Zero-dependency Node client and CLI: hash, stamp, batch, verify |
| [`python/`](python/) | [`kerbiq`](https://pypi.org/project/kerbiq/) (PyPI) | Python client and CLI, standard library only, same proof format |
| [`mcp/`](mcp/) | [`kerbiq-mcp`](https://www.npmjs.com/package/kerbiq-mcp) | MCP server so AI agents (Claude, Cursor, …) can stamp and verify |
| [kerbiq/stamp-action](https://github.com/kerbiq/stamp-action) | GitHub Marketplace | GitHub Action: stamp release artifacts on every release |
| [`PROOF-FORMAT.md`](PROOF-FORMAT.md) | | The open proof format, including Merkle batches (`kerbiq-merkle-v1`) |

## Why you can verify without us

A proof file contains the hash, the Algorand transaction id and round, and (after 25 to 70 minutes) the inclusion path up to an Algorand state proof signed with Falcon, a NIST post-quantum signature scheme. `verifyProof` in `js/` checks the proof against any public Algorand indexer, including the state proof and its Falcon signatures. It never calls KERBIQ. If KERBIQ disappears, your proofs keep working.

```bash
npx kerbiq verify report.pdf.kerbiq.json report.pdf
```

## Quick start

```bash
npm i -g kerbiq
export KERBIQ_API_KEY=kq_...      # free: 1,000 stamps per month
kerbiq stamp report.pdf           # -> report.pdf.kerbiq.json
kerbiq stamp ./dataset/           # whole folder, one transaction (Merkle batch)
```

## Honest limits

- KERBIQ proves that data existed at a point in time and has not changed since. It is not a notary, not a qualified eIDAS timestamp and not legal advice.
- The anchoring transaction is Ed25519-signed; the post-quantum property comes from the state proof chain. The clients in `js/` and `python/` verify that chain completely, down to every Falcon signature; code and start values are in `stateproof/`. The verifier has not been audited by a third party.
- The stamping API itself (PHP, hosted in Germany) is not part of this repository.

## Contributing and security

Issues and pull requests are welcome. Security reports: info@kerbiq.de.

MIT licensed.
