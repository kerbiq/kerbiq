# kerbiq-mcp

MCP server for [KERBIQ](https://kerbiq.eu): let AI agents put a tamper-evident timestamp on their outputs, decisions, logs and files, and verify those proofs later.

- **Only hashes leave the machine.** Texts and files are hashed locally (SHA-256).
- **Anchored on Algorand mainnet** in seconds. Algorand state proofs are signed with Falcon (NIST post-quantum).
- **Verifiable without KERBIQ.** `verify_proof` checks against a public Algorand indexer, never against our server.
- **Merkle batches:** many hashes, one transaction, one proof per hash.

## Setup

Get a free API key (1,000 stamps per month, email only): https://kerbiq.eu/en/api-key/

Claude Desktop, Cursor, Windsurf and other MCP clients (`mcpServers` config):

```json
{
  "mcpServers": {
    "kerbiq": {
      "command": "npx",
      "args": ["-y", "kerbiq-mcp"],
      "env": { "KERBIQ_API_KEY": "kq_..." }
    }
  }
}
```

Claude Code:

```bash
claude mcp add kerbiq -e KERBIQ_API_KEY=kq_... -- npx -y kerbiq-mcp
```

Without a key, `verify_proof`, `verify_log` and `get_proof` still work.

## Tools

| Tool | What it does |
| --- | --- |
| `stamp_text` | Hash a text locally and anchor it. For agent outputs, decisions, log entries. Optional `save_proof_to`. |
| `stamp_hash` | Anchor one SHA-256 hash. |
| `stamp_hashes` | Anchor many hashes in one transaction (Merkle batch). |
| `stamp_files` | Hash files or whole folders, anchor them in batches, write `<file>.kerbiq.json` next to each. |
| `seal_log` | Seal running logs (JSONL, text): everything written since the last call, all logs in one transaction. For record-keeping such as EU AI Act Art. 12. |
| `verify_log` | Check that nothing in a sealed log was changed, removed or reordered, and that every seal is on chain. |
| `verify_proof` | Check a proof (object, JSON or path) against Algorand mainnet, optionally with the original text or file. |
| `get_proof` | Fetch the latest proof by hash or transaction id. The post-quantum state proof chain is added 25 to 70 minutes after stamping. |

Already stamped hashes are returned for free and do not count against your quota.

## Example prompts

- "Stamp your final answer with KERBIQ and save the proof next to report.md."
- "Timestamp everything in ./exports and tell me the transaction."
- "Verify contract.pdf.kerbiq.json against contract.pdf."

## Environment

| Variable | Default |
| --- | --- |
| `KERBIQ_API_KEY` | none (needed for stamping) |
| `KERBIQ_API_URL` | `https://kerbiq.de/api/v1` |
| `KERBIQ_INDEXER` | `https://mainnet-idx.4160.nodely.dev` |

## Limits

KERBIQ proves that data existed at a point in time and has not changed since. It is not a notary and not legal advice. Agents without an API key can also pay per stamp (0.01 USDC) via x402, see the [API docs](https://kerbiq.eu/en/docs/).

Plans and pricing: https://kerbiq.eu/en/pricing/ · Contact: info@kerbiq.de · MIT licensed.
