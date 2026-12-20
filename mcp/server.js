// kerbiq-mcp: MCP server that lets AI agents timestamp outputs, logs and files with KERBIQ.
// Only SHA-256 hashes leave the machine. Verification talks to a public Algorand indexer, never to KERBIQ.
import { readFile, writeFile } from 'node:fs/promises';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  hashBytes, hashFile, stampHash, stampHashes, stampFiles, fetchProof, verifyProof, sealLogs, verifyLog,
  DEFAULT_API, DEFAULT_INDEXER,
} from 'kerbiq';

export const VERSION = '0.2.0';
const HEX64 = /^[a-f0-9]{64}$/i;
const FREE_KEY_URL = 'https://kerbiq.eu/en/api-key/';
const MAX_INLINE_PROOFS = 20;

const explorer = txid => `https://allo.info/tx/${txid}`;
const summary = p => ({
  hash: p.hash.value,
  txid: p.chain.txid,
  round: p.chain.round,
  time: p.chain.roundTime,
  batch: p.merkle ? { root: p.merkle.root, size: p.merkle.size, index: p.merkle.index } : undefined,
  explorer: explorer(p.chain.txid),
});
const ok = (text, data) => ({
  content: [{ type: 'text', text: data === undefined ? text : `${text}\n\n${JSON.stringify(data, null, 2)}` }],
});
const fail = text => ({ content: [{ type: 'text', text }], isError: true });

function errText(e, apiKey) {
  if (!apiKey && /API key missing/i.test(e.message)) {
    return `No KERBIQ API key configured. Set KERBIQ_API_KEY in the MCP server's environment. A free key (1,000 stamps per month) takes one email: ${FREE_KEY_URL}`;
  }
  return `KERBIQ error${e.status ? ` (HTTP ${e.status})` : ''}: ${e.message}`;
}

/**
 * Build the MCP server. Options mainly exist for tests.
 * @param {{apiKey?: string, apiUrl?: string, indexer?: string, fetchImpl?: typeof fetch}} opts
 */
export function createServer(opts = {}) {
  const apiKey = opts.apiKey ?? process.env.KERBIQ_API_KEY;
  const apiUrl = opts.apiUrl ?? process.env.KERBIQ_API_URL ?? DEFAULT_API;
  const indexer = opts.indexer ?? process.env.KERBIQ_INDEXER ?? DEFAULT_INDEXER;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const client = { apiKey, apiUrl, fetchImpl };

  const server = new McpServer(
    { name: 'kerbiq', version: VERSION },
    {
      instructions:
        'KERBIQ anchors SHA-256 hashes on Algorand mainnet and returns a proof file (.kerbiq.json) that anyone can verify later without trusting KERBIQ. ' +
        'Use stamp_text to prove that an output, decision or log entry existed at this moment and has not changed since; keep the exact text, because verification needs it byte for byte. ' +
        'Use stamp_files for files and folders on this machine (a proof is written next to each file). Content never leaves the machine, only its hash. ' +
        'Use verify_proof to check a proof. Already stamped hashes are returned for free.',
    },
  );

  server.registerTool('stamp_text', {
    title: 'Timestamp a text',
    description: 'Hash a text locally (SHA-256 of its UTF-8 bytes) and anchor the hash on Algorand. Use it to make an agent output, decision or log entry tamper-evident. The text itself is not sent. Optionally saves the proof file to save_proof_to.',
    inputSchema: {
      text: z.string().min(1).describe('Exact text to timestamp. Verification later needs the same bytes.'),
      save_proof_to: z.string().optional().describe('Optional path for the .kerbiq.json proof file'),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ text, save_proof_to }) => {
    try {
      const hash = hashBytes(Buffer.from(text, 'utf8'));
      const { existing, proof } = await stampHash(hash, client);
      if (save_proof_to) await writeFile(save_proof_to, JSON.stringify(proof, null, 2));
      return ok(`${existing ? 'Already stamped earlier, returning the existing proof (no quota used).' : 'Stamped.'}${save_proof_to ? ` Proof saved to ${save_proof_to}.` : ''}`,
        { ...summary(proof), proof });
    } catch (e) { return fail(errText(e, apiKey)); }
  });

  server.registerTool('stamp_hash', {
    title: 'Timestamp a SHA-256 hash',
    description: 'Anchor one SHA-256 hash (64 hex characters) on Algorand and return its proof. Use when the hash was computed elsewhere.',
    inputSchema: { hash: z.string().regex(HEX64, 'SHA-256 as 64 hex characters') },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ hash }) => {
    try {
      const { existing, proof } = await stampHash(hash.toLowerCase(), client);
      return ok(existing ? 'Already stamped earlier (no quota used).' : 'Stamped.', { ...summary(proof), proof });
    } catch (e) { return fail(errText(e, apiKey)); }
  });

  server.registerTool('stamp_hashes', {
    title: 'Timestamp many hashes in one transaction',
    description: 'Anchor many SHA-256 hashes with a single Algorand transaction (Merkle batch). Each hash still gets its own verifiable proof. Large lists are split to fit the plan limit.',
    inputSchema: { hashes: z.array(z.string().regex(HEX64)).min(1).max(100000) },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ hashes }) => {
    try {
      const res = await stampHashes(hashes, client);
      const proofs = [...res.proofs.values()];
      const data = {
        stamped: proofs.length - res.existing.length,
        alreadyStamped: res.existing.length,
        transactions: res.batches.map(b => ({ txid: b.chain.txid, round: b.chain.round, size: b.size, explorer: explorer(b.chain.txid) })),
        proofs: proofs.length <= MAX_INLINE_PROOFS ? proofs : undefined,
        note: proofs.length > MAX_INLINE_PROOFS ? `Too many proofs to list inline. Fetch each with get_proof {hash}.` : undefined,
      };
      return ok(`Stamped ${proofs.length} hashes in ${res.batches.length} transaction(s).`, data);
    } catch (e) { return fail(errText(e, apiKey)); }
  });

  server.registerTool('stamp_files', {
    title: 'Timestamp files or folders',
    description: 'Hash local files (folders are walked recursively), anchor all hashes in Merkle batches and write <file>.kerbiq.json next to each file. Only hashes are sent.',
    inputSchema: { paths: z.array(z.string().min(1)).min(1).describe('Files or folders on this machine') },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ paths }) => {
    try {
      const res = await stampFiles(paths, client);
      return ok(`Stamped ${res.files.length} file(s), proof files written next to them.`, {
        files: res.files.map(f => ({ file: f.file, proofFile: f.out, alreadyStamped: f.existing, ...summary(f.proof) })),
      });
    } catch (e) { return fail(e.code === 'ENOENT' ? `File not found: ${e.path}` : errText(e, apiKey)); }
  });

  server.registerTool('seal_log', {
    title: 'Seal running logs',
    description: 'Make append-only logs (JSONL, text) tamper-evident for record-keeping such as EU AI Act Art. 12: seals everything written since the last call (complete lines only) and anchors it on Algorand, all logs in one transaction. Manifests and proofs go to <log>.kerbiq/. Call it again later to seal new entries. One stamp per log that has new lines.',
    inputSchema: { paths: z.array(z.string().min(1)).min(1).describe('Log files on this machine') },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ paths }) => {
    try {
      const r = await sealLogs(paths, client);
      const text = r.sealed.length ? `Sealed ${r.sealed.length} log segment(s).` : 'Nothing new to seal.';
      return ok(text, {
        sealed: r.sealed.map(s => ({ log: s.log, seal: s.seq, bytes: [s.from, s.to], lines: s.lines, txid: s.proof.chain.txid, round: s.proof.chain.round })),
        skipped: r.skipped,
      });
    } catch (e) { return fail(e.code === 'ENOENT' ? `File not found: ${e.path}` : errText(e, apiKey)); }
  });

  server.registerTool('verify_log', {
    title: 'Verify a sealed log',
    description: 'Check that nothing in a sealed log was changed, removed or reordered after sealing, and that every seal is on Algorand mainnet (checked through a public indexer, not KERBIQ). Reports unsealed bytes at the end.',
    inputSchema: { path: z.string().min(1).describe('Log file that was sealed with seal_log or `kerbiq seal`') },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ path }) => {
    try {
      const r = await verifyLog(path, { indexer, fetchImpl });
      return ok(r.valid ? `VALID: ${r.seals} seal(s), ${r.sealedLines} lines unchanged since sealing.` : 'INVALID: ' + r.checks.filter(c => c.ok === false).map(c => c.detail).join('; '), r);
    } catch (e) { return fail(e.code === 'ENOENT' ? `File not found: ${e.path}` : String(e.message || e)); }
  });

  server.registerTool('verify_proof', {
    title: 'Verify a KERBIQ proof',
    description: 'Check a proof against Algorand mainnet through a public indexer, without contacting KERBIQ. Give the proof (object, JSON string or path to a .kerbiq.json file) and optionally the original as text or file path to confirm it is unchanged.',
    inputSchema: {
      proof: z.union([z.record(z.any()), z.string()]).optional().describe('Proof object or its JSON string'),
      proof_path: z.string().optional().describe('Path to a .kerbiq.json file'),
      text: z.string().optional().describe('Original text, if a text was stamped'),
      file_path: z.string().optional().describe('Original file, if a file was stamped'),
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ proof, proof_path, text, file_path }) => {
    try {
      let p = proof;
      if (typeof p === 'string') p = JSON.parse(p);
      if (!p && proof_path) p = JSON.parse(await readFile(proof_path, 'utf8'));
      if (!p) return fail('Give proof or proof_path.');
      let fileHash;
      if (text !== undefined) fileHash = hashBytes(Buffer.from(text, 'utf8'));
      else if (file_path) fileHash = await hashFile(file_path);
      const r = await verifyProof(p, { fileHash, indexer, fetchImpl });
      const head = r.valid
        ? `VALID: anchored on Algorand mainnet in round ${r.round} at ${r.time}.${fileHash ? ' The original matches.' : ' (Original not checked.)'}`
        : 'NOT VALID. See the failed checks.';
      return ok(head, r);
    } catch (e) { return fail(e.code === 'ENOENT' ? `File not found: ${e.path}` : `Could not verify: ${e.message}`); }
  });

  server.registerTool('get_proof', {
    title: 'Fetch the latest proof',
    description: 'Fetch the current proof for a hash or transaction id. The post-quantum state proof chain is added 25 to 70 minutes after stamping, so fetch again later for the complete file. No API key needed.',
    inputSchema: {
      hash: z.string().regex(HEX64).optional(),
      txid: z.string().regex(/^[A-Z2-7]{52}$/).optional(),
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ hash, txid }) => {
    if (!hash && !txid) return fail('Give hash or txid.');
    try {
      const p = await fetchProof(hash ? { hash: hash.toLowerCase() } : { txid }, { apiUrl, fetchImpl });
      return ok(p.chain ? 'Proof found.' : 'Batch data found (use hash for a single proof).', p);
    } catch (e) { return fail(errText(e, apiKey)); }
  });

  return server;
}
