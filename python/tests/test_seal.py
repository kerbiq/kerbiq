import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import kerbiq
from kerbiq.seal import manifest_bytes, seal_logs, verify_log, prove_line, verify_line_proof

G = kerbiq.MAINNET_GENESIS


class Chain:
    """Fake API + indexer: batch.php builds a real Merkle tree, the indexer returns its root as note."""
    def __init__(self):
        self.tx, self.n = {}, 0

    def __call__(self, method, url, headers, body):
        if url.endswith("/batch.php"):
            hashes = json.loads(body)["hashes"]
            t = kerbiq.merkle_tree(hashes)
            txid = "A" * 51 + "BCDEFGHIJK"[self.n]
            self.n += 1
            self.tx[txid] = (t["root"], 1000 + self.n)
            batch = {"scheme": "kerbiq-merkle-v1", "root": t["root"], "size": len(hashes),
                     "chain": {"network": "algorand-mainnet", "genesisHash": G, "txid": txid, "round": 1000 + self.n,
                               "roundTime": "2026-12-20T12:00:00Z", "sender": "S", "note": kerbiq.MERKLE_NOTE_PREFIX + t["root"]},
                     "inclusion": {"txProof": None, "lightHeaderProof": None, "stateProofRound": None},
                     "issuedBy": "test", "issuedAt": "2026-12-20T12:00:00Z"}
            return 201, {"existing": [], "batch": batch,
                         "leaves": [{"hash": h, "index": i, "path": t["paths"][i]} for i, h in enumerate(hashes)]}
        txid = url.rsplit("/", 1)[-1]
        if txid in self.tx:
            root, rnd = self.tx[txid]
            return 200, {"transaction": {"genesis-hash": G, "note": base64.b64encode((kerbiq.MERKLE_NOTE_PREFIX + root).encode()).decode(),
                                         "confirmed-round": rnd, "round-time": 1797768000}}
        return 404, {}


class SealTest(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.chain = Chain()
        self.kw = {"api_key": "kq_test", "transport": self.chain}

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_seal_append_verify_tamper(self):
        log, log2 = self.d / "agent.jsonl", self.d / "other.log"
        log.write_bytes(b'{"a":1}\n{"a":2}\n{"a":3, partial')
        log2.write_bytes(b"x\n")
        r = seal_logs([log, log2], **self.kw)
        self.assertEqual(len(r["sealed"]), 2)
        self.assertEqual(len(r["batches"]), 1)
        self.assertEqual(r["sealed"][0]["lines"], 2)
        r = seal_logs([log], **self.kw)
        self.assertEqual(r["skipped"][0]["reason"], "no complete new line yet")
        with open(log, "ab") as f:
            f.write(b'}\n{"a":4}\n')
        r = seal_logs([log], **self.kw)
        self.assertEqual(r["sealed"][0]["seq"], 2)
        v = verify_log(log, transport=self.chain)
        self.assertTrue(v["valid"], v["checks"])
        self.assertEqual((v["seals"], v["sealed_lines"], v["unsealed_bytes"]), (2, 4, 0))
        lp = prove_line(log, 3)
        self.assertTrue(verify_line_proof(lp, '{"a":3, partial}', transport=self.chain)["valid"])
        self.assertFalse(verify_line_proof(lp, '{"a":3, partiaL}', transport=self.chain)["valid"])
        orig = log.read_bytes()
        log.write_bytes(orig.replace(b'{"a":2}', b'{"a":9}'))
        v = verify_log(log, transport=self.chain)
        self.assertFalse(v["valid"])
        self.assertIn("seal 1: bytes 0\u201316 were MODIFIED", next(c for c in v["checks"] if c["ok"] is False)["detail"])
        log.write_bytes(orig.replace(b'{"a":4}', b'{"a":5}'))
        with self.assertRaisesRegex(kerbiq.KerbiqError, r"seal 2\) was modified"):
            seal_logs([log], **self.kw)
        log.write_bytes(orig[:10])
        with self.assertRaisesRegex(kerbiq.KerbiqError, "shorter than its sealed part"):
            seal_logs([log], **self.kw)

    def test_failed_stamp_leaves_nothing(self):
        log = self.d / "a.log"
        log.write_bytes(b"line\n")
        with self.assertRaises(kerbiq.KerbiqError):
            seal_logs([log], api_key="kq_test", transport=lambda *a: (429, {"error": "limit"}))
        self.assertEqual(verify_log(log, offline=True)["seals"], 0)

    def test_manifest_bytes_match_js(self):
        m = {"log": "Prüf\u00e9.jsonl", "seq": 3, "from": 10, "to": 20, "lines": 2, "sha256": "a" * 64,
             "lineRoot": "b" * 64, "prev": None, "sealedAt": "2026-12-20T12:00:00Z"}
        root = Path(__file__).resolve().parents[2]
        js = next((p for p in (root / "npm" / "src" / "index.js", root / "js" / "src" / "index.js") if p.exists()), None)
        if js is None or not shutil.which("node"):
            self.skipTest("npm package not next to this one")
        code = f"import {{ manifestBytes }} from {json.dumps(js.as_uri())}; process.stdout.write(manifestBytes({json.dumps(m)}))"
        out = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, check=True).stdout
        self.assertEqual(out, manifest_bytes(m))


if __name__ == "__main__":
    unittest.main()
