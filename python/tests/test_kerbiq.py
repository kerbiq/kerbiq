import json
import tempfile
import unittest
from pathlib import Path

import kerbiq
from kerbiq import KerbiqError

H = kerbiq.hash_text("hello")
TXID = "A" * 52


class Fake:
    """Fake transport: records calls, answers like the KERBIQ API."""
    def __init__(self, status=201, existing=()):
        self.calls, self.status, self.existing = [], status, set(existing)

    def __call__(self, method, url, headers, body):
        data = json.loads(body) if body else None
        self.calls.append((method, url, headers, data))
        chain = {"network": "algorand-mainnet", "txid": TXID, "round": 7, "roundTime": "t", "sender": "S", "note": ""}
        if url.endswith("/stamp.php"):
            if self.status >= 400:
                return self.status, {"error": "Daily limit reached"}
            return 201, {"existing": False, "proof": {"kerbiq": 1, "hash": {"alg": "sha256", "value": data["hash"]}, "chain": chain}}
        if url.endswith("/batch.php"):
            new = [h for h in data["hashes"] if h not in self.existing]
            tree = kerbiq.merkle_tree(new)
            return 201, {"existing": [{"hash": h, "txid": "X"} for h in data["hashes"] if h in self.existing],
                         "batch": {"scheme": "kerbiq-merkle-v1", "root": tree["root"], "size": len(new), "chain": chain, "inclusion": {}},
                         "leaves": [{"hash": h, "index": i, "path": tree["paths"][i]} for i, h in enumerate(new)]}
        if "/proof.php" in url:
            return 200, {"kerbiq": 1, "hash": {"alg": "sha256", "value": url.split("hash=")[1]}, "chain": chain}
        return 404, {}


class T(unittest.TestCase):
    def test_hash(self):
        self.assertEqual(H, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "a.txt"); p.write_bytes(b"hello")
            self.assertEqual(kerbiq.hash_file(p), H)

    def test_stamp_sends_only_hash(self):
        f = Fake()
        r = kerbiq.stamp_text("secret decision", api_key="kq_x", transport=f)
        method, url, headers, data = f.calls[0]
        self.assertEqual(url, kerbiq.DEFAULT_API + "/stamp.php")
        self.assertEqual(headers["Authorization"], "Bearer kq_x")
        self.assertEqual(data, {"hash": kerbiq.hash_text("secret decision")})
        self.assertNotIn("secret", json.dumps(f.calls))
        self.assertEqual(r["proof"]["chain"]["txid"], TXID)

    def test_errors(self):
        with self.assertRaises(KerbiqError):
            kerbiq.stamp_hash("xyz", api_key="kq_x", transport=Fake())
        with self.assertRaisesRegex(KerbiqError, "API key"):
            kerbiq.stamp_hash(H, api_key="", transport=Fake())
        with self.assertRaises(KerbiqError) as c:
            kerbiq.stamp_hash(H, api_key="kq_x", transport=Fake(status=429))
        self.assertEqual(c.exception.status, 429)

    def test_merkle_matches_known_vectors(self):
        # same vectors as the JS client: 3 leaves, odd node carried up
        hs = [kerbiq.hash_text(x) for x in ("a", "b", "c")]
        t = kerbiq.merkle_tree(hs)
        for i, h in enumerate(hs):
            self.assertEqual(kerbiq.merkle_root_from_path(h, t["paths"][i]), t["root"])
        self.assertEqual(kerbiq.merkle_tree([hs[0]])["root"], kerbiq.merkle_leaf(hs[0]))

    def test_stamp_files_folder(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("a.txt", "b.txt", "c.txt"):
                Path(d, n).write_text(n)
            f = Fake(existing={kerbiq.hash_text("c.txt")})
            r = kerbiq.stamp_files([d], api_key="kq_x", transport=f)
            self.assertEqual(len(r["files"]), 3)
            self.assertEqual(sum(1 for c in f.calls if c[1].endswith("/batch.php")), 1)
            p = json.loads(Path(d, "a.txt.kerbiq.json").read_text())
            self.assertEqual(p["merkle"]["size"], 2)
            self.assertEqual(kerbiq.merkle_root_from_path(p["hash"]["value"], p["merkle"]["path"]), p["merkle"]["root"])
            self.assertTrue(next(x for x in r["files"] if x["file"].endswith("c.txt"))["existing"])

    def test_verify_offline_with_fake_indexer(self):
        import base64
        proof = {"kerbiq": 1, "hash": {"alg": "sha256", "value": H}, "chain": {"txid": TXID, "round": 9}}
        def idx(method, url, headers, body):
            return 200, {"transaction": {"genesis-hash": kerbiq.MAINNET_GENESIS, "confirmed-round": 9, "round-time": 0,
                                         "note": base64.b64encode((kerbiq.NOTE_PREFIX + H).encode()).decode()}}
        r = kerbiq.verify_proof(proof, file_hash=H, transport=idx)
        self.assertTrue(r["valid"])
        r = kerbiq.verify_proof(proof, file_hash="0" * 64, transport=idx)
        self.assertFalse(r["valid"])

    def test_cli_help(self):
        from kerbiq.cli import main
        self.assertEqual(main([]), 0)
        self.assertEqual(main(["nonsense"]), 1)


if __name__ == "__main__":
    unittest.main()
