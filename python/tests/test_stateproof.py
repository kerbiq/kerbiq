import base64
import copy
import hashlib
import json
import unittest
from pathlib import Path

import kerbiq
from kerbiq import stateproof as sp

# A real KERBIQ stamp from Algorand mainnet (round 68054064) with everything needed to check it offline.
FX = json.loads((Path(__file__).parents[2] / "stateproof/fixtures/stamp-68054064.json").read_text())


def flip(b64, i, bit=1):
    b = bytearray(base64.b64decode(b64))
    b[i] ^= bit
    return base64.b64encode(bytes(b)).decode()


def run(f, use_list=True):
    def get(url):
        return base64.b64decode(f["headers"][url.split("/blocks/")[1].split("?")[0]])
    return sp.check_post_quantum(f["proof"], f["tx"], algod="x:", get_bytes=get, load_anchors=(lambda n: f["anchors"]) if use_list else None)


class StateProofTest(unittest.TestCase):
    def test_real_stamp(self):
        a, b = run(FX), run(FX, use_list=False)
        self.assertEqual((a["ok"], a["anchor"], a["signatures"], a["round"]), (True, "list", 69, 68054064), a)
        self.assertEqual((b["ok"], b["anchor"]), (True, "node"), b)

    def test_manipulations_are_rejected(self):
        inc = lambda f: f["proof"]["inclusion"]
        msg = lambda f: inc(f)["stateProof"]["Message"]

        def setter(get, key, fn):
            def change(f):
                get(f)[key] = fn(get(f)[key])
            return change
        cases = {
            "note": setter(lambda f: f["tx"], "note", lambda v: base64.b64encode(b"kerbiq/v1:sha256:" + b"0" * 64).decode()),
            "time": setter(lambda f: f["tx"], "round-time", lambda v: v - 86400),
            "txid": setter(lambda f: f["proof"]["chain"], "txid", lambda v: "A" * 52),
            "round": setter(lambda f: f["proof"]["chain"], "round", lambda v: v + 1),
            "tx path": setter(lambda f: inc(f)["txProof"], "proof", lambda v: flip(v, 3)),
            "tx index": setter(lambda f: inc(f)["txProof"], "idx", lambda v: v ^ 1),
            "stib": setter(lambda f: inc(f)["txProof"], "stibhash", lambda v: flip(v, 0)),
            "block path": setter(lambda f: inc(f)["lightHeaderProof"], "proof", lambda v: flip(v, 40)),
            "block index": setter(lambda f: inc(f)["lightHeaderProof"], "index", lambda v: v ^ 1),
            "header": setter(lambda f: f["headers"], str(FX["proof"]["chain"]["round"]), lambda v: flip(v, len(base64.b64decode(v)) - 40)),
            "commitment": setter(msg, "BlockHeadersCommitment", lambda v: flip(v, 1)),
            "voters": setter(msg, "VotersCommitment", lambda v: flip(v, 1)),
            "ln": setter(msg, "LnProvenWeight", lambda v: v + 1),
            "anchor": setter(lambda f: f["anchors"]["voters"], 0, lambda v: flip(v, 0)),
            "anchor ln": setter(lambda f: f["anchors"]["ln"], 0, lambda v: v - 1),
            "empty": setter(lambda f: inc(f)["stateProof"], "StateProof", lambda v: "gA=="),
            "garbage": setter(lambda f: inc(f)["stateProof"], "StateProof", lambda v: "!!"),
            "no message": setter(lambda f: inc(f)["stateProof"], "Message", lambda v: None),
            "no tx path": setter(inc, "txProof", lambda v: None),
        }
        for name, change in cases.items():
            f = copy.deepcopy(FX)
            change(f)
            self.assertIs(run(f)["ok"], False, name)

    def test_changed_byte_in_state_proof(self):
        orig = FX["proof"]["inclusion"]["stateProof"]["StateProof"]
        n = len(base64.b64decode(orig))
        f = copy.deepcopy(FX)
        for i in range(40):
            pos = int.from_bytes(hashlib.sha256(b"kerbiq%d" % i).digest()[:4], "little") % n
            f["proof"]["inclusion"]["stateProof"]["StateProof"] = flip(orig, pos, 1 << (i % 8))
            self.assertIs(run(f)["ok"], False, f"byte {pos}")

    def test_network_trouble_is_not_invalid(self):
        self.assertIsNone(run({**FX, "headers": {}})["ok"])

    def test_verify_proof(self):
        def transport(method, url, headers, body):
            return (200, {"transaction": FX["tx"]}) if "/v2/transactions/" in url else (404, {})

        def get(url):
            return base64.b64decode(FX["headers"][url.split("/blocks/")[1].split("?")[0]])
        r = kerbiq.verify_proof(FX["proof"], transport=transport, get_bytes=get)
        self.assertTrue(r["valid"] and r["post_quantum_verified"], r)
        self.assertEqual(r["post_quantum_anchor"], "node")

    def test_sumhash_reference(self):  # vectors from github.com/algorand/go-sumhash
        self.assertEqual(sp.sumhash512(b"").hex()[:32], "591591c93181f8f90054d138d6fa85b6")
        self.assertEqual(sp.sumhash512(b"abc").hex()[:32], "a8e9b8259a93b8d2557434905790114a")
        self.assertEqual(sp.sumhash512(b"You must be the change you wish to see in the world. -Mahatma Gandhi").hex()[-32:], "dd9d4b73e00af4c0468fd7d8e6c2e4b5")


if __name__ == "__main__":
    unittest.main()
