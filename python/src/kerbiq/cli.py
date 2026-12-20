"""Command line: kerbiq hash | stamp | verify | refresh"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from . import KerbiqError, __version__, fetch_proof, hash_file, stamp_file, stamp_files, verify_file

HELP = """kerbiq - tamper-evident timestamps on Algorand

  kerbiq hash <file>                     print SHA-256 (nothing is sent)
  kerbiq stamp <file> [more files...]    stamp via API, writes <file>.kerbiq.json
                                         several files or a folder: one Merkle batch,
                                         one transaction, still one proof per file
                                         needs KERBIQ_API_KEY (free key: https://kerbiq.eu/en/api-key/)
  kerbiq verify <proof.json> [file]      verify against Algorand mainnet (does not contact KERBIQ)
  kerbiq refresh <proof.json>            re-download proof (adds post-quantum chain after 25-70 min)

Exit code 0 = ok/valid, 1 = invalid or error."""


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args.pop(0) if args else None
    mark = {True: "OK ", False: "XX ", None: " . "}
    try:
        if cmd in ("-V", "--version"):
            print(__version__)
        elif cmd == "hash" and args:
            print(hash_file(args[0]))
        elif cmd == "stamp" and (len(args) > 1 or (args and Path(args[0]).is_dir())):
            r = stamp_files(args)
            for f in r["files"]:
                print(f"{'already stamped' if f['existing'] else 'stamped'}  {f['file']}  ->  {f['out']}")
            for b in r["batches"]:
                print(f"batch of {b['size']}: tx {b['chain']['txid']}, round {b['chain']['round']}, root {b['root'][:16]}...")
        elif cmd == "stamp" and args:
            r = stamp_file(args[0])
            print(f"{'already stamped' if r['existing'] else 'stamped'}  {args[0]}  ->  {r['out']}  "
                  f"(tx {r['proof']['chain']['txid']}, round {r['proof']['chain']['round']})")
        elif cmd == "verify" and args:
            r = verify_file(args[0], args[1] if len(args) > 1 else None)
            for c in r["checks"]:
                print(f"{mark[c['ok']]}{c['detail']}")
            print("VALID" if r["valid"] else "INVALID")
            return 0 if r["valid"] else 1
        elif cmd == "refresh" and args:
            p = Path(args[0])
            old = json.loads(p.read_text(encoding="utf-8"))
            new = fetch_proof(hash=old["hash"]["value"]) if old.get("merkle") else fetch_proof(txid=old["chain"]["txid"])
            if old.get("file") and not new.get("file"):
                new["file"] = old["file"]
            p.write_text(json.dumps(new, indent=2), encoding="utf-8")
            sp = (new.get("inclusion") or {}).get("stateProofRound")
            print(f"post-quantum chain added (state proof round {sp})" if sp else "post-quantum chain not available yet, try again later")
        else:
            print(HELP)
            return 1 if cmd else 0
    except (KerbiqError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
