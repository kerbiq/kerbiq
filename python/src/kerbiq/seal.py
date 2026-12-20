"""Log sealing (kerbiq-seal-v1), same format as the npm package.

Each run seals the bytes written to a log since the last run: a small manifest (byte range,
SHA-256, Merkle root over the lines, hash of the previous manifest) is stamped on Algorand.
Editing, deleting or reordering anything already sealed breaks verify_log().
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from . import KerbiqError, merkle_root_from_path, merkle_tree, stamp_hashes, verify_proof

SEAL_SCHEME = "kerbiq-seal-v1"
_SEAL_NAME = re.compile(r"^seal-\d{6,}\.json$")


def _hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def seal_dir(log_path: "str | os.PathLike") -> Path:
    """Folder with the manifests and proofs of a log: <log>.kerbiq/"""
    return Path(f"{os.fspath(log_path)}.kerbiq")


def manifest_bytes(m: dict) -> bytes:
    """Canonical bytes of a manifest (fixed key order, no whitespace). The stamped hash is SHA-256 of these bytes."""
    keys = ["log", "seq", "from", "to", "lines", "sha256", "lineRoot", "prev", "sealedAt"]
    o = {"scheme": SEAL_SCHEME, **{k: m.get(k) for k in keys}}
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def line_hashes(buf: bytes) -> list:
    """SHA-256 of each line of a buffer that ends with a newline (line without the newline)."""
    parts = buf.split(b"\n")
    return [_hex(p) for p in parts[:-1]]


def _read_range(path, start: int, end: int) -> bytes:
    with open(path, "rb") as f:
        f.seek(start)
        return f.read(end - start)


def load_seals(log_path) -> list:
    d = seal_dir(log_path)
    if not d.is_dir():
        return []
    out = []
    for n in sorted(x for x in os.listdir(d) if _SEAL_NAME.match(x)):
        f = d / n
        b = f.read_bytes()
        out.append({"seq": int(n[5:-5]), "file": f, "bytes": b, "manifest": json.loads(b.decode("utf-8")),
                    "proof_file": Path(f"{f}.kerbiq.json")})
    return out


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def seal_logs(paths: Iterable["str | os.PathLike"], **kw) -> dict:
    """Seal the new part of one or more logs; all new segments share one Merkle batch (one transaction).
    Only complete lines are sealed. Returns {"sealed": [...], "skipped": [...], "batches": [...]}."""
    now = kw.pop("now", _now)
    pending, skipped = [], []
    for log in paths:
        log = Path(log)
        seals = load_seals(log)
        last = seals[-1] if seals else None
        size = log.stat().st_size
        start = last["manifest"]["to"] if last else 0
        if size < start:
            raise KerbiqError(f"{log} is shorter than its sealed part ({size} < {start} bytes). Was it truncated or rotated? "
                              "Start a new log file and keep the old one with its .kerbiq folder.")
        if last and _hex(_read_range(log, last["manifest"]["from"], last["manifest"]["to"])) != last["manifest"]["sha256"]:
            raise KerbiqError(f"{log}: the last sealed segment (seal {last['seq']}) was modified. Run verify-log for details.")
        chunk = _read_range(log, start, size)
        end = chunk.rfind(b"\n") + 1
        if end == 0:
            skipped.append({"log": str(log), "reason": "no new data" if size == start else "no complete new line yet"})
            continue
        body = chunk[:end]
        lh = line_hashes(body)
        m = {"scheme": SEAL_SCHEME, "log": log.name, "seq": (last["seq"] if last else 0) + 1, "from": start,
             "to": start + end, "lines": len(lh), "sha256": _hex(body), "lineRoot": merkle_tree(lh)["root"],
             "prev": _hex(last["bytes"]) if last else None, "sealedAt": now()}
        b = manifest_bytes(m)
        pending.append({"log": log, "manifest": m, "bytes": b, "hash": _hex(b),
                        "file": seal_dir(log) / f"seal-{m['seq']:06d}.json"})
    if not pending:
        return {"sealed": [], "skipped": skipped, "batches": []}
    for p in pending:
        p["file"].parent.mkdir(parents=True, exist_ok=True)
        p["file"].write_bytes(p["bytes"])
    try:
        res = stamp_hashes([p["hash"] for p in pending], **kw)
    except Exception:
        for p in pending:
            try:
                p["file"].unlink()
            except OSError:
                pass
        raise
    sealed = []
    for p in pending:
        proof = res["proofs"][p["hash"]]
        proof["file"] = {"name": p["file"].name, "size": len(p["bytes"])}
        Path(f"{p['file']}.kerbiq.json").write_text(json.dumps(proof, indent=2), encoding="utf-8")
        m = p["manifest"]
        sealed.append({"log": str(p["log"]), "seq": m["seq"], "from": m["from"], "to": m["to"], "lines": m["lines"],
                       "manifest": str(p["file"]), "proof": proof})
    return {"sealed": sealed, "skipped": skipped, "batches": res["batches"]}


def verify_log(log_path, *, offline: bool = False, **kw) -> dict:
    """Check byte ranges, hashes, the manifest chain and (unless offline) each stamp on Algorand."""
    checks: list = []

    def add(cid, ok, detail):
        checks.append({"id": cid, "ok": ok, "detail": detail})

    log = Path(log_path)
    seals = load_seals(log)
    size = log.stat().st_size
    if not seals:
        add("seals", False, f"no seals found in {seal_dir(log)}")
        return {"valid": False, "seals": 0, "sealed_bytes": 0, "sealed_lines": 0, "unsealed_bytes": size, "checks": checks}
    prev, lines, first_t, last_t = None, 0, None, None
    for s in seals:
        m, tag = s["manifest"], f"seal {s['seq']}"

        def bad(msg):
            add(f"seal-{s['seq']}", False, f"{tag}: {msg}")

        if m.get("scheme") != SEAL_SCHEME or m.get("seq") != s["seq"]:
            bad("unknown format or wrong sequence number")
            continue
        if manifest_bytes(m) != s["bytes"]:
            bad("manifest file is not in canonical form (edited?)")
            continue
        exp_seq = prev["manifest"]["seq"] + 1 if prev else 1
        exp_from = prev["manifest"]["to"] if prev else 0
        if m["seq"] != exp_seq:
            bad(f"gap in the sequence (expected {exp_seq})")
        if m["from"] != exp_from:
            bad(f"starts at byte {m['from']}, previous seal ended at {exp_from}")
        if m["prev"] != (_hex(prev["bytes"]) if prev else None):
            bad("link to the previous manifest is broken")
        prev_s, prev = prev, s
        if m["to"] > size:
            bad(f"log is shorter than the sealed range ({size} < {m['to']} bytes)")
            continue
        body = _read_range(log, m["from"], m["to"])
        if _hex(body) != m["sha256"]:
            lh = line_hashes(body if body.endswith(b"\n") else body + b"\n")
            bad(f"bytes {m['from']}\u2013{m['to']} were MODIFIED after sealing" +
                (f" (line count unchanged, {m['lines']} lines)" if len(lh) == m["lines"] else f" (now {len(lh)} lines, sealed {m['lines']})"))
            continue
        if merkle_tree(line_hashes(body))["root"] != m["lineRoot"]:
            bad("line root does not match")
            continue
        try:
            proof = json.loads(s["proof_file"].read_text(encoding="utf-8"))
        except (OSError, ValueError):
            bad(f"proof file missing: {s['proof_file']}")
            continue
        mh = _hex(s["bytes"])
        if (proof.get("hash") or {}).get("value") != mh:
            bad("proof belongs to a different manifest")
            continue
        if not offline:
            v = verify_proof(proof, file_hash=mh, **kw)
            if not v["valid"]:
                bad("stamp NOT confirmed on Algorand: " + "; ".join(c["detail"] for c in v["checks"] if c["ok"] is False))
                continue
        t = (proof.get("chain") or {}).get("roundTime") or m["sealedAt"]
        first_t = first_t or t
        last_t = t
        lines += m["lines"]
        add(f"seal-{s['seq']}", True, f"{tag}: bytes {m['from']}\u2013{m['to']}, {m['lines']} lines, "
            f"{'stamped (not checked online)' if offline else 'on Algorand'} at {t}")
    sealed_bytes = seals[-1]["manifest"]["to"]
    unsealed = max(0, size - sealed_bytes)
    if unsealed:
        add("tail", None, f"{unsealed} bytes at the end are not sealed yet")
    return {"valid": all(c["ok"] is not False for c in checks), "seals": len(seals), "sealed_bytes": sealed_bytes,
            "sealed_lines": lines, "unsealed_bytes": unsealed, "first_time": first_t, "last_time": last_t, "checks": checks}


def prove_line(log_path, line_no: int) -> dict:
    """Proof for one line (1-based) to show a single log entry without the rest of the log."""
    first = 1
    for s in load_seals(log_path):
        m = s["manifest"]
        if line_no < first + m["lines"]:
            body = _read_range(log_path, m["from"], m["to"])
            lh = line_hashes(body)
            i = line_no - first
            t = merkle_tree(lh)
            if t["root"] != m["lineRoot"]:
                raise KerbiqError(f"seal {s['seq']} does not match the log anymore")
            return {"scheme": SEAL_SCHEME, "line": line_no, "lineIndex": i, "lineHash": lh[i], "path": t["paths"][i],
                    "manifest": m, "stamp": json.loads(s["proof_file"].read_text(encoding="utf-8"))}
        first += m["lines"]
    raise KerbiqError(f"line {line_no} is not sealed yet")


def verify_line_proof(lp: dict, line_text: Optional[str] = None, **kw) -> dict:
    checks: list = []
    if line_text is not None:
        ok = _hex(line_text.encode("utf-8")) == lp["lineHash"]
        checks.append({"id": "line", "ok": ok, "detail": "line text matches" if ok else "line text does NOT match"})
    try:
        root_ok = merkle_root_from_path(lp["lineHash"], lp["path"]) == lp["manifest"]["lineRoot"]
    except KerbiqError:
        root_ok = False
    checks.append({"id": "path", "ok": root_ok, "detail": "line is part of the sealed segment" if root_ok
                   else "Merkle path does not lead to the line root"})
    v = verify_proof(lp["stamp"], file_hash=_hex(manifest_bytes(lp["manifest"])), **kw)
    checks += v["checks"]
    return {"valid": all(c["ok"] is not False for c in checks), "time": v.get("time"), "checks": checks}
