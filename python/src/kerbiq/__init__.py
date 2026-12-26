"""kerbiq: tamper-evident timestamps for files, logs and AI output, anchored on Algorand.

Hash locally, stamp the SHA-256 via the KERBIQ API, verify against a public Algorand
indexer without trusting KERBIQ. Standard library only, Python 3.9+.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

__version__ = "0.3.0"
__all__ = [
    "KerbiqError", "hash_bytes", "hash_text", "hash_file", "stamp_hash", "stamp_text", "stamp_file",
    "stamp_hashes", "stamp_files", "fetch_proof", "verify_proof", "verify_file", "merkle_leaf",
    "merkle_tree", "merkle_root_from_path", "proof_from_batch",
    "seal_logs", "verify_log", "prove_line", "verify_line_proof", "SEAL_SCHEME",
    "DEFAULT_API", "DEFAULT_INDEXER", "DEFAULT_ALGOD", "DEFAULT_ANCHORS", "MAINNET_GENESIS", "NOTE_PREFIX", "MERKLE_NOTE_PREFIX", "MERKLE_SCHEME",
]

DEFAULT_API = "https://kerbiq.de/api/v1"
DEFAULT_INDEXER = "https://mainnet-idx.4160.nodely.dev"
DEFAULT_ALGOD = "https://mainnet-api.4160.nodely.dev"
DEFAULT_ANCHORS = "https://raw.githubusercontent.com/kerbiq/kerbiq/main/stateproof/anchors"
MAINNET_GENESIS = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="
NOTE_PREFIX = "kerbiq/v1:sha256:"
MERKLE_NOTE_PREFIX = "kerbiq/v1:merkle-sha256:"
MERKLE_SCHEME = "kerbiq-merkle-v1"
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_TXID = re.compile(r"^[A-Z2-7]{52}$")
_UA = f"kerbiq-python/{__version__}"

# A transport takes (method, url, headers, body_bytes_or_None) and returns (status, parsed_json_or_{}).
Transport = Callable[[str, str, dict, Optional[bytes]], "tuple[int, Any]"]


class KerbiqError(Exception):
    def __init__(self, message: str, status: Optional[int] = None, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


def _http(method: str, url: str, headers: dict, body: Optional[bytes]) -> "tuple[int, Any]":
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": _UA, **headers})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except urllib.error.URLError as e:
        raise KerbiqError(f"network error: {e.reason}") from e
    try:
        return status, json.loads(raw.decode("utf-8")) if raw else {}
    except ValueError:
        return status, {}


def _http_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except urllib.error.URLError as e:
        raise KerbiqError(f"network error: {e.reason}") from e


def _api(api_url: Optional[str]) -> str:
    return (api_url or os.environ.get("KERBIQ_API_URL") or DEFAULT_API).rstrip("/")


def _key(api_key: Optional[str]) -> str:
    k = api_key or os.environ.get("KERBIQ_API_KEY")
    if not k:
        raise KerbiqError("API key missing: pass api_key or set KERBIQ_API_KEY (free key: https://kerbiq.eu/en/api-key/)")
    return k


# ---------------------------------------------------------------- hashing
def hash_bytes(data: bytes) -> str:
    """SHA-256 of bytes as lowercase hex."""
    return hashlib.sha256(data).hexdigest()


def hash_text(text: str) -> str:
    """SHA-256 of the UTF-8 bytes of a text."""
    return hash_bytes(text.encode("utf-8"))


def hash_file(path: "str | os.PathLike") -> str:
    """SHA-256 of a file, read in chunks (works for large log archives)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- Merkle batches (kerbiq-merkle-v1)
def _sha(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def merkle_leaf(hash_hex: str) -> str:
    return _sha(b"\x00", bytes.fromhex(hash_hex)).hex()


def merkle_tree(hashes: list) -> dict:
    """Build a Merkle tree over SHA-256 hex hashes. Returns {"root", "paths"}; paths[i] = [{"side": "L"|"R", "hash"}]."""
    if not hashes:
        raise KerbiqError("empty batch")
    level = [_sha(b"\x00", bytes.fromhex(h)) for h in hashes]
    pos = list(range(len(hashes)))
    paths: list = [[] for _ in hashes]
    while len(level) > 1:
        for i in range(len(hashes)):
            p = pos[i]
            if p % 2 == 0:
                if p + 1 < len(level):
                    paths[i].append({"side": "R", "hash": level[p + 1].hex()})
            else:
                paths[i].append({"side": "L", "hash": level[p - 1].hex()})
            pos[i] = p >> 1
        level = [_sha(b"\x01", level[j], level[j + 1]) if j + 1 < len(level) else level[j] for j in range(0, len(level), 2)]
    return {"root": level[0].hex(), "paths": paths}


def merkle_root_from_path(hash_hex: str, path: list) -> str:
    h = _sha(b"\x00", bytes.fromhex(hash_hex))
    for s in path:
        if not isinstance(s, dict) or s.get("side") not in ("L", "R") or not _HEX64.match(str(s.get("hash", ""))):
            raise KerbiqError("malformed Merkle path")
        x = bytes.fromhex(s["hash"])
        h = _sha(b"\x01", x, h) if s["side"] == "L" else _sha(b"\x01", h, x)
    return h.hex()


def proof_from_batch(batch: dict, leaf: dict) -> dict:
    """Build the full .kerbiq.json for one leaf from a batch API response."""
    base = {k: v for k, v in batch.items() if k not in ("scheme", "root", "size")}
    return {"kerbiq": 1, "hash": {"alg": "sha256", "value": leaf["hash"]},
            "merkle": {"scheme": batch["scheme"], "root": batch["root"], "size": batch["size"],
                       "index": leaf["index"], "path": leaf["path"]},
            "file": None, **base}


# ---------------------------------------------------------------- stamping
def stamp_hash(hash_hex: str, *, api_key: Optional[str] = None, api_url: Optional[str] = None,
               transport: Transport = _http) -> dict:
    """Stamp one SHA-256 hash. Returns {"existing": bool, "proof": {...}}. Only the hash is sent."""
    h = str(hash_hex).lower()
    if not _HEX64.match(h):
        raise KerbiqError("hash must be 64 hex chars (SHA-256)")
    key = _key(api_key)
    status, body = transport("POST", f"{_api(api_url)}/stamp.php",
                             {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                             json.dumps({"hash": h}).encode())
    if status >= 400:
        raise KerbiqError(body.get("error") or f"HTTP {status}", status, body)
    return body


def stamp_text(text: str, *, save_to: "str | os.PathLike | None" = None, **kw) -> dict:
    """Hash a text locally and stamp it. Keep the exact text: verification needs the same bytes."""
    res = stamp_hash(hash_text(text), **kw)
    if save_to:
        Path(save_to).write_text(json.dumps(res["proof"], indent=2), encoding="utf-8")
    return res


def stamp_file(path: "str | os.PathLike", *, out: "str | os.PathLike | None" = None, **kw) -> dict:
    """Hash a file, stamp it, write <file>.kerbiq.json next to it. Returns existing, proof, hash, out."""
    h = hash_file(path)
    res = stamp_hash(h, **kw)
    out = Path(out or f"{path}.kerbiq.json")
    out.write_text(json.dumps(res["proof"], indent=2), encoding="utf-8")
    return {**res, "hash": h, "out": str(out)}


def stamp_hashes(hashes: Iterable[str], *, api_key: Optional[str] = None, api_url: Optional[str] = None,
                 batch_size: int = 10000, transport: Transport = _http) -> dict:
    """Stamp many hashes with one transaction per batch (Merkle). Lists above the plan limit are split.
    Returns {"proofs": {hash: proof}, "batches": [...], "existing": [hash, ...]}."""
    seen: dict = {}
    for h in hashes:
        seen.setdefault(str(h).lower(), None)
    items = list(seen)
    bad = next((h for h in items if not _HEX64.match(h)), None)
    if bad is not None:
        raise KerbiqError(f"not a SHA-256 hex hash: {bad}")
    key, base = _key(api_key), _api(api_url)
    proofs: dict = {}
    batches: list = []
    existing: list = []
    size, i = batch_size, 0
    while i < len(items):
        chunk = items[i:i + size]
        status, body = transport("POST", f"{base}/batch.php",
                                 {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                                 json.dumps({"hashes": chunk}).encode())
        if status == 413 and body.get("max") and body["max"] < len(chunk):
            size = int(body["max"])
            continue
        if status >= 400:
            raise KerbiqError(body.get("error") or f"HTTP {status}", status, body)
        if body.get("batch"):
            batches.append(body["batch"])
            for leaf in body.get("leaves", []):
                proofs[leaf["hash"]] = proof_from_batch(body["batch"], leaf)
        for e in body.get("existing") or []:
            existing.append(e["hash"])
            proofs[e["hash"]] = fetch_proof(hash=e["hash"], api_url=base, transport=transport)
        i += len(chunk)
    return {"proofs": proofs, "batches": batches, "existing": existing}


def stamp_files(paths: Iterable["str | os.PathLike"], **kw) -> dict:
    """Hash files (folders recursively), stamp them in Merkle batches, write <file>.kerbiq.json next to each."""
    files: list = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file() and not f.name.endswith(".kerbiq.json"))
        elif not p.name.endswith(".kerbiq.json"):
            if not p.is_file():
                raise KerbiqError(f"file not found: {p}")
            files.append(p)
    hashes = [hash_file(f) for f in files]
    res = stamp_hashes(hashes, **kw)
    out = []
    for f, h in zip(files, hashes):
        proof = res["proofs"][h]
        target = Path(f"{f}.kerbiq.json")
        target.write_text(json.dumps(proof, indent=2), encoding="utf-8")
        out.append({"file": str(f), "hash": h, "out": str(target), "existing": h in res["existing"], "proof": proof})
    return {"files": out, "batches": res["batches"]}


def fetch_proof(*, txid: Optional[str] = None, hash: Optional[str] = None, api_url: Optional[str] = None,
                transport: Transport = _http) -> dict:
    """Fetch the latest proof (the post-quantum fields are added 25 to 70 minutes after stamping)."""
    if not txid and not hash:
        raise KerbiqError("give txid or hash")
    q = f"txid={urllib.parse.quote(txid)}" if txid else f"hash={urllib.parse.quote(hash)}"
    status, body = transport("GET", f"{_api(api_url)}/proof.php?{q}", {}, None)
    if status >= 400:
        raise KerbiqError(body.get("error") or f"HTTP {status}", status, body)
    return body


# ---------------------------------------------------------------- verification (never contacts KERBIQ)
def verify_proof(proof: dict, *, file_hash: Optional[str] = None, indexer: Optional[str] = None,
                 algod: Optional[str] = None, anchors_url: Optional[str] = DEFAULT_ANCHORS,
                 transport: Transport = _http, get_bytes: Callable[[str], bytes] = _http_bytes) -> dict:
    """Verify a proof against Algorand mainnet via a public indexer.
    Returns {"valid", "round", "time", "post_quantum_chain", "post_quantum_verified", "post_quantum_anchor", "checks": [{"id", "ok", "detail"}]}."""
    checks: list = []

    def add(cid, ok, detail):
        checks.append({"id": cid, "ok": ok, "detail": detail})

    expected = str((proof or {}).get("hash", {}).get("value", "")).lower()
    txid = (proof or {}).get("chain", {}).get("txid") or ""
    if not _HEX64.match(expected):
        add("format", False, "proof has no valid sha256 value")
    if not _TXID.match(txid):
        add("format", False, "proof has no valid transaction id")
    if checks:
        return {"valid": False, "checks": checks}
    if file_hash is not None:
        same = file_hash.lower() == expected
        add("file", same, "file matches the stamped hash" if same else "file does NOT match the stamped hash")

    idx = (indexer or os.environ.get("KERBIQ_INDEXER") or DEFAULT_INDEXER).rstrip("/")
    status, body = transport("GET", f"{idx}/v2/transactions/{txid}", {}, None)
    if status == 404:
        add("chain", False, "transaction not found on Algorand mainnet")
        return {"valid": False, "checks": checks}
    if status >= 400:
        raise KerbiqError(f"indexer HTTP {status}", status, body)
    t = body.get("transaction", {})
    mainnet = t.get("genesis-hash") == MAINNET_GENESIS
    add("network", mainnet, "Algorand mainnet" if mainnet else "not mainnet")
    note = base64.b64decode(t.get("note") or "").decode("utf-8", "replace")
    m = proof.get("merkle")
    if m:
        root = None
        try:
            if m.get("scheme") == MERKLE_SCHEME:
                root = merkle_root_from_path(expected, m.get("path") or [])
        except (KerbiqError, ValueError):
            root = None
        path_ok = root is not None and root == m.get("root")
        add("merkle", path_ok, f"hash is leaf {int(m.get('index', 0)) + 1} of {m.get('size')} in a Merkle batch" if path_ok
            else "Merkle path does not lead to the batch root")
        note_ok = path_ok and note == MERKLE_NOTE_PREFIX + root
        add("note", note_ok, "Merkle root found unchanged in transaction note" if note_ok
            else "transaction note does not match the Merkle root")
    else:
        ok = note == NOTE_PREFIX + expected
        add("note", ok, "hash found unchanged in transaction note" if ok else "transaction note does not match hash")
    rnd = t.get("confirmed-round")
    round_ok = not proof["chain"].get("round") or proof["chain"]["round"] == rnd
    when = datetime.fromtimestamp(int(t.get("round-time", 0)), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    add("time", round_ok, f"confirmed in round {rnd} at {when}")
    inc = proof.get("inclusion") or {}
    has = bool(inc.get("lightHeaderProof") and inc.get("stateProof"))
    pq: dict = {"ok": None}
    if has:
        from .stateproof import check_post_quantum

        def load_anchors(n: int) -> Any:
            st, lst = transport("GET", f"{anchors_url}/{n}.json", {}, None)
            return lst if st < 400 else None
        pq = check_post_quantum(proof, t, algod=(algod or os.environ.get("KERBIQ_ALGOD") or DEFAULT_ALGOD).rstrip("/"),
                                get_bytes=get_bytes, load_anchors=load_anchors if anchors_url else None)
    if not has:
        detail = "state proof chain not yet in this proof file (fetch again later)"
    elif pq["ok"]:
        src = "the published anchor list" if pq["anchor"] == "list" else "the Algorand node, not in the published anchor list yet"
        detail = (f"post-quantum chain verified: {pq['signatures']} Falcon signatures confirm the block "
                  f"(state proof up to round {pq['state_proof_round']}); start value from {src}")
    elif pq["ok"] is False:
        detail = f"post-quantum chain does NOT match this stamp: {pq['reason']}"
    else:
        detail = f"state proof chain included, but not checkable right now ({pq['reason']})"
    add("postQuantum", pq["ok"], detail)
    return {"valid": all(c["ok"] is not False for c in checks), "round": rnd, "time": when, "post_quantum_chain": has,
            "post_quantum_verified": pq["ok"] is True, "post_quantum_anchor": pq.get("anchor"), "checks": checks}


def verify_file(proof_path: "str | os.PathLike", original_path: "str | os.PathLike | None" = None, **kw) -> dict:
    """Verify a .kerbiq.json file, optionally against the original file."""
    proof = json.loads(Path(proof_path).read_text(encoding="utf-8"))
    return verify_proof(proof, file_hash=hash_file(original_path) if original_path else None, **kw)


from .seal import SEAL_SCHEME, prove_line, seal_logs, verify_line_proof, verify_log  # noqa: E402
